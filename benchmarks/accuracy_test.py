"""Accuracy of decrypted balances over sequential transactions (spec 2.5).

Runs every sequence in benchmarks/data/accuracy_sequences.json on every
profile, end to end: the client encrypts, the real HTTP server evaluates and
stores, the client decrypts. After every balance change (and for every bill)
the raw decrypted value is compared with a Decimal reference:

    e_abs = |y - y_hat|,   e_rel = |y - y_hat| / |y|   (undefined when y = 0)

Raw values are recorded before any rounding for display. Metadata slots are
also decrypted and checked against the 0.01 rounding tolerance the client uses
to recover IDs.

Usage (from the umamorphic/ directory):
    py -3 benchmarks/accuracy_test.py
Outputs: benchmarks/results/accuracy_steps.csv, accuracy_summary.csv,
accuracy_raw.json
"""

import csv
import json
import sys
import tempfile
from decimal import Decimal, getcontext
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from client.api_client import StoreAPI  # noqa: E402
from client.readings import profile_to_config  # noqa: E402
from crypto import CryptoClient  # noqa: E402
from live_server import running_server  # noqa: E402
from server.app import DISCOUNTS, PRODUCTS  # noqa: E402
from server.validators import load_profiles  # noqa: E402
from server_benchmark import environment  # noqa: E402

getcontext().prec = 50
DATA = Path(__file__).resolve().parent / "data" / "accuracy_sequences.json"
RESULTS_DIR = Path(__file__).resolve().parent / "results"
ID_TOLERANCE = 0.01


def dec(value) -> Decimal:
    return Decimal(str(value))


def reference_bill(product_id, quantity, discount_code) -> Decimal:
    price = dec(PRODUCTS[product_id]["price"])
    discount = DISCOUNTS[discount_code]
    return price * dec(quantity) * (1 - dec(discount["percent"])) - dec(discount["fixed"])


def errors(reference: Decimal, observed: float):
    absolute = abs(reference - dec(observed))
    relative = None if reference == 0 else absolute / abs(reference)
    return absolute, relative


def run_sequence(api, client, user, sequence, tolerance, profile):
    rows = []
    api.activate(user, client.export_public_context_b64(), client.encrypt(0.0))
    balance_ref = Decimal(0)
    first = api.balance(user)
    observed = client.decrypt_scalar(first["balance_ct_b64"])
    e_abs, e_rel = errors(balance_ref, observed)
    rows.append(row(profile, sequence["id"], 0, "activate", "balance", balance_ref, observed,
                    e_abs, e_rel, tolerance))

    for step, op in enumerate(sequence["ops"], start=1):
        if op["op"] == "topup":
            response = api.topup(user, client.encrypt(float(op["amount"])))
            balance_ref += dec(op["amount"])
            label = f"topup {op['amount']}"
        else:
            discount_id = DISCOUNTS[op["discount_code"]]["discount_id"]
            response = api.transact(
                user, op["product_id"], op["discount_code"],
                client.encrypt(float(op["quantity"])),
                client.encrypt_metadata(op["product_id"], op["quantity"], discount_id),
            )
            bill_ref = reference_bill(op["product_id"], op["quantity"], op["discount_code"])
            balance_ref -= bill_ref
            label = f"transact p{op['product_id']} q{op['quantity']} {op['discount_code']}"
            bill = client.decrypt_scalar(response["bill_ct_b64"])
            e_abs, e_rel = errors(bill_ref, bill)
            rows.append(row(profile, sequence["id"], step, label, "bill", bill_ref, bill,
                            e_abs, e_rel, tolerance))
        observed = client.decrypt_scalar(response["balance_ct_b64"])
        e_abs, e_rel = errors(balance_ref, observed)
        rows.append(row(profile, sequence["id"], step, label, "balance", balance_ref, observed,
                        e_abs, e_rel, tolerance))

    # Metadata recovery from the stored history (GetTransact).
    metadata_checks = []
    transacts = [op for op in sequence["ops"] if op["op"] == "transact"]
    history = api.transactions(user)["transactions"]
    for op, record in zip(transacts, history):
        raw = client.decrypt(record["metadata_ct_b64"])
        expected = [op["product_id"], op["quantity"], DISCOUNTS[op["discount_code"]]["discount_id"]]
        worst = max(abs(r - e) for r, e in zip(raw, expected))
        metadata_checks.append({
            "tx_id": record["tx_id"], "expected": expected, "raw": raw,
            "max_abs_error": worst, "recoverable": worst < ID_TOLERANCE,
        })
    return rows, metadata_checks, len(history) == len(transacts)


def row(profile, seq, step, label, quantity, reference, observed, e_abs, e_rel, tolerance):
    return {
        "profile": profile, "sequence": seq, "step": step, "operation": label,
        "value": quantity, "reference": str(reference), "decrypted_raw": repr(observed),
        "abs_error": f"{e_abs:.6E}",
        "rel_error": "undefined" if e_rel is None else f"{e_rel:.6E}",
        "within_tolerance": e_abs <= dec(tolerance),
    }


def main():
    data = json.loads(DATA.read_text(encoding="utf-8"))
    tolerance = data["tolerance_abs"]
    RESULTS_DIR.mkdir(exist_ok=True)
    all_rows, summary, raw = [], [], {"environment": environment(), "tolerance_abs": tolerance,
                                       "profiles": {}}

    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        for name in sorted(load_profiles()):
            config = profile_to_config(name)
            raw["profiles"][name] = {}
            with running_server(tmp / f"{name}.sqlite3") as url:
                api = StoreAPI(url, timeout=120.0)
                for sequence in data["sequences"]:
                    user = f"acc_{name}_{sequence['id']}"
                    client = CryptoClient.create_account(tmp / user, config, user_id=user)
                    rows, metadata, history_ok = run_sequence(
                        api, client, user, sequence, tolerance, name)
                    all_rows.extend(rows)
                    balances = [r for r in rows if r["value"] == "balance"]
                    bills = [r for r in rows if r["value"] == "bill"]
                    rels = [float(r["rel_error"]) for r in balances if r["rel_error"] != "undefined"]
                    summary.append({
                        "profile": name, "sequence": sequence["id"],
                        "operations": sequence["operation_count"],
                        "topups": sequence["counts"]["topup"],
                        "transacts": sequence["counts"]["transact"],
                        "max_balance_abs_error": max(float(r["abs_error"]) for r in balances),
                        "final_balance_abs_error": float(balances[-1]["abs_error"]),
                        "max_balance_rel_error": max(rels) if rels else "undefined",
                        "max_bill_abs_error": max((float(r["abs_error"]) for r in bills), default=0.0),
                        "all_within_tolerance": all(r["within_tolerance"] for r in rows),
                        "metadata_ids_recoverable": all(m["recoverable"] for m in metadata),
                        "history_complete": history_ok,
                    })
                    raw["profiles"][name][sequence["id"]] = {"steps": rows, "metadata": metadata}
                    s = summary[-1]
                    print(f"{name} {sequence['id']:3s} ops={s['operations']:3d} "
                          f"max|e_abs|={s['max_balance_abs_error']:.3e} "
                          f"final={s['final_balance_abs_error']:.3e} "
                          f"ok={s['all_within_tolerance']} ids={s['metadata_ids_recoverable']}")
                api.client.close()

    with (RESULTS_DIR / "accuracy_steps.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(all_rows[0]))
        writer.writeheader()
        writer.writerows(all_rows)
    with (RESULTS_DIR / "accuracy_summary.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(summary[0]))
        writer.writeheader()
        writer.writerows(summary)
    (RESULTS_DIR / "accuracy_raw.json").write_text(json.dumps(raw, indent=2, default=str),
                                                    encoding="utf-8")
    print(f"\nResults written to {RESULTS_DIR}")


if __name__ == "__main__":
    main()
