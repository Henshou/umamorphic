"""Client-side and end-to-end CKKS benchmark (spec Table 2.7).

For every profile in config/profile_*.json this measures:

1. Key generation: building the CKKS context (parameters), secret key,
   public key and relinearization key. Reported separately as the pure
   library call and as CryptoClient.create_account (which also serializes
   and writes params.json, private_context.bin and public_context.bin).
2. Client cryptography without network: encode+encrypt of inputs
   (top-up amount, quantity, 3-slot metadata) and decrypt+decode of
   outputs (balance, bill, metadata), using the project's CryptoClient.
   Base64 encoding/decoding is included because it is part of each call.
3. End-to-end Topup and Transact: encryption on the client, HTTP request to
   the real server (uvicorn + SQLite), server evaluation and storage, and
   decryption of the returned ciphertexts on the client.

Timing: time.perf_counter_ns (monotonic), WARMUP runs discarded, then RUNS
measured, same inputs for both profiles. P95 = nearest-rank, 1-based position
ceil(0.95 n). Decrypted values stay on the client side of this script and are
never sent to the server.

Usage (from the umamorphic/ directory):
    py -3 benchmarks/client_benchmark.py [--runs 30] [--warmup 5]
"""

import argparse
import csv
import json
import math
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import tenseal as ts  # noqa: E402

from client.api_client import StoreAPI  # noqa: E402
from client.readings import profile_to_config  # noqa: E402
from crypto import CryptoClient  # noqa: E402
from live_server import running_server  # noqa: E402
from server.validators import load_profiles  # noqa: E402
from server_benchmark import environment, measure, summarize  # noqa: E402

RESULTS_DIR = Path(__file__).resolve().parent / "results"

TOPUP = 2500.75
PRODUCT_ID = 1
DISCOUNT_CODE = "COMBO"
DISCOUNT_ID = 3
QUANTITY = 2


def keygen_library(config):
    ctx = ts.context(
        ts.SCHEME_TYPE.CKKS,
        poly_modulus_degree=config.poly_modulus_degree,
        coeff_mod_bit_sizes=list(config.coeff_mod_bit_sizes),
    )
    ctx.global_scale = config.global_scale
    ctx.generate_relin_keys()
    return ctx


def run_profile(profile_name, warmup, runs, workdir):
    config = profile_to_config(profile_name)
    samples = {}

    # 1) Key generation ---------------------------------------------------
    samples["keygen.library (params+sk+pk+rk)"] = measure(
        lambda: keygen_library(config), lambda: (), warmup, runs)
    counter = iter(range(10**6))
    samples["keygen.create_account (incl. serialize+write files)"] = measure(
        lambda d: CryptoClient.create_account(d, config, user_id=d.name),
        lambda: (workdir / f"{profile_name}_kg_{next(counter)}",), warmup, runs)

    client = CryptoClient.create_account(workdir / f"{profile_name}_main", config, user_id="bench")

    # 2) Client cryptography, no network ----------------------------------
    balance_ct = client.encrypt(100000.0)
    metadata_ct = client.encrypt_metadata(PRODUCT_ID, QUANTITY, DISCOUNT_ID)
    samples["client.encrypt(topup amount)"] = measure(
        lambda: client.encrypt(TOPUP), lambda: (), warmup, runs)
    samples["client.encrypt(quantity)+encrypt_metadata"] = measure(
        lambda: (client.encrypt(float(QUANTITY)),
                 client.encrypt_metadata(PRODUCT_ID, QUANTITY, DISCOUNT_ID)),
        lambda: (), warmup, runs)
    samples["client.decrypt_scalar(balance)"] = measure(
        lambda: client.decrypt_scalar(balance_ct), lambda: (), warmup, runs)
    samples["client.decrypt_metadata"] = measure(
        lambda: client.decrypt_metadata(metadata_ct), lambda: (), warmup, runs)

    # 3) End to end over HTTP ----------------------------------------------
    with running_server(workdir / f"{profile_name}_store.sqlite3") as url:
        api = StoreAPI(url, timeout=120.0)
        user = f"bench_{profile_name}"
        api.activate(user, client.export_public_context_b64(), client.encrypt(0.0))
        api.topup(user, client.encrypt(10_000_000.0))  # keep balance positive

        def topup_e2e():
            response = api.topup(user, client.encrypt(TOPUP))
            return client.decrypt_scalar(response["balance_ct_b64"])

        def transact_e2e():
            response = api.transact(
                user, PRODUCT_ID, DISCOUNT_CODE,
                client.encrypt(float(QUANTITY)),
                client.encrypt_metadata(PRODUCT_ID, QUANTITY, DISCOUNT_ID),
            )
            return (client.decrypt_scalar(response["bill_ct_b64"]),
                    client.decrypt_scalar(response["balance_ct_b64"]))

        samples["e2e.topup (encrypt+HTTP+server+DB+decrypt)"] = measure(
            topup_e2e, lambda: (), warmup, runs)
        samples["e2e.transact (encrypt+HTTP+server+DB+decrypt)"] = measure(
            transact_e2e, lambda: (), warmup, runs)
        bill, _ = transact_e2e()
        api.client.close()

    check = {"bill_reference": 22000, "bill_decrypted_last_e2e": bill}
    return samples, check


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=int, default=30)
    parser.add_argument("--warmup", type=int, default=5)
    args = parser.parse_args()

    RESULTS_DIR.mkdir(exist_ok=True)
    env = environment()
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for name, profile in sorted(load_profiles().items()):
            print(f"== {name}: N={profile['poly_modulus_degree']} chain={profile['coeff_mod_bit_sizes']}")
            samples, check = run_profile(name, args.warmup, args.runs, Path(tmp))
            for op, values in samples.items():
                stats = summarize(values)
                rows.append({"profile": name, "operation": op, **stats})
                print(f"  {op:52s} median {stats['median_ms']:9.3f} ms   p95 {stats['p95_ms']:9.3f} ms")
            print(f"  check: last e2e bill {check['bill_decrypted_last_e2e']:.6f} (ref 22000)")
            (RESULTS_DIR / f"client_raw_{name}.json").write_text(json.dumps({
                "environment": env, "profile": profile,
                "warmup": args.warmup, "runs": args.runs,
                "inputs": {"topup": TOPUP, "product_id": PRODUCT_ID, "quantity": QUANTITY,
                           "discount_code": DISCOUNT_CODE},
                "samples_ns": samples, "correctness_check": check,
            }, indent=2), encoding="utf-8")

    with (RESULTS_DIR / "client_summary.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"\nResults written to {RESULTS_DIR}")


if __name__ == "__main__":
    main()
