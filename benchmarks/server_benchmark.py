"""Server-side CKKS benchmark (spec Table 2.7: "Evaluasi server" + artifact sizes).

Measures, for every profile in config/profile_*.json:

1. SEAL-level breakdown of the operations the server runs for Topup and
   Transact (Algorithm 1): Enc_pk of catalog values, Add, Sub, Mult,
   relinearization, rescaling, and the mod-switch used to align levels.
   TenSEAL fuses mult+relin+rescale into one call, so each step is timed
   separately through tenseal.sealapi (the SEAL binding shipped with TenSEAL)
   using identical parameters.
2. The real server code path (server.evaluator.add_balance / evaluate_bill),
   evaluation only, and "handler compute" = Base64 decode + deserialize +
   evaluate + serialize. Network and database access are excluded.
3. Serialized artifact sizes, binary and Base64.

Timing: time.perf_counter_ns (monotonic), WARMUP runs discarded, then RUNS
measured. P95 uses nearest-rank: the value at 1-based position ceil(0.95 n)
of the sorted samples.

Usage (from the umamorphic/ directory):
    py -3 benchmarks/server_benchmark.py [--runs 30] [--warmup 5]
Outputs go to benchmarks/results/.
"""

import argparse
import base64
import csv
import json
import math
import os
import platform
import statistics
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import tenseal as ts  # noqa: E402
import tenseal.sealapi as seal  # noqa: E402

from server import evaluator  # noqa: E402
from server.app import DISCOUNTS, PRODUCTS  # noqa: E402
from server.validators import decode_b64, encode_b64, load_profiles  # noqa: E402

RESULTS_DIR = Path(__file__).resolve().parent / "results"

# Same inputs for both profiles (spec reference example).
PRODUCT = PRODUCTS[1]            # price 12500
DISCOUNT = DISCOUNTS["COMBO"]    # d = 0.1, k = 500
QUANTITY = 2.0
BALANCE = 100000.0
TOPUP = 2500.75


# ------------------------------------------------------------------ stats

def nearest_rank(sorted_values, pct):
    rank = math.ceil(pct / 100 * len(sorted_values))
    return sorted_values[max(rank, 1) - 1]


def summarize(samples_ns):
    ms = sorted(v / 1e6 for v in samples_ns)
    return {
        "n": len(ms),
        "median_ms": statistics.median(ms),
        "p95_ms": nearest_rank(ms, 95),
        "min_ms": ms[0],
        "max_ms": ms[-1],
        "mean_ms": statistics.fmean(ms),
    }


def measure(fn, setup, warmup, runs):
    """setup() builds fresh inputs (untimed); fn(*inputs) is timed."""
    for _ in range(warmup):
        fn(*setup())
    samples = []
    for _ in range(runs):
        inputs = setup()
        start = time.perf_counter_ns()
        fn(*inputs)
        samples.append(time.perf_counter_ns() - start)
    return samples


# ------------------------------------------------------------------ SEAL level

class SealBench:
    def __init__(self, profile):
        self.scale = float(profile["global_scale"])
        degree = profile["poly_modulus_degree"]
        parms = seal.EncryptionParameters(seal.SCHEME_TYPE.CKKS)
        parms.set_poly_modulus_degree(degree)
        parms.set_coeff_modulus(seal.CoeffModulus.Create(degree, profile["coeff_mod_bit_sizes"]))
        # Security check stays enabled (TC128), same as TenSEAL's default.
        self.context = seal.SEALContext(parms, True, seal.SEC_LEVEL_TYPE.TC128)
        keygen = seal.KeyGenerator(self.context)
        self.pk = seal.PublicKey()
        keygen.create_public_key(self.pk)
        self.rk = seal.RelinKeys()
        keygen.create_relin_keys(self.rk)
        self.encoder = seal.CKKSEncoder(self.context)
        self.encryptor = seal.Encryptor(self.context, self.pk)
        self.evaluator = seal.Evaluator(self.context)

    def enc(self, value):
        pt = seal.Plaintext()
        self.encoder.encode(float(value), self.scale, pt)
        ct = seal.Ciphertext()
        self.encryptor.encrypt(pt, ct)
        return ct

    def mul_relin_rescale(self, a, b):
        out = seal.Ciphertext()
        self.evaluator.multiply(a, b, out)
        self.evaluator.relinearize_inplace(out, self.rk)
        self.evaluator.rescale_to_next_inplace(out)
        out.scale = self.scale  # scales after rescale differ only by q_i/2^40 rounding
        return out

    def mod_switch_to(self, ct, target):
        out = seal.Ciphertext()
        self.evaluator.mod_switch_to(ct, target.parms_id(), out)
        return out

    def run(self, warmup, runs):
        ev = self.evaluator
        # Fixed operands, prepared once. Non-inplace calls keep them intact.
        c_b = self.enc(BALANCE)
        c_top = self.enc(TOPUP)
        c_q = self.enc(QUANTITY)
        c_p = self.enc(PRODUCT["price"])
        c_d = self.enc(1 - DISCOUNT["percent"])
        c_k = self.enc(DISCOUNT["fixed"])

        raw = seal.Ciphertext()
        ev.multiply(c_p, c_q, raw)                         # size-3 ciphertext
        relined = seal.Ciphertext()
        ev.relinearize(raw, self.rk, relined)
        c_u = self.mul_relin_rescale(c_p, c_q)              # level L-1
        c_d_aligned = self.mod_switch_to(c_d, c_u)
        c_v = self.mul_relin_rescale(c_u, c_d_aligned)      # level L-2
        c_k_aligned = self.mod_switch_to(c_k, c_v)
        c_t = seal.Ciphertext()
        ev.sub(c_v, c_k_aligned, c_t)
        c_b_aligned = self.mod_switch_to(c_b, c_t)

        def out():
            return (seal.Ciphertext(),)

        ops = {
            # Topup
            "topup.add": (lambda o: ev.add(c_b, c_top, o), out),
            # Transact, Algorithm 1 lines 2-8
            "transact.enc_pk(catalog_value)": (lambda: self.enc(PRODUCT["price"]), lambda: ()),
            "transact.mult": (lambda o: ev.multiply(c_p, c_q, o), out),
            "transact.relinearize": (lambda o: ev.relinearize(raw, self.rk, o), out),
            "transact.rescale": (lambda o: ev.rescale_to_next(relined, o), out),
            "transact.mod_switch_align": (lambda o: ev.mod_switch_to(c_d, c_u.parms_id(), o), out),
            "transact.sub_fixed_discount": (lambda o: ev.sub(c_v, c_k_aligned, o), out),
            "transact.sub_balance": (lambda o: ev.sub(c_b_aligned, c_t, o), out),
            "transact.full_algorithm_1": (self._full_transact(c_b, c_q), lambda: ()),
        }
        return {name: measure(fn, setup, warmup, runs) for name, (fn, setup) in ops.items()}

    def _full_transact(self, c_b, c_q):
        def run():
            c_p = self.enc(PRODUCT["price"])
            c_d = self.enc(1 - DISCOUNT["percent"])
            c_k = self.enc(DISCOUNT["fixed"])
            c_u = self.mul_relin_rescale(c_p, c_q)
            c_v = self.mul_relin_rescale(c_u, self.mod_switch_to(c_d, c_u))
            c_t = seal.Ciphertext()
            self.evaluator.sub(c_v, self.mod_switch_to(c_k, c_v), c_t)
            c_new = seal.Ciphertext()
            self.evaluator.sub(self.mod_switch_to(c_b, c_t), c_t, c_new)
            return c_t, c_new
        return run

    def key_sizes(self):
        sizes = {}
        with tempfile.TemporaryDirectory() as tmp:
            for name, obj in (("public_key (SEAL)", self.pk), ("relin_key (SEAL)", self.rk)):
                path = os.path.join(tmp, name.split()[0])
                obj.save(path)
                sizes[name] = os.path.getsize(path)
        return sizes


# ------------------------------------------------------------------ TenSEAL / server code

def make_tenseal(profile):
    ctx = ts.context(
        ts.SCHEME_TYPE.CKKS,
        profile["poly_modulus_degree"],
        coeff_mod_bit_sizes=profile["coeff_mod_bit_sizes"],
    )
    ctx.global_scale = profile["global_scale"]
    ctx.generate_relin_keys()
    public_bytes = ctx.serialize(
        save_public_key=True, save_secret_key=False,
        save_relin_keys=True, save_galois_keys=False,
    )
    return ctx, public_bytes


def run_server_code(profile, warmup, runs):
    secret_ctx, public_bytes = make_tenseal(profile)
    public_b64 = encode_b64(public_bytes)
    server_ctx = evaluator.load_public_context(public_b64)

    balance_bytes = ts.ckks_vector(secret_ctx, [BALANCE]).serialize()
    topup_bytes = ts.ckks_vector(secret_ctx, [TOPUP]).serialize()
    quantity_bytes = ts.ckks_vector(secret_ctx, [QUANTITY]).serialize()
    metadata_bytes = ts.ckks_vector(secret_ctx, [1, QUANTITY, DISCOUNT["discount_id"]]).serialize()
    topup_b64, quantity_b64 = encode_b64(topup_bytes), encode_b64(quantity_bytes)

    def load(data):
        return ts.ckks_vector_from(server_ctx, data)

    def handler_topup():
        bal = evaluator.load_ct(server_ctx, encode_b64(balance_bytes))
        amt = evaluator.load_ct(server_ctx, encode_b64(decode_b64(topup_b64)))
        return evaluator.add_balance(server_ctx, bal, amt).serialize()

    def handler_transact():
        q = evaluator.load_ct(server_ctx, encode_b64(decode_b64(quantity_b64)))
        bal = evaluator.load_ct(server_ctx, encode_b64(balance_bytes))
        bill, new_bal = evaluator.evaluate_bill(server_ctx, q, PRODUCT, DISCOUNT, bal)
        return bill.serialize(), new_bal.serialize()

    samples = {
        "server_code.add_balance": measure(
            lambda b, a: evaluator.add_balance(server_ctx, b, a),
            lambda: (load(balance_bytes), load(topup_bytes)), warmup, runs),
        "server_code.evaluate_bill": measure(
            lambda q, b: evaluator.evaluate_bill(server_ctx, q, PRODUCT, DISCOUNT, b),
            lambda: (load(quantity_bytes), load(balance_bytes)), warmup, runs),
        "server_code.topup_handler_compute": measure(handler_topup, lambda: (), warmup, runs),
        "server_code.transact_handler_compute": measure(handler_transact, lambda: (), warmup, runs),
    }

    # Correctness check (test side only, never sent to the server).
    bill, new_bal = evaluator.evaluate_bill(
        server_ctx, load(quantity_bytes), PRODUCT, DISCOUNT, load(balance_bytes))
    bill_bytes, new_bal_bytes = bill.serialize(), new_bal.serialize()
    check = {
        "bill_reference": 22000,
        "bill_decrypted": ts.ckks_vector_from(secret_ctx, bill_bytes).decrypt()[0],
        "balance_reference": 78000,
        "balance_decrypted": ts.ckks_vector_from(secret_ctx, new_bal_bytes).decrypt()[0],
    }

    params_only = secret_ctx.serialize(
        save_public_key=False, save_secret_key=False,
        save_relin_keys=False, save_galois_keys=False,
    )
    pk_only = secret_ctx.serialize(
        save_public_key=True, save_secret_key=False,
        save_relin_keys=False, save_galois_keys=False,
    )
    artifacts = {
        "params (TenSEAL context, no keys)": len(params_only),
        "public context pk only": len(pk_only),
        "public context pk+rk (stored by server)": len(public_bytes),
        "rk (difference pk+rk - pk only)": len(public_bytes) - len(pk_only),
        "ciphertext balance (fresh, level L)": len(balance_bytes),
        "ciphertext topup amount": len(topup_bytes),
        "ciphertext quantity": len(quantity_bytes),
        "ciphertext metadata (3 slots)": len(metadata_bytes),
        "ciphertext bill (after 2 mults)": len(bill_bytes),
        "ciphertext balance (after transact)": len(new_bal_bytes),
    }
    return samples, artifacts, check


# ------------------------------------------------------------------ main

def b64_len(n):
    return 4 * math.ceil(n / 3)


def environment():
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "os": platform.platform(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
        "python": sys.version.split()[0],
        "implementation": platform.python_implementation(),
        "tenseal": ts.__version__,
        "timer": "time.perf_counter_ns",
        "percentile_method": "nearest-rank, position ceil(0.95 n), 1-based",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=int, default=30)
    parser.add_argument("--warmup", type=int, default=5)
    args = parser.parse_args()

    RESULTS_DIR.mkdir(exist_ok=True)
    env = environment()
    summary_rows, size_rows = [], []

    for name, profile in sorted(load_profiles().items()):
        print(f"== {name}: N={profile['poly_modulus_degree']} "
              f"chain={profile['coeff_mod_bit_sizes']} scale=2^{int(math.log2(profile['global_scale']))}")
        seal_bench = SealBench(profile)
        samples = seal_bench.run(args.warmup, args.runs)
        server_samples, artifacts, check = run_server_code(profile, args.warmup, args.runs)
        samples.update(server_samples)
        artifacts.update(seal_bench.key_sizes())

        for op, values in samples.items():
            stats = summarize(values)
            summary_rows.append({"profile": name, "operation": op, **stats})
            print(f"  {op:40s} median {stats['median_ms']:9.3f} ms   p95 {stats['p95_ms']:9.3f} ms")
        for artifact, size in artifacts.items():
            size_rows.append({
                "profile": name, "artifact": artifact,
                "binary_bytes": size, "binary_kib": round(size / 1024, 2),
                "base64_bytes": b64_len(size), "base64_kib": round(b64_len(size) / 1024, 2),
            })
        print(f"  check: bill {check['bill_decrypted']:.6f} (ref 22000), "
              f"balance {check['balance_decrypted']:.6f} (ref 78000)")

        (RESULTS_DIR / f"server_raw_{name}.json").write_text(json.dumps({
            "environment": env,
            "profile": profile,
            "warmup": args.warmup,
            "runs": args.runs,
            "inputs": {"price": PRODUCT["price"], "quantity": QUANTITY,
                       "discount": DISCOUNT, "balance": BALANCE, "topup": TOPUP},
            "samples_ns": samples,
            "artifact_sizes_bytes": artifacts,
            "correctness_check": check,
        }, indent=2), encoding="utf-8")

    with (RESULTS_DIR / "server_summary.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(summary_rows[0]))
        writer.writeheader()
        writer.writerows(summary_rows)
    with (RESULTS_DIR / "server_artifact_sizes.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(size_rows[0]))
        writer.writeheader()
        writer.writerows(size_rows)
    (RESULTS_DIR / "environment.json").write_text(json.dumps(env, indent=2), encoding="utf-8")
    print(f"\nResults written to {RESULTS_DIR}")


if __name__ == "__main__":
    main()
