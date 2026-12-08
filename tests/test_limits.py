"""U07-U10: multiplicative depth limit, invalid payloads, foreign evaluation keys.

Decryption happens only with test-side secret keys; nothing decrypted is sent
back to the server. U07 records per-stage level/scale to tests/results/.
"""

import base64
import json
import math
from pathlib import Path

import pytest
import tenseal as ts
from fastapi.testclient import TestClient

from server.app import create_app
from server.evaluator import ciphertext_level_scale
from server.validators import load_profiles


RESULTS_DIR = Path(__file__).resolve().parent / "results"
PROFILES = load_profiles()
TOLERANCE = 1.0  # accepted absolute error for money values in these tests


# ---------------------------------------------------------------- helpers

def make_keys(profile_name="profile_A"):
    profile = PROFILES[profile_name]
    ctx = ts.context(
        ts.SCHEME_TYPE.CKKS,
        profile["poly_modulus_degree"],
        coeff_mod_bit_sizes=profile["coeff_mod_bit_sizes"],
    )
    ctx.global_scale = profile["global_scale"]
    ctx.generate_relin_keys()
    public = ts.context_from(public_bytes(ctx))
    return ctx, public


def public_bytes(ctx):
    return ctx.serialize(
        save_public_key=True,
        save_secret_key=False,
        save_relin_keys=True,
        save_galois_keys=False,
    )


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def enc(ctx, values) -> str:
    return b64(ts.ckks_vector(ctx, values).serialize())


def dec(ctx, value_b64: str) -> list[float]:
    return ts.ckks_vector_from(ctx, base64.b64decode(value_b64)).decrypt()


def activate(client, ctx, user, balance):
    response = client.post(
        "/activate",
        json={
            "user_id": user,
            "context_b64": b64(public_bytes(ctx)),
            "balance_ct_b64": enc(ctx, [balance]),
        },
    )
    assert response.status_code == 201, response.text


def snapshot(client, user):
    """Raw stored state, used to prove a rejected request changed nothing."""
    db = client.app.state.database
    return bytes(db.get_account(user)["balance_ct"]), len(db.transactions(user))


@pytest.fixture
def client(tmp_path):
    return TestClient(create_app(tmp_path / "store.sqlite3"))


@pytest.fixture
def alice(client):
    ctx, _ = make_keys()
    activate(client, ctx, "alice", 100000)
    return ctx


# ---------------------------------------------------------------- U07

@pytest.mark.parametrize("profile_name", sorted(PROFILES))
def test_u07_multiplicative_depth_limit(profile_name):
    """Chain ct x ct multiplications until the library refuses.

    Usable depth equals the number of middle primes in the modulus chain.
    Every stage records chain index, scale, decrypted value and error.
    """
    ctx, _ = make_keys(profile_name)
    expected_depth = len(PROFILES[profile_name]["coeff_mod_bit_sizes"]) - 2
    factor = 1.5
    acc = ts.ckks_vector(ctx, [factor])
    mul = ts.ckks_vector(ctx, [factor])
    reference = factor
    stages = [{
        "stage": 0,
        **ciphertext_level_scale(acc),
        "reference": reference,
        "decrypted": acc.decrypt()[0],
    }]
    refusal = None
    for stage in range(1, expected_depth + 3):
        try:
            acc = acc * mul
        except Exception as exc:  # library refusal is the expected outcome
            refusal = {"stage": stage, "error": f"{type(exc).__name__}: {exc}"}
            break
        reference *= factor
        value = acc.decrypt()[0]
        stages.append({
            "stage": stage,
            **ciphertext_level_scale(acc),
            "reference": reference,
            "decrypted": value,
            "abs_error": abs(value - reference),
            "rel_error": abs(value - reference) / abs(reference),
        })

    RESULTS_DIR.mkdir(exist_ok=True)
    (RESULTS_DIR / f"u07_depth_{profile_name}.json").write_text(
        json.dumps({"profile": profile_name, "stages": stages, "refusal": refusal}, indent=2),
        encoding="utf-8",
    )

    successful = len(stages) - 1
    assert successful == expected_depth, stages
    assert refusal is not None and refusal["stage"] == expected_depth + 1
    for record in stages[1:]:
        assert record["rel_error"] < 1e-4
        assert math.isclose(record["scale"], PROFILES[profile_name]["global_scale"], rel_tol=1e-6)
    assert stages[-1]["chain_index"] == 0


def test_u07_transaction_fits_inside_depth_budget(client, alice):
    """The billing flow (2 multiplications) succeeds on the smaller profile."""
    response = client.post(
        "/transact",
        json={
            "user_id": "alice",
            "product_id": 1,
            "discount_code": "COMBO",
            "quantity_ct_b64": enc(alice, [2]),
            "metadata_ct_b64": enc(alice, [1, 2, 3]),
        },
    )
    assert response.status_code == 201, response.text
    assert dec(alice, response.json()["bill_ct_b64"])[0] == pytest.approx(22000, abs=TOLERANCE)


# ---------------------------------------------------------------- U08

@pytest.mark.parametrize(
    "path, body",
    [
        ("/topup", "not json at all"),
        ("/topup", "{\"user_id\": \"alice\", "),
        ("/transact", "[1, 2, 3]"),
    ],
)
def test_u08_malformed_json_returns_400(client, alice, path, body):
    before = snapshot(client, "alice")
    response = client.post(path, content=body, headers={"Content-Type": "application/json"})
    assert response.status_code == 400
    assert snapshot(client, "alice") == before


@pytest.mark.parametrize(
    "overrides",
    [
        {"product_id": "1"},              # string instead of int
        {"product_id": 1.0},              # float instead of int
        {"quantity_ct_b64": 2},           # number instead of Base64 string
        {"user_id": ""},                  # empty user id
        {"unexpected": "field"},          # extra field
        {"metadata_ct_b64": None},        # null ciphertext
    ],
)
def test_u08_wrong_types_return_400(client, alice, overrides):
    body = {
        "user_id": "alice",
        "product_id": 1,
        "quantity_ct_b64": enc(alice, [1]),
        "metadata_ct_b64": enc(alice, [1, 1, 0]),
    }
    body.update(overrides)
    before = snapshot(client, "alice")
    response = client.post("/transact", json=body)
    assert response.status_code == 400, response.text
    assert snapshot(client, "alice") == before


def test_u08_missing_field_returns_400(client, alice):
    before = snapshot(client, "alice")
    response = client.post("/topup", json={"user_id": "alice"})
    assert response.status_code == 400
    assert snapshot(client, "alice") == before


@pytest.mark.parametrize(
    "bad_b64",
    [
        "!!!not-base64!!!",
        "QUJD=",                                   # bad padding
        "aGVsbG8gd29ybGQ" + "\n" + "=",           # embedded newline
        b64(b"this is valid base64 but not a ciphertext"),
        b64(b"\x00" * 64),
    ],
)
def test_u08_invalid_base64_or_unloadable_object_returns_400(client, alice, bad_b64):
    before = snapshot(client, "alice")
    topup = client.post("/topup", json={"user_id": "alice", "amount_ct_b64": bad_b64})
    transact = client.post(
        "/transact",
        json={
            "user_id": "alice",
            "product_id": 1,
            "quantity_ct_b64": bad_b64,
            "metadata_ct_b64": enc(alice, [1, 1, 0]),
        },
    )
    assert topup.status_code == 400
    assert transact.status_code == 400
    assert snapshot(client, "alice") == before


def test_u08_ciphertext_from_other_parameter_profile_returns_400(client, alice):
    other_ctx, _ = make_keys("profile_B")
    before = snapshot(client, "alice")
    response = client.post(
        "/topup", json={"user_id": "alice", "amount_ct_b64": enc(other_ctx, [500])}
    )
    assert response.status_code == 400
    assert snapshot(client, "alice") == before


def test_u08_wrong_metadata_slot_count_returns_400(client, alice):
    before = snapshot(client, "alice")
    response = client.post(
        "/transact",
        json={
            "user_id": "alice",
            "product_id": 1,
            "quantity_ct_b64": enc(alice, [1]),
            "metadata_ct_b64": enc(alice, [1, 1]),
        },
    )
    assert response.status_code == 400
    assert snapshot(client, "alice") == before


def test_u08_unknown_product_or_discount_returns_400(client, alice):
    before = snapshot(client, "alice")
    base = {
        "user_id": "alice",
        "quantity_ct_b64": enc(alice, [1]),
        "metadata_ct_b64": enc(alice, [1, 1, 0]),
    }
    assert client.post("/transact", json={**base, "product_id": 999}).status_code == 400
    assert client.post(
        "/transact", json={**base, "product_id": 1, "discount_code": "FREE"}
    ).status_code == 400
    assert snapshot(client, "alice") == before


def test_u08_flipped_byte_inside_compressed_ciphertext_is_rejected(client, alice):
    """A byte flip in the compressed body breaks deserialization -> 400."""
    raw = bytearray(ts.ckks_vector(alice, [500]).serialize())
    raw[len(raw) // 2] ^= 0xFF
    before = snapshot(client, "alice")
    response = client.post("/topup", json={"user_id": "alice", "amount_ct_b64": b64(bytes(raw))})
    assert response.status_code == 400
    assert snapshot(client, "alice") == before


def test_u08_valid_but_forged_ciphertext_is_not_detected(client, alice):
    """Format validation is not integrity protection.

    Anyone holding the public context (including the server) can produce a
    well-formed ciphertext. The server accepts it and the client decrypts a
    manipulated balance without any error.
    """
    db = client.app.state.database
    public_ctx = ts.context_from(base64.b64decode(db.get_account("alice")["context_b64"]))

    # 1) Forged topup encrypted with the victim's *public* key only.
    forged = b64(ts.ckks_vector(public_ctx, [1_000_000]).serialize())
    response = client.post("/topup", json={"user_id": "alice", "amount_ct_b64": forged})
    assert response.status_code == 200
    assert dec(alice, response.json()["balance_ct_b64"])[0] == pytest.approx(1_100_000, abs=TOLERANCE)

    # 2) Server-side substitution of the stored balance ciphertext.
    replacement = ts.ckks_vector(public_ctx, [0.0]).serialize()
    connection = db.connect()
    try:
        connection.execute(
            "UPDATE accounts SET balance_ct = ? WHERE user_id = ?", (replacement, "alice")
        )
    finally:
        connection.close()
    balance = client.get("/balance/alice")
    assert balance.status_code == 200
    assert dec(alice, balance.json()["balance_ct_b64"])[0] == pytest.approx(0, abs=TOLERANCE)


# ---------------------------------------------------------------- U09

def test_u09_relin_key_from_other_keypair_gives_wrong_result():
    """Isolated evaluation: Alice's ciphertexts relinearized with Bob's rk.

    Same parameters, so the library loads everything without complaint, but
    the relinearized product no longer decrypts to the reference value.
    """
    alice_ctx, _ = make_keys()
    bob_ctx, bob_public = make_keys()
    price = ts.ckks_vector(alice_ctx, [12500]).serialize()
    quantity = ts.ckks_vector(alice_ctx, [2]).serialize()

    # Evaluate inside Bob's public context -> Bob's relinearization key is used.
    bob_public.auto_relin = True
    bob_public.auto_rescale = True
    product = ts.ckks_vector_from(bob_public, price) * ts.ckks_vector_from(bob_public, quantity)

    observed = ts.ckks_vector_from(alice_ctx, product.serialize()).decrypt()[0]
    assert abs(observed - 25000) > 1000, observed

    # Control: Alice's own relinearization key gives the correct value.
    correct = ts.ckks_vector_from(alice_ctx, price) * ts.ckks_vector_from(alice_ctx, quantity)
    assert correct.decrypt()[0] == pytest.approx(25000, abs=TOLERANCE)


def test_u09_foreign_ciphertext_accepted_by_server_but_bill_is_garbage(client):
    """Server cannot tell which key encrypted a ciphertext with matching params."""
    alice_ctx, _ = make_keys()
    bob_ctx, _ = make_keys()
    activate(client, bob_ctx, "bob", 100000)
    response = client.post(
        "/transact",
        json={
            "user_id": "bob",
            "product_id": 1,
            "quantity_ct_b64": enc(alice_ctx, [2]),      # encrypted under Alice's key
            "metadata_ct_b64": enc(alice_ctx, [1, 2, 0]),
        },
    )
    assert response.status_code == 201
    bill_for_bob = dec(bob_ctx, response.json()["bill_ct_b64"])[0]
    bill_for_alice = dec(alice_ctx, response.json()["bill_ct_b64"])[0]
    assert abs(bill_for_bob - 25000) > 1000
    assert abs(bill_for_alice - 25000) > 1000


# ---------------------------------------------------------------- U10

def test_u10_inactive_account_returns_404_for_all_services(client):
    ctx, _ = make_keys()
    assert client.get("/balance/ghost").status_code == 404
    assert client.get("/transactions/ghost").status_code == 404
    assert client.post(
        "/topup", json={"user_id": "ghost", "amount_ct_b64": enc(ctx, [100])}
    ).status_code == 404
    assert client.post(
        "/transact",
        json={
            "user_id": "ghost",
            "product_id": 1,
            "quantity_ct_b64": enc(ctx, [1]),
            "metadata_ct_b64": enc(ctx, [1, 1, 0]),
        },
    ).status_code == 404
