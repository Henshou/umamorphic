"""End-to-end tests with decryption confined to test-side client keys."""

import base64

import pytest
import tenseal as ts
from fastapi.testclient import TestClient
from server.app import create_app
from server.evaluator import ciphertext_level_scale

PROFILE = {
    "poly_modulus_degree": 8192,
    "coeff_mod_bit_sizes": [50, 40, 40, 40, 48],
}


@pytest.fixture
def client(tmp_path):
    app = create_app(tmp_path / "store.sqlite3")
    return TestClient(app)


@pytest.fixture
def crypto():
    ctx = ts.context(
        ts.SCHEME_TYPE.CKKS,
        PROFILE["poly_modulus_degree"],
        coeff_mod_bit_sizes=PROFILE["coeff_mod_bit_sizes"],
    )
    ctx.global_scale = 2**40
    ctx.generate_relin_keys()
    public = ts.context_from(
        ctx.serialize(
            save_public_key=True,
            save_secret_key=False,
            save_relin_keys=True,
            save_galois_keys=False,
        )
    )
    return ctx, public


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def encrypted(ctx, values):
    return b64(ts.ckks_vector(ctx, values).serialize())


def activate(client, ctx, public, user="alice", balance=100000):
    response = client.post(
        "/activate",
        json={
            "user_id": user,
            "context_b64": b64(
                public.serialize(
                    save_public_key=True,
                    save_secret_key=False,
                    save_relin_keys=True,
                    save_galois_keys=False,
                )
            ),
            "balance_ct_b64": encrypted(ctx, [balance]),
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def decrypt(ctx, value):
    return ts.ckks_vector_from(ctx, base64.b64decode(value)).decrypt()[0]


def test_reference_bill_and_balance(client, crypto):
    ctx, public = crypto
    activate(client, ctx, public)
    result = client.post(
        "/transact",
        json={
            "user_id": "alice",
            "product_id": 1,
            "discount_code": "COMBO",
            "quantity_ct_b64": encrypted(ctx, [2]),
            "metadata_ct_b64": encrypted(ctx, [1, 2, 3]),
        },
    )
    assert result.status_code == 201, result.text
    assert decrypt(ctx, result.json()["bill_ct_b64"]) == pytest.approx(22000, abs=1)
    assert decrypt(ctx, result.json()["balance_ct_b64"]) == pytest.approx(78000, abs=1)


def test_repeated_topup_and_transaction_chain(client, crypto):
    ctx, public = crypto
    activate(client, ctx, public)
    topup = client.post(
        "/topup",
        json={"user_id": "alice", "amount_ct_b64": encrypted(ctx, [10000])},
    )
    assert topup.status_code == 200
    transaction = client.post(
        "/transact",
        json={
            "user_id": "alice",
            "product_id": 2,
            "quantity_ct_b64": encrypted(ctx, [2]),
            "metadata_ct_b64": encrypted(ctx, [2, 2, 0]),
        },
    )
    assert transaction.status_code == 201, transaction.text
    assert decrypt(ctx, transaction.json()["balance_ct_b64"]) == pytest.approx(94000, abs=2)
    assert client.get("/transactions/alice").json()["transactions"][0]["tx_id"] == 1


def test_bad_base64_and_inactive_account_return_400_and_404(client):
    assert client.get("/balance/missing").status_code == 404
    assert client.post(
        "/topup", json={"user_id": "missing", "amount_ct_b64": "!!!"}
    ).status_code == 400
    assert client.post(
        "/topup", json={"user_id": "missing", "amount_ct_b64": 22}
    ).status_code == 400


def test_context_containing_secret_key_is_rejected(client, crypto):
    ctx, _ = crypto
    private = ts.context_from(
        ctx.serialize(
            save_public_key=True,
            save_secret_key=True,
            save_relin_keys=True,
            save_galois_keys=False,
        )
    )
    response = client.post(
        "/activate",
        json={
            "user_id": "alice",
            "context_b64": b64(private.serialize(save_secret_key=True)),
            "balance_ct_b64": encrypted(ctx, [100]),
        },
    )
    assert response.status_code == 400


def test_verify_returns_true_for_registered_public_key(client, crypto):
    ctx, public = crypto
    activate(client, ctx, public)

    response = client.post(
        "/verify",
        json={
            "user_id": "alice",
            "public_key": b64(
                public.serialize(
                    save_public_key=True,
                    save_secret_key=False,
                    save_relin_keys=True,
                    save_galois_keys=False,
                )
            )
        },
    )

    assert response.status_code == 200
    assert response.json() is True


def test_verify_returns_false_for_unregistered_public_key(client, crypto):
    ctx, public = crypto
    activate(client, ctx, public)
    other_ctx = ts.context(
        ts.SCHEME_TYPE.CKKS,
        PROFILE["poly_modulus_degree"],
        coeff_mod_bit_sizes=PROFILE["coeff_mod_bit_sizes"],
    )
    other_ctx.global_scale = 2**40
    other_ctx.generate_relin_keys()
    other_public = ts.context_from(
        other_ctx.serialize(
            save_public_key=True,
            save_secret_key=False,
            save_relin_keys=True,
            save_galois_keys=False,
        )
    )

    response = client.post(
        "/verify",
        json={
            "user_id": "alice",
            "public_key": b64(
                other_public.serialize(
                    save_public_key=True,
                    save_secret_key=False,
                    save_relin_keys=True,
                    save_galois_keys=False,
                )
            )
        },
    )

    assert response.status_code == 200
    assert response.json() is False


def test_verify_rejects_invalid_public_context(client):
    response = client.post(
        "/verify",
        json={"user_id": "alice", "public_key": "not-base64"},
    )

    assert response.status_code == 400


def test_verify_rejects_context_with_secret_key(client, crypto):
    ctx, _ = crypto
    response = client.post(
        "/verify",
        json={
            "user_id": "alice",
            "public_key": b64(
                ctx.serialize(
                    save_public_key=True,
                    save_secret_key=True,
                    save_relin_keys=True,
                    save_galois_keys=False,
                )
            )
        },
    )

    assert response.status_code == 400


def test_failed_history_insert_rolls_back_balance_and_transaction(client, crypto, monkeypatch):
    ctx, public = crypto
    activate(client, ctx, public)
    db = client.app.state.database

    def fail_insert(*_args, **_kwargs):
        raise RuntimeError("simulated history failure")

    monkeypatch.setattr(db, "_insert_transaction", fail_insert)
    client = TestClient(client.app, raise_server_exceptions=False)
    response = client.post(
        "/transact",
        json={
            "user_id": "alice",
            "product_id": 1,
            "quantity_ct_b64": encrypted(ctx, [1]),
            "metadata_ct_b64": encrypted(ctx, [1, 1, 0]),
        },
        # The test checks only storage after the injected server-side failure.
    )
    assert response.status_code == 500
    account = db.get_account("alice")
    assert decrypt(ctx, b64(bytes(account["balance_ct"]))) == pytest.approx(100000, abs=1)
    assert db.transactions("alice") == []


def test_persistence_after_restart(tmp_path, crypto):
    ctx, public = crypto
    path = tmp_path / "persistent.sqlite3"
    first_client = TestClient(create_app(path))
    activate(first_client, ctx, public)
    first_client.post(
        "/topup",
        json={"user_id": "alice", "amount_ct_b64": encrypted(ctx, [2000])},
    )
    restarted_client = TestClient(create_app(path))
    response = restarted_client.get("/balance/alice")
    assert response.status_code == 200
    assert decrypt(ctx, response.json()["balance_ct_b64"]) == pytest.approx(102000, abs=1)


def test_two_accounts_keep_separate_contexts(client, crypto):
    ctx_a, public_a = crypto
    activate(client, ctx_a, public_a, user="alice", balance=1000)

    ctx_b = ts.context(
        ts.SCHEME_TYPE.CKKS,
        PROFILE["poly_modulus_degree"],
        coeff_mod_bit_sizes=PROFILE["coeff_mod_bit_sizes"],
    )
    ctx_b.global_scale = 2**40
    ctx_b.generate_relin_keys()
    public_b = ts.context_from(
        ctx_b.serialize(
            save_public_key=True,
            save_secret_key=False,
            save_relin_keys=True,
            save_galois_keys=False,
        )
    )
    activate(client, ctx_b, public_b, user="bob", balance=7000)

    response = client.post(
        "/topup", json={"user_id": "bob", "amount_ct_b64": encrypted(ctx_b, [100])}
    )
    assert response.status_code == 200
    assert decrypt(ctx_a, client.get("/balance/alice").json()["balance_ct_b64"]) == pytest.approx(
        1000, abs=1
    )
    assert decrypt(ctx_b, response.json()["balance_ct_b64"]) == pytest.approx(7100, abs=1)


def test_ciphertext_report_tracks_two_multiplication_levels(crypto):
    ctx, _ = crypto
    initial = ts.ckks_vector(ctx, [2])
    price = ts.ckks_vector(ctx, [12500])
    factor = ts.ckks_vector(ctx, [0.9])
    level_initial = ciphertext_level_scale(initial)
    first_product = price * initial
    level_first = ciphertext_level_scale(first_product)
    second_product = first_product * factor
    level_second = ciphertext_level_scale(second_product)

    assert level_initial["chain_index"] == level_first["chain_index"] + 1
    assert level_first["chain_index"] == level_second["chain_index"] + 1
    assert level_initial["scale"] == pytest.approx(2**40)
    assert level_second["scale"] == pytest.approx(2**40, rel=1e-6)
