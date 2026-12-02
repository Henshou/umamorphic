"""Client integration tests against a live HTTP server."""

import base64
import io
import json
import socket
import threading
import time
from decimal import Decimal
import zipfile

import pytest
import tenseal as ts
import uvicorn
from fastapi.testclient import TestClient

from client.service import create_app as create_client_app
from client import readings
from crypto import CryptoClient
from server.app import create_app as create_server_app


@pytest.fixture
def live_server(tmp_path):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    server = uvicorn.Server(
        uvicorn.Config(
            create_server_app(tmp_path / "live-store.sqlite3"),
            host="127.0.0.1",
            port=port,
            log_level="critical",
            access_log=False,
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started and thread.is_alive() and time.monotonic() < deadline:
        time.sleep(0.02)
    if not server.started:
        server.should_exit = True
        thread.join(timeout=3)
        pytest.fail("Live store server did not start")
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(timeout=10)


def decode_scalar(context, ciphertext_b64):
    ciphertext = base64.b64decode(ciphertext_b64, validate=True)
    return ts.ckks_vector_from(context, ciphertext).decrypt()[0]


def error_metrics(reference: Decimal, observed: Decimal | float) -> tuple[Decimal, Decimal | None]:
    """Return absolute/relative errors; relative error is undefined at zero."""
    measured = observed if isinstance(observed, Decimal) else Decimal(str(observed))
    absolute = abs(reference - measured)
    relative = None if reference == 0 else absolute / abs(reference)
    return absolute, relative


def _client(remote_url, keystore_path):
    return TestClient(create_client_app(remote_url, keystore_path))


def _activate(client, user_id="alice", profile="profile_A", balance=100000):
    response = client.post(
        "/activate",
        json={
            "user_id": user_id,
            "profile": profile,
            "key_mode": "generate",
            "initial_balance": balance,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_activate_defaults_to_profile_a(live_server, tmp_path):
    with _client(live_server, tmp_path / "keys") as local:
        assert local.get("/accounts").json()["accounts"] == []

        response = local.post(
            "/activate",
            json={"user_id": "default-profile", "key_mode": "generate"},
        )
        assert response.status_code == 201, response.text
        assert local.app.state.accounts["default-profile"].profile == "profile_A"
        local_account = next(
            account
            for account in local.get("/accounts").json()["accounts"]
            if account["user_id"] == "default-profile"
        )
        assert local_account["local_keys"] is True


def test_live_end_to_end_reference_flow_and_history(live_server, tmp_path):
    with _client(live_server, tmp_path / "keys") as local:
        _activate(local)
        original_context = local.app.state.accounts["alice"].crypto.context
        duplicate = local.post(
            "/activate",
            json={
                "user_id": "alice",
                "profile": "profile_A",
                "key_mode": "generate",
                "initial_balance": 0,
            },
        )
        assert duplicate.status_code == 409
        assert (
            local.app.state.accounts["alice"].crypto.context.seal_context().data.key_context_data().parms_id()
            == original_context.seal_context().data.key_context_data().parms_id()
        )
        response = local.post(
            "/checkout",
            json={
                "user_id": "alice",
                "product_id": 1,
                "quantity": 2,
                "discount_code": "COMBO",
            },
        )
        assert response.status_code == 201, response.text
        result = response.json()
        assert result["bill"]["rounded"] == pytest.approx(22000, abs=1)
        assert result["balance"]["rounded"] == pytest.approx(78000, abs=1)
        assert len(result["bill"]["ciphertext_preview"]) == 60
        assert isinstance(result["bill"]["raw"], float)

        history = local.get("/history/alice")
        assert history.status_code == 200
        transaction = history.json()["transactions"][0]
        assert transaction["product"] == "Notebook"
        assert transaction["quantity"] == 2
        assert transaction["discount_code"] == "COMBO"
        assert transaction["bill"]["rounded"] == pytest.approx(22000, abs=1)

        topup = local.post("/topup", json={"user_id": "alice", "amount": 12.5})
        assert topup.status_code == 200
        assert topup.json()["balance"]["rounded"] == pytest.approx(78012.5, abs=1)
        assert topup.json()["amount"]["raw"] == pytest.approx(12.5, abs=0.01)


def test_restart_reloads_same_keys_and_import_export(live_server, tmp_path):
    key_path = tmp_path / "persistent-keys"
    with _client(live_server, key_path) as first:
        _activate(first, balance=3210)
        first.post("/topup", json={"user_id": "alice", "amount": 20})
        archive = first.post("/keys/export/alice")
        assert archive.status_code == 200
        assert archive.headers["content-type"].startswith("application/zip")
        with zipfile.ZipFile(io.BytesIO(archive.content)) as key_archive:
            assert set(key_archive.namelist()) == {
                "params.json",
                "private_context.bin",
                "public_context.bin",
            }
            params = json.loads(key_archive.read("params.json"))
            assert "poly_modulus_degree" in params
        original_context = first.app.state.accounts["alice"].crypto.context
        original_balance = first.get("/balance/alice").json()["balance"]["raw"]

    with _client(live_server, key_path) as restarted:
        response = restarted.get("/balance/alice")
        assert response.status_code == 200
        assert response.json()["balance"]["raw"] == pytest.approx(original_balance, abs=1)
        assert restarted.app.state.accounts["alice"].crypto.context.has_secret_key()

        recovered_root = tmp_path / "recovered-keys"
        with _client(live_server, recovered_root) as recovered_client:
            imported = recovered_client.post(
                "/keys/import",
                json={
                    "user_id": "alice",
                    "archive_b64": base64.b64encode(archive.content).decode("ascii"),
                },
            )
            assert imported.status_code == 200, imported.text
            recovered = recovered_client.app.state.accounts["alice"].crypto.context
            assert recovered.has_secret_key()
        assert original_context.has_secret_key()


def test_import_rejects_another_accounts_key_and_preserves_balance(
    live_server, tmp_path
):
    with _client(live_server, tmp_path / "source-keys") as source:
        _activate(source, user_id="alice", balance=1000)
        _activate(source, user_id="bob", balance=7000)
        alice_archive = source.post("/keys/export/alice").content
        bob_archive = source.post("/keys/export/bob").content

    with _client(live_server, tmp_path / "recovery-keys") as recovery:
        duplicate = recovery.post(
            "/activate",
            json={"user_id": "alice", "key_mode": "generate"},
        )
        assert duplicate.status_code == 409
        assert (
            recovery.get("/accounts").json()["accounts"][0]["key_status"]
            == "needs_import"
        )

        rejected = recovery.post(
            "/keys/import",
            json={
                "user_id": "alice",
                "archive_b64": base64.b64encode(bob_archive).decode("ascii"),
            },
        )
        assert rejected.status_code == 400
        assert (
            recovery.get("/accounts").json()["accounts"][0]["key_status"]
            == "needs_import"
        )

        restored = recovery.post(
            "/keys/import",
            json={
                "user_id": "alice",
                "archive_b64": base64.b64encode(alice_archive).decode("ascii"),
            },
        )
        assert restored.status_code == 200, restored.text
        assert recovery.get("/balance/alice").json()["balance"]["rounded"] == pytest.approx(
            1000, abs=1
        )

        rejected_after_restore = recovery.post(
            "/keys/import",
            json={
                "user_id": "alice",
                "archive_b64": base64.b64encode(bob_archive).decode("ascii"),
            },
        )
        assert rejected_after_restore.status_code == 400
        assert recovery.get("/balance/alice").json()["balance"]["rounded"] == pytest.approx(
            1000, abs=1
        )


def test_distinct_accounts_have_distinct_keys(live_server, tmp_path):
    with _client(live_server, tmp_path / "keys") as local:
        _activate(local, user_id="alice", balance=1000)
        _activate(local, user_id="bob", balance=7000)
        context_a = local.app.state.accounts["alice"].crypto.context
        context_b = local.app.state.accounts["bob"].crypto.context
        result = local.app.state.api.balance("alice")
        ciphertext = base64.b64decode(result["balance_ct_b64"], validate=True)

        decrypted_by_a = ts.ckks_vector_from(context_a, ciphertext).decrypt()[0]
        assert decrypted_by_a == pytest.approx(1000, abs=1)
        try:
            decrypted_by_b = ts.ckks_vector_from(context_b, ciphertext).decrypt()[0]
        except Exception:
            return
        assert abs(decrypted_by_b - 1000) > 1


def test_crypto_readings_preserve_raw_values_and_flag_unreliable_metadata(tmp_path):
    config = readings.profile_to_config("profile_A")
    client = CryptoClient.create_account(
        tmp_path / "reading-account",
        config,
        "reading-user",
    )
    scalar = readings.read_scalar(
        client,
        client.encrypt(12.345),
    )
    assert scalar.raw == pytest.approx(12.345, abs=0.01)
    assert scalar.rounded == round(scalar.raw, 2)
    metadata = readings.read_metadata(
        client,
        client.encrypt_metadata(1.02, 2, 3),
    )
    assert metadata.raw[0] == pytest.approx(1.02, abs=0.01)
    assert metadata.rounded == [1, 2, 3]
    assert metadata.reliable == [False, True, True]


@pytest.mark.parametrize(
    ("reference", "observed", "expected_absolute", "expected_relative"),
    [
        (Decimal("22000"), Decimal("21999.5"), Decimal("0.5"), Decimal("0.5") / Decimal("22000")),
        (Decimal("0"), Decimal("0.01"), Decimal("0.01"), None),
    ],
)
def test_decimal_error_metrics(reference, observed, expected_absolute, expected_relative):
    absolute, relative = error_metrics(reference, observed)
    assert absolute == expected_absolute
    assert relative == expected_relative
