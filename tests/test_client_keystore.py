import io
import json
import zipfile

import pytest

from client import keystore
from crypto import CryptoClient


ARCHIVE_NAMES = {
    "private_context.bin",
    "public_context.bin",
    "params.json",
    "account.json",
    "profile.json",
}


def test_create_reload_and_old_ciphertext(tmp_path):
    root = tmp_path / "keys"
    client = keystore.create_account_keys(root, "U02", "profile_A")
    old_ciphertext = client.encrypt(12345.25)

    reloaded, profile = keystore.load_account_keys(root, "U02")
    assert reloaded.user_id == "U02"
    assert reloaded.key_id == client.key_id
    assert profile == "profile_A"
    assert reloaded.decrypt_scalar(old_ciphertext) == pytest.approx(12345.25, abs=0.01)


def test_archive_roundtrip_and_public_context(tmp_path):
    root = tmp_path / "keys"
    keystore.create_account_keys(root, "alice", "profile_A")
    archive = keystore.export_archive(root, "alice")

    with zipfile.ZipFile(io.BytesIO(archive)) as zf:
        assert set(zf.namelist()) == ARCHIVE_NAMES
        public_b64 = __import__(
            "crypto.serialization", fromlist=["to_base64"]
        ).to_base64(zf.read("public_context.bin"))
        public_context = CryptoClient.import_public_context_b64(public_b64)
        assert not public_context.has_secret_key()

    other = tmp_path / "imported"
    loaded, profile = keystore.import_archive(other, "alice", archive)
    assert loaded.user_id == "alice"
    assert profile == "profile_A"


@pytest.mark.parametrize("kind", ["extra", "missing", "traversal"])
def test_archive_name_validation(tmp_path, kind):
    root = tmp_path / "keys"
    keystore.create_account_keys(root, "alice", "profile_A")
    archive = keystore.export_archive(root, "alice")
    with zipfile.ZipFile(io.BytesIO(archive)) as zf:
        files = {name: zf.read(name) for name in zf.namelist()}
    if kind == "extra":
        files["extra.txt"] = b"x"
    elif kind == "missing":
        files.pop("private_context.bin")
    else:
        files["../escape.bin"] = b"x"
        files.pop("account.json")
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    with pytest.raises(ValueError):
        keystore.import_archive(tmp_path / "imported", "alice", out.getvalue())


def test_wrong_user_tampered_private_and_profile_mismatch(tmp_path):
    root = tmp_path / "keys"
    keystore.create_account_keys(root, "alice", "profile_A")
    archive = keystore.export_archive(root, "alice")

    with pytest.raises(ValueError):
        keystore.import_archive(tmp_path / "wrong", "bob", archive)

    with zipfile.ZipFile(io.BytesIO(archive), "r") as zf:
        files = {name: zf.read(name) for name in zf.namelist()}
    files["private_context.bin"] = b"tampered"
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    with pytest.raises(ValueError):
        keystore.import_archive(tmp_path / "tampered", "alice", out.getvalue())

    files = {name: zf.read(name) for name in zf.namelist()} if False else files
    files["profile.json"] = json.dumps({"profile": "profile_B"}).encode()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    with pytest.raises(ValueError):
        keystore.import_archive(tmp_path / "mismatch", "alice", out.getvalue())
