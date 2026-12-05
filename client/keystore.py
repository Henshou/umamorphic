"""Native CryptoClient keystore and key archive management."""

import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import uuid
import zipfile
from collections.abc import Callable
from pathlib import Path

from crypto import CryptoClient
from crypto.serialization import read_bytes, to_base64, write_bytes

from .readings import profile_for_context, profile_to_config

FILE_NAMES = (
    "private_context.bin",
    "public_context.bin",
    "params.json",
)
MAX_ARCHIVE_SIZE = 50 * 1024 * 1024
USER_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
KEY_STATUS_VALID = "valid"
KEY_STATUS_NEEDS_IMPORT = "needs_import"


def validate_user_id(user_id: str) -> str:
    if not isinstance(user_id, str) or not USER_ID_PATTERN.fullmatch(user_id):
        raise ValueError("Invalid user_id")
    return user_id


def user_directory(root: str | Path, user_id: str) -> Path:
    validate_user_id(user_id)
    base = Path(root).expanduser().resolve()
    directory = (base / user_id).resolve()
    if directory.parent != base:
        raise ValueError("User directory escapes the keystore")
    return directory


def list_users(root: str | Path) -> list[str]:
    base = Path(root).expanduser()
    if not base.exists():
        return []
    return sorted(
        child.name
        for child in base.iterdir()
        if child.is_dir() and USER_ID_PATTERN.fullmatch(child.name)
    )


def _write_profile(
    directory: Path,
    profile: str,
    key_status: str = KEY_STATUS_VALID,
) -> None:
    write_bytes(
        directory / "profile.json",
        json.dumps(
            {"profile": profile, "key_status": key_status},
            indent=2,
        ).encode("utf-8"),
    )


def _read_profile_data(directory: Path) -> dict:
    try:
        data = json.loads(read_bytes(directory / "profile.json").decode("utf-8"))
    except Exception as exc:
        raise ValueError("Missing or invalid profile.json") from exc
    if not isinstance(data, dict):
        raise TypeError("Invalid profile.json")
    return data


def _read_profile(directory: Path) -> str:
    data = _read_profile_data(directory)
    profile = data.get("profile")
    if not isinstance(profile, str):
        raise TypeError("Invalid profile.json")
    return profile


def account_key_status(root: str | Path, user_id: str) -> str:
    directory = user_directory(root, user_id)
    if not directory.is_dir():
        raise FileNotFoundError(f"No local keystore for {user_id}")
    status = _read_profile_data(directory).get("key_status", KEY_STATUS_VALID)
    if status not in (KEY_STATUS_VALID, KEY_STATUS_NEEDS_IMPORT):
        raise ValueError("Invalid key status in profile.json")
    return status


def mark_keys_needing_import(root: str | Path, user_id: str) -> None:
    directory = user_directory(root, user_id)
    profile = _read_profile(directory)
    _write_profile(directory, profile, KEY_STATUS_NEEDS_IMPORT)


def _verify_profile(directory: Path, crypto_client: CryptoClient) -> str:
    profile = _read_profile(directory)
    expected = profile_to_config(profile)
    config = crypto_client.config
    if (
        config.poly_modulus_degree != expected.poly_modulus_degree
        or config.coeff_mod_bit_sizes != expected.coeff_mod_bit_sizes
        or config.global_scale_bits != expected.global_scale_bits
    ):
        raise ValueError("Profile and account parameters do not match")
    if profile_for_context(config) != profile:
        raise ValueError("Profile mismatch")
    return profile


def _set_key_id(crypto_client: CryptoClient, directory: Path) -> None:
    public_context = read_bytes(directory / "public_context.bin")
    crypto_client.key_id = hashlib.sha256(public_context).hexdigest()


def create_account_keys(
    root: str | Path, user_id: str, profile: str
) -> CryptoClient:
    validate_user_id(user_id)
    directory = user_directory(root, user_id)
    if directory.exists():
        raise FileExistsError("Local account keys already exist")
    directory.mkdir(parents=True, exist_ok=False)
    try:
        client = CryptoClient.create_account(
            directory,
            profile_to_config(profile),
            user_id=user_id,
        )
        _set_key_id(client, directory)
        _write_profile(directory, profile)
        _verify_profile(directory, client)
        return client
    except Exception:
        shutil.rmtree(directory)
        raise


def load_account_keys(
    root: str | Path, user_id: str
) -> tuple[CryptoClient, str]:
    validate_user_id(user_id)
    directory = user_directory(root, user_id)
    if not directory.is_dir():
        raise FileNotFoundError(f"No local keystore for {user_id}")
    client = CryptoClient.load_account(directory, user_id=user_id)
    _set_key_id(client, directory)
    profile = _verify_profile(directory, client)
    return client, profile


def export_archive(root: str | Path, user_id: str) -> bytes:
    directory = user_directory(root, user_id)
    load_account_keys(root, user_id)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in FILE_NAMES:
            archive.writestr(name, read_bytes(directory / name))
    if output.tell() > MAX_ARCHIVE_SIZE:
        raise ValueError("Key archive is too large")
    return output.getvalue()


def import_archive(
    root: str | Path,
    user_id: str,
    archive_bytes: bytes,
    expected_profile: str | None = None,
    verify_public_key: Callable[[str], bool] | None = None,
) -> tuple[CryptoClient, str]:
    validate_user_id(user_id)
    if not isinstance(archive_bytes, bytes):
        raise TypeError("Key archive must be bytes")
    if len(archive_bytes) > MAX_ARCHIVE_SIZE:
        raise ValueError("Key archive is too large")

    base = Path(root).expanduser().resolve()
    base.mkdir(parents=True, exist_ok=True)
    destination = user_directory(base, user_id)
    replace_existing = False
    if destination.exists():
        if not destination.is_dir():
            raise FileExistsError("Local account keys already exist")
        account_key_status(base, user_id)
        if verify_public_key is None:
            raise ValueError(
                "Existing local keys can only be replaced after server verification"
            )
        replace_existing = True

    with tempfile.TemporaryDirectory(prefix=".umamorphic-import-", dir=str(base)) as temp:
        temp_dir = Path(temp)
        try:
            with zipfile.ZipFile(io.BytesIO(archive_bytes), "r") as archive:
                names = archive.namelist()
                if set(names) != set(FILE_NAMES) or len(names) != len(FILE_NAMES):
                    raise ValueError("Key archive must contain exactly the required files")
                total = 0
                for name in names:
                    if name not in FILE_NAMES or name.startswith(("/", "\\")):
                        raise ValueError("Invalid archive file name")
                    info = archive.getinfo(name)
                    if info.file_size < 0 or info.file_size > MAX_ARCHIVE_SIZE:
                        raise ValueError("Invalid archive member size")
                    total += info.file_size
                    if total > MAX_ARCHIVE_SIZE:
                        raise ValueError("Key archive is too large")
                    data = archive.read(name)
                    write_bytes(
                        temp_dir / name,
                        data,
                        private=(name == "private_context.bin"),
                    )
        except (zipfile.BadZipFile, OSError) as exc:
            raise ValueError("Invalid key archive") from exc

        try:
            client = CryptoClient.load_account(temp_dir, user_id=user_id)
        except (KeyError, TypeError) as exc:
            raise ValueError("Invalid key archive") from exc
        profile = profile_for_context(client.config)
        if expected_profile is not None and expected_profile != profile:
            raise ValueError("Imported profile mismatch")
        _write_profile(temp_dir, profile)
        _verify_profile(temp_dir, client)
        if verify_public_key is not None and not verify_public_key(
            to_base64(read_bytes(temp_dir / "public_context.bin"))
        ):
            raise ValueError("Imported public key does not match the server account")
        backup = None
        if replace_existing:
            backup = base / f".umamorphic-backup-{uuid.uuid4().hex}"
            os.replace(destination, backup)
        try:
            os.replace(temp_dir, destination)
        except Exception:
            if backup is not None:
                os.replace(backup, destination)
            raise
        if backup is not None:
            shutil.rmtree(backup)
    return load_account_keys(base, user_id)
