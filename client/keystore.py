"""Native CryptoClient keystore and key archive management."""

import hashlib
import io
import json
import os
import re
import shutil
import tempfile
import zipfile
from pathlib import Path

from crypto import CKKSConfig, CryptoClient
from crypto.serialization import read_bytes, write_bytes

from .readings import profile_for_context, profile_to_config

FILE_NAMES = (
    "private_context.bin",
    "public_context.bin",
    "params.json",
)
MAX_ARCHIVE_SIZE = 50 * 1024 * 1024
USER_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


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


def _write_profile(directory: Path, profile: str) -> None:
    write_bytes(
        directory / "profile.json",
        json.dumps({"profile": profile}, indent=2).encode("utf-8"),
    )


def _read_profile(directory: Path) -> str:
    try:
        data = json.loads(read_bytes(directory / "profile.json").decode("utf-8"))
    except Exception as exc:
        raise ValueError("Missing or invalid profile.json") from exc
    profile = data.get("profile")
    if not isinstance(profile, str):
        raise TypeError("Invalid profile.json")
    return profile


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


def _load_crypto_client(directory: Path, user_id: str) -> CryptoClient:
    config = CKKSConfig.load(directory / "params.json")
    private_context = CryptoClient.import_private_context(
        read_bytes(directory / "private_context.bin")
    )
    public_context_bytes = read_bytes(directory / "public_context.bin")
    public_context = CryptoClient.import_public_context(public_context_bytes)
    CryptoClient._validate_context_pair(
        private_context=private_context,
        public_context=public_context,
    )
    key_id = hashlib.sha256(public_context_bytes).hexdigest()
    return CryptoClient(
        context=private_context,
        config=config,
        user_id=user_id,
        key_id=key_id,
    )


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
        (directory / "account.json").unlink()
        client.key_id = hashlib.sha256(
            read_bytes(directory / "public_context.bin")
        ).hexdigest()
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
) -> tuple[CryptoClient, str]:
    validate_user_id(user_id)
    if not isinstance(archive_bytes, bytes):
        raise TypeError("Key archive must be bytes")
    if len(archive_bytes) > MAX_ARCHIVE_SIZE:
        raise ValueError("Key archive is too large")

    base = Path(root).expanduser().resolve()
    base.mkdir(parents=True, exist_ok=True)
    destination = user_directory(base, user_id)
    if destination.exists():
        raise FileExistsError("Local account keys already exist")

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
            client = _load_crypto_client(temp_dir, user_id)
        except (KeyError, TypeError) as exc:
            raise ValueError("Invalid key archive") from exc
        profile = profile_for_context(client.config)
        _write_profile(temp_dir, profile)
        _verify_profile(temp_dir, client)
        os.replace(temp_dir, destination)
    return load_account_keys(base, user_id)
