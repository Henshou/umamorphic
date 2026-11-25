"""Local native-format key persistence and safe key archive import/export.

Each user directory contains params.json, secret.key, public.key, relin.key,
and private.context. The native key files are serialized TenSEAL contexts;
params.json records the profile and exact TenSEAL version used.
"""

import io
import json
import os
import re
import zipfile
from pathlib import Path

import tenseal as ts

from . import crypto


FILE_NAMES = (
    "params.json",
    "secret.key",
    "public.key",
    "relin.key",
    "private.context",
)
USER_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_user_id(user_id: str) -> str:
    if not USER_ID_PATTERN.fullmatch(user_id) or user_id in {".", ".."}:
        raise ValueError("user_id must contain only letters, digits, dot, underscore, hyphen")
    return user_id


def user_directory(root: str | Path, user_id: str) -> Path:
    return Path(root).expanduser().resolve() / validate_user_id(user_id)


def _files_for_context(ctx: ts.Context, profile: str) -> dict[str, bytes]:
    if not ctx.has_secret_key():
        raise ValueError("A private context with its secret key is required")
    params = crypto.load_profile(profile)
    files = {
        "params.json": json.dumps(
            {
                **params,
                "tenseal_version": ts.__version__,
            },
            indent=2,
            sort_keys=True,
        ).encode("utf-8"),
        "secret.key": ctx.serialize(
            save_public_key=False,
            save_secret_key=True,
            save_relin_keys=False,
            save_galois_keys=False,
        ),
        "public.key": ctx.serialize(
            save_public_key=True,
            save_secret_key=False,
            save_relin_keys=False,
            save_galois_keys=False,
        ),
        "relin.key": ctx.serialize(
            save_public_key=False,
            save_secret_key=False,
            save_relin_keys=True,
            save_galois_keys=False,
        ),
        "private.context": ctx.serialize(
            save_public_key=True,
            save_secret_key=True,
            save_relin_keys=True,
            save_galois_keys=False,
        ),
    }
    return files


def _validate_files(files: dict[str, bytes], expected_profile: str | None = None) -> ts.Context:
    missing = set(FILE_NAMES) - files.keys()
    if missing:
        raise ValueError(f"Key archive is missing required files: {', '.join(sorted(missing))}")
    try:
        params = json.loads(files["params.json"].decode("utf-8"))
        profile = params["name"]
        private_ctx = ts.context_from(files["private.context"])
        secret_ctx = ts.context_from(files["secret.key"])
        public_ctx = ts.context_from(files["public.key"])
        relin_ctx = ts.context_from(files["relin.key"])
    except Exception as exc:
        raise ValueError("Key archive contains invalid TenSEAL data") from exc
    if params.get("tenseal_version") != ts.__version__:
        raise ValueError("Key archive was created with a different TenSEAL version")
    if expected_profile is not None and profile != expected_profile:
        raise ValueError("Imported keys do not match the selected profile")
    if (
        not private_ctx.has_secret_key()
        or not private_ctx.has_public_key()
        or not private_ctx.has_relin_keys()
        or not secret_ctx.has_secret_key()
        or public_ctx.has_secret_key()
        or not public_ctx.has_public_key()
        or not relin_ctx.has_relin_keys()
    ):
        raise ValueError("Key archive does not contain the expected key material")
    if crypto.profile_for_context(private_ctx) != profile:
        raise ValueError("Key archive parameters do not match its profile")
    return private_ctx


def save_keys(
    root: str | Path, user_id: str, ctx: ts.Context, profile: str | None = None
) -> Path:
    profile_name = profile or crypto.profile_for_context(ctx)
    files = _files_for_context(ctx, profile_name)
    _validate_files(files, profile_name)
    directory = user_directory(root, user_id)
    directory.mkdir(parents=True, exist_ok=True)
    for filename, contents in files.items():
        temporary = directory / f".{filename}.tmp"
        temporary.write_bytes(contents)
        os.replace(temporary, directory / filename)
    return directory


def load_keys(root: str | Path, user_id: str) -> tuple[ts.Context, str]:
    directory = user_directory(root, user_id)
    try:
        files = {name: (directory / name).read_bytes() for name in FILE_NAMES}
    except OSError as exc:
        raise FileNotFoundError(f"No complete local keystore for {user_id}") from exc
    ctx = _validate_files(files)
    params = json.loads(files["params.json"].decode("utf-8"))
    return ctx, params["name"]


def list_users(root: str | Path) -> list[str]:
    base = Path(root).expanduser()
    if not base.exists():
        return []
    return sorted(
        child.name
        for child in base.iterdir()
        if child.is_dir() and USER_ID_PATTERN.fullmatch(child.name)
    )


def export_archive(root: str | Path, user_id: str) -> bytes:
    directory = user_directory(root, user_id)
    files = {name: (directory / name).read_bytes() for name in FILE_NAMES}
    _validate_files(files)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in FILE_NAMES:
            archive.writestr(name, files[name])
    return output.getvalue()


def import_archive(
    root: str | Path,
    user_id: str,
    archive_bytes: bytes,
    expected_profile: str | None = None,
) -> tuple[ts.Context, str]:
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
            names = archive.namelist()
            if len(names) != len(FILE_NAMES) or set(names) != set(FILE_NAMES):
                raise ValueError("Key archive must contain exactly the expected key files")
            files = {name: archive.read(name) for name in FILE_NAMES}
    except (zipfile.BadZipFile, OSError) as exc:
        raise ValueError("Invalid key archive") from exc
    ctx = _validate_files(files, expected_profile)
    profile = json.loads(files["params.json"].decode("utf-8"))["name"]
    save_keys(root, user_id, ctx, profile)
    return ctx, profile
