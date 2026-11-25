"""Strict request and serialization validation helpers."""

import base64
import binascii
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
PROFILE_DIR = ROOT / "config"


def decode_b64(value: str) -> bytes:
    """Decode standard Base64 and reject malformed or empty values."""
    if not isinstance(value, str) or not value:
        raise ValueError("ciphertext must be a non-empty Base64 string")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("malformed Base64") from exc
    if not decoded:
        raise ValueError("Base64 value is empty")
    return decoded


def encode_b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def load_profiles() -> dict[str, dict[str, Any]]:
    profiles: dict[str, dict[str, Any]] = {}
    for path in sorted(PROFILE_DIR.glob("profile_*.json")):
        with path.open(encoding="utf-8") as file:
            profile = json.load(file)
        name = profile.get("name")
        if not isinstance(name, str) or name in profiles:
            raise RuntimeError(f"Invalid or duplicate CKKS profile in {path.name}")
        profiles[name] = profile
    if not profiles:
        raise RuntimeError(f"No CKKS profiles found in {PROFILE_DIR}")
    return profiles
