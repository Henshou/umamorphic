"""Profile and human-readable reading helpers built on CryptoClient."""

import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from crypto import CKKSConfig, CryptoClient

ROOT = Path(__file__).resolve().parents[1]
PROFILE_DIR = ROOT / "config"


@dataclass(frozen=True)
class ScalarReading:
    raw: float
    rounded: float


@dataclass(frozen=True)
class MetadataReading:
    raw: list[float]
    rounded: list[int]
    reliable: list[bool]


def load_profile(profile_name: str) -> dict[str, Any]:
    """Load a named project profile."""
    if not profile_name.replace("_", "").isalnum():
        raise ValueError("Invalid CKKS profile name")
    path = PROFILE_DIR / f"{profile_name}.json"
    if not path.is_file():
        raise ValueError(f"Unknown CKKS profile: {profile_name}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("name") != profile_name:
        raise ValueError("Profile filename and configured name do not match")
    return data


def available_profiles() -> list[str]:
    """Return the available profile names."""
    names = []
    for path in sorted(PROFILE_DIR.glob("profile_*.json")):
        try:
            names.append(load_profile(path.stem)["name"])
        except (OSError, ValueError, json.JSONDecodeError):
            continue
    return names


def profile_to_config(profile_name: str) -> CKKSConfig:
    """Convert a JSON profile to a validated CKKSConfig."""
    data = load_profile(profile_name)
    global_scale = data["global_scale"]
    if (
        not isinstance(global_scale, int)
        or global_scale <= 0
        or global_scale & (global_scale - 1)
    ):
        raise ValueError("global_scale must be an exact power of two")
    config = CKKSConfig(
        scheme="CKKS",
        poly_modulus_degree=data["poly_modulus_degree"],
        coeff_mod_bit_sizes=tuple(data["coeff_mod_bit_sizes"]),
        global_scale_bits=global_scale.bit_length() - 1,
    )
    config.validate()
    return config


def profile_for_context(config: CKKSConfig) -> str:
    """Return the profile whose CKKS fields match config."""
    fields = (
        "poly_modulus_degree",
        "coeff_mod_bit_sizes",
        "global_scale_bits",
    )
    matches = []
    for name in available_profiles():
        candidate = profile_to_config(name)
        if all(getattr(config, field) == getattr(candidate, field) for field in fields):
            matches.append(name)
    if len(matches) != 1:
        raise ValueError("CKKS context does not match exactly one profile")
    return matches[0]


def read_scalar(client: CryptoClient, ct_b64: str) -> ScalarReading:
    """Return a raw scalar and cent-rounded value."""
    raw = client.decrypt_scalar(ct_b64)
    if not math.isfinite(raw):
        raise ValueError("Expected a finite scalar ciphertext")
    rounded = round(raw, 2)
    if rounded == 0:
        rounded = 0.0
    return ScalarReading(raw=raw, rounded=rounded)


def read_metadata(client: CryptoClient, ct_b64: str) -> MetadataReading:
    """Return raw metadata and per-slot rounding reliability.

    CKKS is approximate, so integer rounding is trusted only when the raw
    value is within 0.01 of an integer. This prevents inaccurate slots from
    silently becoming trusted product, quantity, or discount identifiers.
    """
    values = client.decrypt(ct_b64)
    if len(values) != 3 or not all(math.isfinite(value) for value in values):
        raise ValueError("Expected exactly three finite metadata slots")
    raw = [float(value) for value in values]
    rounded = [round(value) for value in raw]
    reliable = [
        abs(value - integer) < 0.01
        for value, integer in zip(raw, rounded)
    ]
    return MetadataReading(raw=raw, rounded=rounded, reliable=reliable)
