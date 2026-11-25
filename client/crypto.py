"""Client-only CKKS key generation, encryption, and decryption helpers."""

import json
import math
from functools import lru_cache
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import tenseal as ts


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


def load_profile(profile: str) -> dict[str, Any]:
    """Load CKKS parameters from the named project profile."""
    if not profile.replace("_", "").isalnum():
        raise ValueError("Invalid CKKS profile name")
    path = PROFILE_DIR / f"{profile}.json"
    if not path.is_file():
        raise ValueError(f"Unknown CKKS profile: {profile}")
    with path.open(encoding="utf-8") as file:
        config = json.load(file)
    if config.get("name") != profile:
        raise ValueError("Profile filename and configured name do not match")
    return config


def available_profiles() -> list[str]:
    """Return profile names from the project config directory."""
    return sorted(
        load_profile(path.stem)["name"]
        for path in PROFILE_DIR.glob("profile_*.json")
    )


def profile_for_context(ctx: ts.Context) -> str:
    """Find which allowed project profile matches a locally stored context."""
    profiles = {
        profile: load_profile(profile)
        for profile in available_profiles()
    }
    seal_context = ctx.seal_context().data
    degree = seal_context.key_context_data().parms().poly_modulus_degree()
    parameter_id = tuple(seal_context.key_context_data().parms_id())
    for name, config in profiles.items():
        if (
            degree == config["poly_modulus_degree"]
            and parameter_id
            == _profile_parameter_id(
                degree, tuple(config["coeff_mod_bit_sizes"])
            )
            and math.isclose(
                ctx.global_scale, config["global_scale"], rel_tol=0, abs_tol=0.5
            )
        ):
            return name
    raise ValueError("CKKS context does not match an allowed profile")


@lru_cache(maxsize=None)
def _profile_parameter_id(
    degree: int, coefficient_bits: tuple[int, ...]
) -> tuple[int, ...]:
    reference = ts.context(
        ts.SCHEME_TYPE.CKKS,
        degree,
        coeff_mod_bit_sizes=list(coefficient_bits),
    )
    return tuple(reference.seal_context().data.key_context_data().parms_id())


def generate_keys(profile: str) -> ts.Context:
    """Create a client context with secret/public/relinearization keys."""
    config = load_profile(profile)
    ctx = ts.context(
        ts.SCHEME_TYPE.CKKS,
        config["poly_modulus_degree"],
        coeff_mod_bit_sizes=config["coeff_mod_bit_sizes"],
    )
    ctx.global_scale = float(config["global_scale"])
    ctx.generate_relin_keys()
    if not (ctx.has_secret_key() and ctx.has_public_key() and ctx.has_relin_keys()):
        raise RuntimeError("TenSEAL did not generate the required CKKS keys")
    return ctx


def export_public_context(ctx: ts.Context) -> bytes:
    """Serialize only the public key and relin keys; never serialize the secret."""
    if not ctx.has_public_key() or not ctx.has_relin_keys():
        raise ValueError("Context is missing public or relinearization keys")
    public_bytes = ctx.serialize(
        save_public_key=True,
        save_secret_key=False,
        save_relin_keys=True,
        save_galois_keys=False,
    )
    public_ctx = ts.context_from(public_bytes)
    if public_ctx.has_secret_key():
        raise AssertionError("Refusing to send a context containing a secret key")
    if not public_ctx.has_public_key() or not public_ctx.has_relin_keys():
        raise AssertionError("Serialized public context is missing required keys")
    return public_bytes


def encrypt_scalar(ctx: ts.Context, value: int | float) -> ts.CKKSVector:
    """Encrypt one scalar value using the client's public key."""
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Encrypted scalar must be finite")
    return ts.ckks_vector(ctx, [number])


def encrypt_metadata(
    ctx: ts.Context, values: list[int | float]
) -> ts.CKKSVector:
    """Encrypt [product_id, quantity, discount_id] in a three-slot vector."""
    if len(values) != 3:
        raise ValueError("Metadata must contain product_id, quantity, discount_id")
    numbers = [float(value) for value in values]
    if not all(math.isfinite(value) for value in numbers):
        raise ValueError("Metadata values must be finite")
    return ts.ckks_vector(ctx, numbers)


def _ciphertext(ctx: ts.Context, value: ts.CKKSVector | bytes) -> ts.CKKSVector:
    if isinstance(value, ts.CKKSVector):
        if value.context().data != ctx.data:
            raise ValueError("Ciphertext belongs to a different CKKS context")
        return value
    if not isinstance(value, bytes):
        raise TypeError("Ciphertext must be a CKKSVector or serialized bytes")
    return ts.ckks_vector_from(ctx, value)


def decrypt_scalar(
    ctx: ts.Context, ciphertext: ts.CKKSVector | bytes
) -> ScalarReading:
    """Return raw and cent-rounded readings; retain raw to expose CKKS error."""
    values = _ciphertext(ctx, ciphertext).decrypt()
    if len(values) != 1 or not math.isfinite(values[0]):
        raise ValueError("Expected a finite one-slot ciphertext")
    raw = float(values[0])
    return ScalarReading(raw=raw, rounded=round(raw, 2))


def decrypt_metadata(
    ctx: ts.Context, ciphertext: ts.CKKSVector | bytes
) -> MetadataReading:
    """Return raw values and rounded IDs; flag values outside integer tolerance.

    CKKS is approximate, so metadata identifiers and quantities must be near
    integers before rounding. The raw readings and per-slot reliability flags
    remain visible; rounding never silently turns an inaccurate value into a
    trusted product, quantity, or discount ID.
    """
    values = _ciphertext(ctx, ciphertext).decrypt()
    if len(values) != 3 or not all(math.isfinite(value) for value in values):
        raise ValueError("Expected three finite metadata slots")
    raw = [float(value) for value in values]
    rounded = [round(value) for value in raw]
    reliable = [abs(value - integer) < 0.01 for value, integer in zip(raw, rounded)]
    return MetadataReading(raw=raw, rounded=rounded, reliable=reliable)
