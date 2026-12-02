"""CKKS context validation and encrypted billing operations."""

import math
import tempfile
from functools import cache
from pathlib import Path
from typing import Any

import tenseal as ts


@cache
def _profile_parameter_id(
    degree: int, coeff_sizes: tuple[int, ...]
) -> tuple[int, ...]:
    """Build the allowed SEAL parameter fingerprint once per profile."""
    candidate = ts.context(
        ts.SCHEME_TYPE.CKKS, degree, coeff_mod_bit_sizes=list(coeff_sizes)
    )
    return tuple(candidate.seal_context().data.key_context_data().parms_id())


def match_profile(ctx: ts.Context, profiles: dict[str, dict[str, Any]]) -> str:
    seal_context = ctx.seal_context().data
    parms = seal_context.key_context_data().parms()
    degree = parms.poly_modulus_degree()
    parameter_id = tuple(seal_context.key_context_data().parms_id())
    scale = ctx.global_scale
    for name, profile in profiles.items():
        if (
            degree == profile["poly_modulus_degree"]
            and parameter_id
            == _profile_parameter_id(
                degree, tuple(profile["coeff_mod_bit_sizes"])
            )
            and math.isclose(scale, profile["global_scale"], rel_tol=0, abs_tol=0.5)
        ):
            return name
    raise ValueError("CKKS parameters do not match an allowed profile")


def load_public_context(
    b64: str,
) -> ts.Context:
    """Deserialize and validate a public-only CKKS context against allowed profiles."""
    from .validators import decode_b64, load_profiles

    try:
        ctx = ts.context_from(decode_b64(b64))
        if ctx.has_secret_key():
            raise ValueError("Context must not contain a secret key")
        if not ctx.has_public_key():
            raise ValueError("Context must contain a public key")
        if not ctx.has_relin_keys():
            raise ValueError("Context must contain relinearization keys")
        match_profile(ctx, load_profiles())
        return ctx
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("Invalid CKKS context") from exc


def public_key_bytes(ctx: ts.Context) -> bytes:
    """Serialize only the public key for identity comparisons."""
    with tempfile.TemporaryDirectory() as temp_dir:
        key_path = Path(temp_dir) / "public_key.bin"
        ctx.public_key().data.save(str(key_path))
        return key_path.read_bytes()


def load_ct(ctx: ts.Context, b64: str) -> ts.CKKSVector:
    """Deserialize a CKKS vector using ctx, rejecting incompatible ciphertexts.

    TenSEAL binds the loaded vector to ctx and validates its parameters during
    deserialization. CKKS ciphertexts do not carry a verifiable public-key
    identity, so matching parameters alone cannot prove which key encrypted it.
    """
    from .validators import decode_b64

    try:
        vector = ts.ckks_vector_from(ctx, decode_b64(b64))
        if not vector.ciphertext():
            raise ValueError("Ciphertext contains no encrypted values")
        if vector.context().data != ctx.data:
            raise ValueError("Ciphertext belongs to a different context")
        return vector
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("Invalid CKKS ciphertext") from exc


def _level(ct: ts.CKKSVector) -> int:
    context = ct.context().seal_context().data
    ciphertext = ct.ciphertext()[0]
    context_data = context.get_context_data(ciphertext.parms_id())
    if context_data is None:
        raise ValueError("Ciphertext is not part of this CKKS modulus chain")
    return int(context_data.chain_index())


def ciphertext_level_scale(ct: ts.CKKSVector) -> dict[str, int | float]:
    """Report the ciphertext's modulus-chain index and CKKS scale."""
    return {
        "chain_index": _level(ct),
        "scale": float(ct.ciphertext()[0].scale),
    }


def _scale(ct: ts.CKKSVector) -> float:
    return float(ct.ciphertext()[0].scale)


def align(a: ts.CKKSVector, b: ts.CKKSVector) -> tuple[ts.CKKSVector, ts.CKKSVector]:
    """Prepare ciphertexts for addition/subtraction at compatible level/scale.

    TenSEAL's auto_mod_switch aligns modulus-chain levels during add/subtract;
    auto_relin and auto_rescale run after ciphertext multiplication. This helper
    verifies both operands share a context and compatible scales, and enables
    automatic level switching so callers don't rely on implicit defaults.
    """
    if a.context().data != b.context().data:
        raise ValueError("Ciphertexts belong to different contexts")
    if not math.isclose(_scale(a), _scale(b), rel_tol=1e-6):
        raise ValueError("Ciphertext scales cannot be aligned")
    a.context().auto_mod_switch = True
    b.context().auto_mod_switch = True
    _level(a)
    _level(b)
    return a, b


def add_balance(
    ctx: ts.Context, c_balance: ts.CKKSVector, c_topup: ts.CKKSVector
) -> ts.CKKSVector:
    if c_balance.context().data != ctx.data or c_topup.context().data != ctx.data:
        raise ValueError("Balance ciphertext belongs to a different context")
    left, right = align(c_balance, c_topup)
    return left + right


def evaluate_bill(
    ctx: ts.Context,
    c_q: ts.CKKSVector,
    product: dict[str, Any],
    discount: dict[str, Any],
    c_balance: ts.CKKSVector,
) -> tuple[ts.CKKSVector, ts.CKKSVector]:
    """Compute t=(p*q*(1-d))-k and new_balance=balance-t.

    Each ciphertext multiplication uses TenSEAL's enabled auto_relin and
    auto_rescale (with the client's relinearization keys); each subsequent
    subtraction uses auto_mod_switch after align verifies scale compatibility.
    """
    if c_q.context().data != ctx.data or c_balance.context().data != ctx.data:
        raise ValueError("Ciphertext belongs to a different context")
    ctx.auto_relin = True
    ctx.auto_rescale = True
    ctx.auto_mod_switch = True

    c_price = ts.ckks_vector(ctx, [float(product["price"])])
    c_discount_factor = ts.ckks_vector(ctx, [1.0 - float(discount["percent"])])
    c_fixed = ts.ckks_vector(ctx, [float(discount["fixed"])])

    c_u = c_price * c_q
    c_v = c_u * c_discount_factor
    c_v, c_fixed = align(c_v, c_fixed)
    c_bill = c_v - c_fixed
    c_bill, c_balance = align(c_bill, c_balance)
    c_balance_new = c_balance - c_bill
    return c_bill, c_balance_new
