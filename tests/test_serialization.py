import tenseal as ts

from crypto import CryptoClient, CryptoEvaluator
from crypto.serialization import (
    to_base64,
    from_base64
)


def test_base64_roundtrip():
    original = b"example binary data"

    encoded = to_base64(original)
    decoded = from_base64(encoded)

    assert decoded == original


def test_ciphertext_serialization(tmp_path):
    client = CryptoClient.create_account(
        tmp_path / "user_001",
        user_id="user_001"
    )

    evaluator = CryptoEvaluator(
        client.export_public_context()
    )

    encrypted = client.encrypt(1000.0)

    encrypted_bytes = from_base64(encrypted)

    loaded = ts.ckks_vector_from(
        evaluator.context,
        encrypted_bytes
    )

    serialized = loaded.serialize()
    encoded_again = to_base64(serialized)

    result = client.decrypt_scalar(encoded_again)

    assert abs(result - 1000.0) < 1e-3


def test_invalid_base64():
    import pytest

    with pytest.raises(ValueError):
        from_base64("not valid base64!")
