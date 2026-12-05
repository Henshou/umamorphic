import pytest

from crypto import CryptoClient, CryptoEvaluator
from server.evaluator import public_key_bytes


def test_two_accounts_have_different_keys(tmp_path):
    account_1 = CryptoClient.create_account(
        tmp_path / "user_001",
        user_id="user_001"
    )

    account_2 = CryptoClient.create_account(
        tmp_path / "user_002",
        user_id="user_002"
    )

    assert public_key_bytes(account_1.context) != public_key_bytes(account_2.context)

    encrypted_1 = account_1.encrypt(1000.0)

    # Correct key can decrypt the ciphertext.
    result = account_1.decrypt_scalar(encrypted_1)
    assert abs(result - 1000.0) < 1e-3

    # A different private key must not produce the correct result.
    wrong_result = account_2.decrypt_scalar(encrypted_1)

    assert abs(wrong_result - 1000.0) > 1e-3


def test_public_private_context_mismatch(tmp_path):
    account_1 = CryptoClient.create_account(
        tmp_path / "user_001",
        user_id="user_001"
    )

    account_2 = CryptoClient.create_account(
        tmp_path / "user_002",
        user_id="user_002"
    )

    private_1 = CryptoClient.import_private_context(
        account_1.export_private_context()
    )

    public_2 = CryptoClient.import_public_context(
        account_2.export_public_context()
    )

    with pytest.raises(ValueError):
        CryptoClient._validate_context_pair(
            private_context=private_1,
            public_context=public_2
        )


def test_evaluator_rejects_private_context(tmp_path):
    account = CryptoClient.create_account(
        tmp_path / "user_001",
        user_id="user_001"
    )

    with pytest.raises(ValueError):
        CryptoEvaluator(
            account.export_private_context()
        )
