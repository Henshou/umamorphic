from crypto import CryptoClient, CryptoEvaluator


def test_private_and_public_context(tmp_path):
    client = CryptoClient.create_account(
        tmp_path / "user_001",
        user_id="user_001"
    )

    private_bytes = client.export_private_context()
    public_bytes = client.export_public_context()

    private_context = CryptoClient.import_private_context(
        private_bytes
    )

    public_context = CryptoClient.import_public_context(
        public_bytes
    )

    assert private_context.has_secret_key()
    assert private_context.has_public_key()
    assert private_context.has_relin_keys()

    assert not public_context.has_secret_key()
    assert public_context.has_public_key()
    assert public_context.has_relin_keys()

    evaluator = CryptoEvaluator(public_bytes)

    assert not evaluator.context.has_secret_key()


def test_account_reload_without_new_keys(tmp_path):
    account_dir = tmp_path / "user_001"

    original = CryptoClient.create_account(
        account_dir,
        user_id="user_001"
    )

    original_key_id = original.key_id

    restored = CryptoClient.load_account(
        account_dir,
        expected_user_id="user_001"
    )

    assert restored.key_id == original_key_id

    encrypted = restored.encrypt(12345.0)
    decrypted = restored.decrypt_scalar(encrypted)

    assert abs(decrypted - 12345.0) < 1e-3
