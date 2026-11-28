import json
import uuid

from pathlib import Path

import tenseal as ts

from .config import CKKSConfig, FORMAT_VERSION
from .serialization import (
    read_bytes,
    write_bytes,
    to_base64,
    from_base64
)


class CryptoClient:

    PRIVATE_CONTEXT_FILE = "private_context.bin"
    PUBLIC_CONTEXT_FILE = "public_context.bin"
    PARAMS_FILE = "params.json"
    ACCOUNT_FILE = "account.json"

    def __init__(self, context, config, user_id, key_id):
        self.context = context
        self.config = config
        self.user_id = user_id
        self.key_id = key_id

        self._configure_context()

        self._validate_private_context(self.context)

    def _configure_context(self):
        self.context.auto_relin = True
        self.context.auto_rescale = True
        self.context.auto_mod_switch = True

    @staticmethod
    def _validate_private_context(context):
        if not context.has_secret_key():
            raise ValueError(
                "Private context does not contain a secret key."
            )

        if not context.has_public_key():
            raise ValueError(
                "Private context does not contain a public key."
            )

        if not context.has_relin_keys():
            raise ValueError(
                "Private context does not contain relinearization keys."
            )

        if not context.is_private():
            raise ValueError("Expected a private context.")

    @staticmethod
    def _validate_public_context(context):
        if context.has_secret_key():
            raise ValueError(
                "Public context must not contain a secret key."
            )

        if not context.has_public_key():
            raise ValueError(
                "Public context does not contain a public key."
            )

        if not context.has_relin_keys():
            raise ValueError(
                "Public context does not contain relinearization keys."
            )

        if not context.is_public():
            raise ValueError("Expected a public context.")

    @classmethod
    def create_account(cls, account_dir, config=None, user_id=None):
        account_dir = Path(account_dir)
        account_dir.mkdir(parents=True, exist_ok=True)

        config = config or CKKSConfig()
        config.validate()

        user_id = user_id or account_dir.name
        key_id = str(uuid.uuid4())

        context = ts.context(
            ts.SCHEME_TYPE.CKKS,
            poly_modulus_degree=config.poly_modulus_degree,
            coeff_mod_bit_sizes=list(config.coeff_mod_bit_sizes)
        )

        context.global_scale = config.global_scale

        context.auto_relin = True
        context.auto_rescale = True
        context.auto_mod_switch = True

        context.generate_relin_keys()

        cls._validate_private_context(context)

        private_bytes = context.serialize(
            save_public_key=True,
            save_secret_key=True,
            save_galois_keys=False,
            save_relin_keys=True
        )

        public_context = context.copy()
        public_context.make_context_public()

        cls._validate_public_context(public_context)

        public_bytes = public_context.serialize(
            save_public_key=True,
            save_secret_key=False,
            save_galois_keys=False,
            save_relin_keys=True
        )

        config.save(account_dir / cls.PARAMS_FILE)

        write_bytes(
            account_dir / cls.PRIVATE_CONTEXT_FILE,
            private_bytes,
            private=True
        )

        write_bytes(
            account_dir / cls.PUBLIC_CONTEXT_FILE,
            public_bytes
        )

        metadata = {
            "format_version": FORMAT_VERSION,
            "library": "TenSEAL",
            "library_version": config.library_version,
            "user_id": user_id,
            "key_id": key_id
        }

        write_bytes(
            account_dir / cls.ACCOUNT_FILE,
            json.dumps(metadata, indent=4).encode("utf-8"),
            private=True
        )

        return cls(
            context=context,
            config=config,
            user_id=user_id,
            key_id=key_id
        )

    @classmethod
    def load_account(cls, account_dir, expected_user_id=None):
        account_dir = Path(account_dir)

        config = CKKSConfig.load(
            account_dir / cls.PARAMS_FILE
        )

        metadata = json.loads(
            read_bytes(account_dir / cls.ACCOUNT_FILE)
        )

        if metadata.get("format_version") != FORMAT_VERSION:
            raise ValueError("Unsupported account format version.")

        if metadata.get("library") != "TenSEAL":
            raise ValueError("Unsupported cryptographic library.")

        if metadata.get("library_version") != config.library_version:
            raise ValueError("Inconsistent TenSEAL version metadata.")

        user_id = metadata["user_id"]
        key_id = metadata["key_id"]

        if expected_user_id is not None and user_id != expected_user_id:
            raise ValueError("Account user_id mismatch.")

        private_bytes = read_bytes(
            account_dir / cls.PRIVATE_CONTEXT_FILE
        )

        context = ts.context_from(private_bytes)

        cls._validate_private_context(context)

        public_bytes = read_bytes(
            account_dir / cls.PUBLIC_CONTEXT_FILE
        )

        public_context = ts.context_from(public_bytes)

        cls._validate_public_context(public_context)

        cls._validate_context_pair(
            private_context=context,
            public_context=public_context
        )

        return cls(
            context=context,
            config=config,
            user_id=user_id,
            key_id=key_id
        )

    @staticmethod
    def _validate_context_pair(private_context, public_context):
        probe_value = 123.456

        encrypted_probe = ts.ckks_vector(
            public_context,
            [probe_value]
        )

        serialized_probe = encrypted_probe.serialize()

        private_probe = ts.ckks_vector_from(
            private_context,
            serialized_probe
        )

        decrypted_probe = private_probe.decrypt()

        if not decrypted_probe:
            raise ValueError("Context compatibility test failed.")

        if abs(decrypted_probe[0] - probe_value) > 1e-3:
            raise ValueError(
                "Public and private contexts do not match."
            )

    # Encryption and decryption
    def encrypt(self, value):
        if isinstance(value, (int, float)):
            values = [float(value)]
        else:
            values = [float(x) for x in value]

        encrypted = ts.ckks_vector(
            self.context,
            values
        )

        return to_base64(encrypted.serialize())

    def decrypt(self, ciphertext_base64):
        encrypted = self._load_ciphertext(ciphertext_base64)
        return encrypted.decrypt()

    def decrypt_scalar(self, ciphertext_base64):
        values = self.decrypt(ciphertext_base64)

        if len(values) != 1:
            raise ValueError("Expected a scalar ciphertext.")

        return values[0]

    def encrypt_metadata(self, product_id, quantity, discount_id):
        metadata = [
            float(product_id),
            float(quantity),
            float(discount_id)
        ]

        return self.encrypt(metadata)

    def decrypt_metadata(self, ciphertext_base64):
        values = self.decrypt(ciphertext_base64)

        if len(values) != 3:
            raise ValueError("Invalid metadata ciphertext.")

        return {
            "product_id": round(values[0]),
            "quantity": round(values[1]),
            "discount_id": round(values[2])
        }

    def _load_ciphertext(self, ciphertext_base64):
        ciphertext_bytes = from_base64(ciphertext_base64)

        return ts.ckks_vector_from(
            self.context,
            ciphertext_bytes
        )

    # Context export

    def export_private_context(self):
        return self.context.serialize(
            save_public_key=True,
            save_secret_key=True,
            save_galois_keys=False,
            save_relin_keys=True
        )

    def export_public_context(self):
        public_context = self.context.copy()
        public_context.make_context_public()

        self._validate_public_context(public_context)

        return public_context.serialize(
            save_public_key=True,
            save_secret_key=False,
            save_galois_keys=False,
            save_relin_keys=True
        )

    def export_public_context_b64(self):
        return to_base64(self.export_public_context())

    # Context import
    @staticmethod
    def import_private_context(serialized_context):
        context = ts.context_from(serialized_context)

        CryptoClient._validate_private_context(context)

        return context

    @staticmethod
    def import_public_context(serialized_context):
        context = ts.context_from(serialized_context)

        CryptoClient._validate_public_context(context)

        return context

    @staticmethod
    def import_public_context_b64(encoded_context):
        return CryptoClient.import_public_context(
            from_base64(encoded_context)
        )
