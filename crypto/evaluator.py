import tenseal as ts

from .serialization import to_base64, from_base64

class CryptoEvaluator:

    def __init__(self, public_context_bytes):
        self.context = ts.context_from(public_context_bytes)

        self._validate_context()

        self.context.auto_relin = True
        self.context.auto_rescale = True
        self.context.auto_mod_switch = True

    def _validate_context(self):
        if self.context.has_secret_key():
            raise ValueError(
                "Evaluator must not receive a secret key."
            )

        if not self.context.has_public_key():
            raise ValueError(
                "Public key is missing."
            )

        if not self.context.has_relin_keys():
            raise ValueError(
                "Relinearization key is missing."
            )

        if not self.context.is_public():
            raise ValueError(
                "Expected a public context."
            )

    def _load_ciphertext(self, ciphertext_base64):
        return ts.ckks_vector_from(
            self.context,
            from_base64(ciphertext_base64)
        )

    def _serialize(self, encrypted):
        return to_base64(encrypted.serialize())

    def encrypt(self, value):
        if isinstance(value, (int, float)):
            values = [float(value)]
        else:
            values = [float(x) for x in value]

        encrypted = ts.ckks_vector(
            self.context,
            values
        )

        return self._serialize(encrypted)

    def add(self, ciphertext_a, ciphertext_b):
        a = self._load_ciphertext(ciphertext_a)
        b = self._load_ciphertext(ciphertext_b)

        return self._serialize(a + b)

    def subtract(self, ciphertext_a, ciphertext_b):
        a = self._load_ciphertext(ciphertext_a)
        b = self._load_ciphertext(ciphertext_b)

        return self._serialize(a - b)

    def multiply(self, ciphertext_a, ciphertext_b):
        a = self._load_ciphertext(ciphertext_a)
        b = self._load_ciphertext(ciphertext_b)

        return self._serialize(a * b)

    def calculate_invoice(self, encrypted_price, encrypted_quantity, encrypted_discount_factor, encrypted_fixed_discount):
        price = self._load_ciphertext(encrypted_price)
        quantity = self._load_ciphertext(encrypted_quantity)
        discount_factor = self._load_ciphertext(
            encrypted_discount_factor
        )
        fixed_discount = self._load_ciphertext(
            encrypted_fixed_discount
        )

        subtotal = price * quantity
        discounted_total = subtotal * discount_factor
        invoice = discounted_total - fixed_discount

        return self._serialize(invoice)

    def update_balance_after_topup(self, encrypted_balance, encrypted_topup
    ):
        return self.add(
            encrypted_balance,
            encrypted_topup
        )

    def update_balance_after_purchase(self, encrypted_balance, encrypted_invoice):
        return self.subtract(
            encrypted_balance,
            encrypted_invoice
        )
