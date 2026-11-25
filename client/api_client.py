"""HTTP client for the untrusted remote store API."""

import base64
import os
from typing import Any

import httpx
import tenseal as ts

from .crypto import export_public_context


class RemoteAPIError(RuntimeError):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code


class StoreAPI:
    def __init__(self, base_url: str | None = None, timeout: float = 20.0):
        self.base_url = (base_url or os.environ.get(
            "SERVER_URL", "http://127.0.0.1:8000"
        )).rstrip("/")
        self.client = httpx.Client(base_url=self.base_url, timeout=timeout)

    @staticmethod
    def _b64(data: bytes) -> str:
        return base64.b64encode(data).decode("ascii")

    @staticmethod
    def _json(response: httpx.Response) -> Any:
        if response.is_error:
            try:
                body = response.json()
                detail = body.get("detail", "Remote store rejected the request")
            except ValueError:
                detail = "Remote store rejected the request"
            raise RemoteAPIError(response.status_code, str(detail))
        return response.json()

    def catalog(self) -> dict[str, Any]:
        return self._json(self.client.get("/catalog"))

    def activate(
        self, user_id: str, context: ts.Context, balance: ts.CKKSVector
    ) -> dict[str, Any]:
        public_context = export_public_context(context)
        # The serialized context is reloaded and checked by export_public_context;
        # this endpoint never accepts or serializes a private context.
        public_check = ts.context_from(public_context)
        if public_check.has_secret_key():
            raise AssertionError("Secret key would cross the remote API boundary")
        return self._json(
            self.client.post(
                "/activate",
                json={
                    "user_id": user_id,
                    "context_b64": self._b64(public_context),
                    "balance_ct_b64": self._b64(balance.serialize()),
                },
            )
        )

    def balance(self, user_id: str) -> dict[str, Any]:
        return self._json(self.client.get(f"/balance/{user_id}"))

    def topup(self, user_id: str, amount: ts.CKKSVector) -> dict[str, Any]:
        return self._json(
            self.client.post(
                "/topup",
                json={
                    "user_id": user_id,
                    "amount_ct_b64": self._b64(amount.serialize()),
                },
            )
        )

    def transact(
        self,
        user_id: str,
        product_id: int,
        discount_code: str,
        quantity: ts.CKKSVector,
        metadata: ts.CKKSVector,
    ) -> dict[str, Any]:
        return self._json(
            self.client.post(
                "/transact",
                json={
                    "user_id": user_id,
                    "product_id": product_id,
                    "discount_code": discount_code,
                    "quantity_ct_b64": self._b64(quantity.serialize()),
                    "metadata_ct_b64": self._b64(metadata.serialize()),
                },
            )
        )

    def transactions(self, user_id: str) -> dict[str, Any]:
        return self._json(self.client.get(f"/transactions/{user_id}"))
