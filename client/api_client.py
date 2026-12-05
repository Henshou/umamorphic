"""HTTP client for the untrusted remote store API."""

import os
from typing import Any

import httpx
from crypto import CryptoClient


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
        self,
        user_id: str,
        public_context_b64: str,
        balance_ct_b64: str,
    ) -> dict[str, Any]:
        public_check = CryptoClient.import_public_context_b64(
            public_context_b64
        )
        assert not public_check.has_secret_key()
        return self._json(
            self.client.post(
                "/activate",
                json={
                    "user_id": user_id,
                    "context_b64": public_context_b64,
                    "balance_ct_b64": balance_ct_b64,
                },
            )
        )

    def verify_public_key(self, user_id: str, public_key_b64: str) -> bool:
        public_check = CryptoClient.import_public_context_b64(public_key_b64)
        if public_check.has_secret_key():
            raise ValueError("Public key must not contain a secret key")
        result = self._json(
            self.client.post(
                "/verify",
                json={"user_id": user_id, "public_key": public_key_b64},
            )
        )
        if type(result) is not bool:
            raise RemoteAPIError(502, "Server returned an invalid /verify response")
        return result

    def balance(self, user_id: str) -> dict[str, Any]:
        return self._json(self.client.get(f"/balance/{user_id}"))

    def topup(self, user_id: str, amount_b64: str) -> dict[str, Any]:
        return self._json(
            self.client.post(
                "/topup",
                json={
                    "user_id": user_id,
                    "amount_ct_b64": amount_b64,
                },
            )
        )

    def transact(
        self,
        user_id: str,
        product_id: int,
        discount_code: str,
        quantity_b64: str,
        metadata_b64: str,
    ) -> dict[str, Any]:
        return self._json(
            self.client.post(
                "/transact",
                json={
                    "user_id": user_id,
                    "product_id": product_id,
                    "discount_code": discount_code,
                    "quantity_ct_b64": quantity_b64,
                    "metadata_ct_b64": metadata_b64,
                },
            )
        )

    def transactions(self, user_id: str) -> dict[str, Any]:
        return self._json(self.client.get(f"/transactions/{user_id}"))
