"""Trusted local FastAPI client service."""

import base64
import binascii
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

import httpx
from crypto import CryptoClient
from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, StrictFloat, StrictInt, StrictStr

from . import keystore, readings
from .api_client import RemoteAPIError, StoreAPI

LOGGER = logging.getLogger("umamorphic.client")
CLIENT_DIR = Path(__file__).resolve().parent
DEFAULT_KEYSTORE = CLIENT_DIR.parent / "accounts"
DEFAULT_PROFILE = "profile_A"


@dataclass
class LocalAccount:
    crypto: CryptoClient
    profile: str
    key_status: str = keystore.KEY_STATUS_VALID


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


PositiveMoney = Annotated[StrictInt | StrictFloat, Field(gt=0)]
NonnegativeMoney = Annotated[StrictInt | StrictFloat, Field(ge=0)]


class ActivateRequest(StrictModel):
    user_id: Annotated[StrictStr, Field(min_length=1)]
    profile: StrictStr | None = DEFAULT_PROFILE
    key_mode: Literal["generate"] = "generate"
    initial_balance: NonnegativeMoney = 0


class TopupRequest(StrictModel):
    user_id: Annotated[StrictStr, Field(min_length=1)]
    amount: PositiveMoney


class CheckoutRequest(StrictModel):
    user_id: Annotated[StrictStr, Field(min_length=1)]
    product_id: StrictInt
    quantity: Annotated[StrictInt, Field(gt=0)]
    discount_code: StrictStr = "NONE"


class KeyImportRequest(StrictModel):
    user_id: Annotated[StrictStr, Field(min_length=1)]
    archive_b64: Annotated[StrictStr, Field(min_length=1)]
    profile: StrictStr | None = None


def _b64_decode(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(status_code=400, detail="Invalid Base64 archive") from exc


def _preview(ciphertext_b64: str, raw: float, rounded: float) -> dict:
    return {
        "ciphertext_preview": ciphertext_b64[:60],
        "raw": raw,
        "rounded": rounded,
    }


def create_app(
    server_url: str | None = None,
    keystore_root: str | Path | None = None,
) -> FastAPI:
    key_root = Path(
        keystore_root or os.environ.get("KEYSTORE_DIR", str(DEFAULT_KEYSTORE))
    ).expanduser()
    api = StoreAPI(server_url)
    app = FastAPI(title="Umamorphic Local Client")
    app.state.api = api
    app.state.keystore_root = key_root
    app.state.accounts = {}

    for user_id in keystore.list_users(key_root):
        try:
            crypto_client, profile = keystore.load_account_keys(key_root, user_id)
        except Exception as exc:
            LOGGER.error(
                "Cannot load local keystore for user (%s)",
                type(exc).__name__,
            )
            raise RuntimeError("Cannot load local keystore") from exc
        app.state.accounts[user_id] = LocalAccount(
            crypto_client,
            profile,
            keystore.account_key_status(key_root, user_id),
        )

    @app.exception_handler(RequestValidationError)
    async def invalid_request_handler(_request, _exc: RequestValidationError):
        return JSONResponse(status_code=400, content={"detail": "Invalid request"})

    def account_for(user_id: str) -> LocalAccount:
        account = app.state.accounts.get(user_id)
        if account is None:
            raise HTTPException(
                status_code=404,
                detail="Unknown local account",
            )
        return account

    def remote(operation):
        try:
            return operation()
        except RemoteAPIError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
        except httpx.RequestError:
            LOGGER.warning("Remote store unavailable")
            raise HTTPException(
                status_code=502,
                detail="Remote store is unavailable",
            )

    def read_scalar(account: LocalAccount, ciphertext_b64: str) -> dict:
        reading = readings.read_scalar(account.crypto, ciphertext_b64)
        return _preview(ciphertext_b64, reading.raw, reading.rounded)

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(CLIENT_DIR / "static" / "index.html")

    app.mount("/static", StaticFiles(directory=CLIENT_DIR / "static"), name="static")

    @app.get("/catalog")
    def catalog():
        return remote(api.catalog)

    @app.get("/profiles")
    def profiles():
        return {"profiles": readings.available_profiles()}

    @app.get("/accounts")
    def accounts():
        return {
            "accounts": [
                {
                    "user_id": user_id,
                    "label": user_id,
                    "profile": account.profile,
                    "local_keys": True,
                    "key_status": account.key_status,
                }
                for user_id, account in sorted(app.state.accounts.items())
            ]
        }

    @app.post("/activate", status_code=201)
    def activate(request: ActivateRequest):
        try:
            keystore.validate_user_id(request.user_id)
            if (
                request.user_id in app.state.accounts
                or keystore.user_directory(key_root, request.user_id).exists()
            ):
                raise HTTPException(
                    status_code=409,
                    detail="Local keys already exist",
                )
            profile = request.profile or DEFAULT_PROFILE
            crypto_client = keystore.create_account_keys(
                key_root,
                request.user_id,
                profile,
            )
        except FileExistsError as exc:
            raise HTTPException(status_code=409, detail="Local keys already exist") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        account = LocalAccount(crypto_client, profile)
        app.state.accounts[request.user_id] = account
        balance_b64 = crypto_client.encrypt(request.initial_balance)
        public_b64 = crypto_client.export_public_context_b64()
        try:
            result = remote(
                lambda: api.activate(
                    request.user_id,
                    public_b64,
                    balance_b64,
                )
            )
        except HTTPException as exc:
            if exc.status_code == 409:
                keystore.mark_keys_needing_import(key_root, request.user_id)
                account.key_status = keystore.KEY_STATUS_NEEDS_IMPORT
            raise
        return {
            "user_id": request.user_id,
            "profile": profile,
            "balance": read_scalar(account, result["balance_ct_b64"]),
        }

    @app.get("/balance/{user_id}")
    def balance(user_id: str):
        account = account_for(user_id)
        result = remote(lambda: api.balance(user_id))
        return {
            "user_id": user_id,
            "balance": read_scalar(account, result["balance_ct_b64"]),
        }

    @app.post("/topup")
    def topup(request: TopupRequest):
        account = account_for(request.user_id)
        amount_b64 = account.crypto.encrypt(request.amount)
        result = remote(lambda: api.topup(request.user_id, amount_b64))
        return {
            "user_id": request.user_id,
            "amount": read_scalar(account, amount_b64),
            "balance": read_scalar(account, result["balance_ct_b64"]),
        }

    @app.post("/checkout", status_code=201)
    def checkout(request: CheckoutRequest):
        account = account_for(request.user_id)
        catalog_data = remote(api.catalog)
        products = {item["product_id"]: item for item in catalog_data["products"]}
        discounts = {item["discount_code"]: item for item in catalog_data["discounts"]}
        product = products.get(request.product_id)
        discount = discounts.get(request.discount_code)
        if product is None:
            raise HTTPException(status_code=400, detail="Unknown product")
        if discount is None:
            raise HTTPException(status_code=400, detail="Unknown discount")

        quantity_b64 = account.crypto.encrypt(float(request.quantity))
        metadata_b64 = account.crypto.encrypt_metadata(
            request.product_id,
            request.quantity,
            discount["discount_id"],
        )
        result = remote(
            lambda: api.transact(
                request.user_id,
                request.product_id,
                request.discount_code,
                quantity_b64,
                metadata_b64,
            )
        )
        metadata_reading = readings.read_metadata(account.crypto, metadata_b64)
        return {
            "user_id": request.user_id,
            "tx_id": result["tx_id"],
            "product": product["name"],
            "discount_code": request.discount_code,
            "quantity": read_scalar(account, quantity_b64),
            "metadata": {
                "ciphertext_preview": metadata_b64[:60],
                "raw": metadata_reading.raw,
                "rounded": metadata_reading.rounded,
                "reliable": metadata_reading.reliable,
            },
            "bill": read_scalar(account, result["bill_ct_b64"]),
            "balance": read_scalar(account, result["balance_ct_b64"]),
        }

    @app.get("/history/{user_id}")
    def history(user_id: str):
        account = account_for(user_id)
        catalog_data = remote(api.catalog)
        products = {item["product_id"]: item for item in catalog_data["products"]}
        discounts = {item["discount_id"]: item for item in catalog_data["discounts"]}
        result = remote(lambda: api.transactions(user_id))
        rows = []
        for transaction in result["transactions"]:
            metadata_b64 = transaction["metadata_ct_b64"]
            metadata = readings.read_metadata(account.crypto, metadata_b64)
            product_id, quantity, discount_id = metadata.rounded
            reliable = all(metadata.reliable)
            product = products.get(product_id) if reliable else None
            discount = discounts.get(discount_id) if reliable else None
            rows.append(
                {
                    "tx_id": transaction["tx_id"],
                    "product_id": product_id if metadata.reliable[0] else None,
                    "product": product["name"] if product else "Unreliable metadata",
                    "quantity": quantity if metadata.reliable[1] else None,
                    "discount_code": (
                        discount["discount_code"]
                        if discount
                        else "Unreliable metadata"
                    ),
                    "metadata_raw": metadata.raw,
                    "metadata_reliable": reliable,
                    "metadata_ciphertext_preview": metadata_b64[:60],
                    "bill": read_scalar(account, transaction["bill_ct_b64"]),
                }
            )
        return {"user_id": user_id, "transactions": rows}

    @app.post("/keys/import")
    def import_keys(request: KeyImportRequest):
        try:
            keystore.validate_user_id(request.user_id)

            def verify_public_key(public_key_b64: str) -> bool:
                try:
                    return remote(
                        lambda: api.verify_public_key(
                            request.user_id, public_key_b64
                        )
                    )
                except HTTPException as exc:
                    if exc.status_code == 404:
                        raise HTTPException(
                            status_code=503,
                            detail=(
                                "Server /verify endpoint is unavailable; "
                                "keys were not imported"
                            ),
                        ) from exc
                    raise

            crypto_client, profile = keystore.import_archive(
                key_root,
                request.user_id,
                _b64_decode(request.archive_b64),
                expected_profile=request.profile,
                verify_public_key=verify_public_key,
            )
            app.state.accounts[request.user_id] = LocalAccount(
                crypto_client,
                profile,
                keystore.KEY_STATUS_VALID,
            )
        except FileExistsError as exc:
            raise HTTPException(status_code=409, detail="Local keys already exist") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"user_id": request.user_id, "profile": profile, "status": "imported"}

    @app.post("/keys/export/{user_id}")
    def export_keys(user_id: str):
        account_for(user_id)
        try:
            archive = keystore.export_archive(key_root, user_id)
        except (OSError, ValueError) as exc:
            raise HTTPException(status_code=500, detail="Could not export local keys") from exc
        return Response(
            content=archive,
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{user_id}-keys.zip"'
            },
        )

    return app


app = create_app()
