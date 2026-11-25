"""Trusted local FastAPI service; secret keys remain on this machine."""

import base64
import binascii
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

import httpx
import tenseal as ts
from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, StrictFloat, StrictInt, StrictStr

from . import crypto, keystore
from .api_client import RemoteAPIError, StoreAPI


LOGGER = logging.getLogger("umamorphic.client")
CLIENT_DIR = Path(__file__).resolve().parent
DEFAULT_KEYSTORE = CLIENT_DIR / "keystore"


@dataclass
class LocalAccount:
    context: ts.Context
    profile: str


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


PositiveMoney = Annotated[StrictInt | StrictFloat, Field(gt=0)]
NonnegativeMoney = Annotated[StrictInt | StrictFloat, Field(ge=0)]


class ActivateRequest(StrictModel):
    user_id: Annotated[StrictStr, Field(min_length=1)]
    profile: StrictStr | None = None
    key_mode: Literal["generate", "import"] = "generate"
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
        raise HTTPException(status_code=400, detail="Invalid Base64 key archive") from exc


def _preview(ciphertext_b64: str, raw: float, rounded: float) -> dict:
    return {
        "ciphertext_preview": ciphertext_b64[:60],
        "raw": raw,
        "rounded": rounded,
    }


def _decode_ciphertext(ciphertext_b64: str) -> bytes:
    return _b64_decode(ciphertext_b64)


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
            context, profile = keystore.load_keys(key_root, user_id)
        except Exception as exc:
            LOGGER.error(
                "Cannot load local keystore for %s (%s)", user_id, type(exc).__name__
            )
            raise RuntimeError(f"Cannot load local keystore for user {user_id}") from exc
        app.state.accounts[user_id] = LocalAccount(context, profile)

    @app.exception_handler(RequestValidationError)
    async def invalid_request_handler(_request, _exc: RequestValidationError):
        return JSONResponse(status_code=400, content={"detail": "Invalid request"})

    def account_for(user_id: str) -> LocalAccount:
        account = app.state.accounts.get(user_id)
        if account is None:
            raise HTTPException(
                status_code=404,
                detail="Local keys not found; import or activate the account",
            )
        return account

    def remote(operation):
        try:
            return operation()
        except RemoteAPIError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
        except httpx.RequestError as exc:
            LOGGER.warning("Remote store unavailable (%s)", type(exc).__name__)
            raise HTTPException(
                status_code=502, detail="Remote store is unavailable"
            ) from exc

    def read_scalar(account: LocalAccount, ciphertext_b64: str) -> dict:
        reading = crypto.decrypt_scalar(
            account.context, _decode_ciphertext(ciphertext_b64)
        )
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
        return {"profiles": crypto.available_profiles()}

    @app.post("/activate", status_code=201)
    def activate(request: ActivateRequest):
        try:
            keystore.validate_user_id(request.user_id)
            if request.key_mode == "generate":
                if (
                    request.user_id in app.state.accounts
                    or keystore.user_directory(key_root, request.user_id).exists()
                ):
                    raise HTTPException(
                        status_code=409,
                        detail="Local keys already exist; use the imported keys",
                    )
                if request.profile is None:
                    raise ValueError("profile is required when generating keys")
                context = crypto.generate_keys(request.profile)
                profile = request.profile
            else:
                context, profile = keystore.load_keys(key_root, request.user_id)
                if request.profile is not None and request.profile != profile:
                    raise ValueError("Imported keys do not match selected profile")
            keystore.save_keys(key_root, request.user_id, context, profile)
        except FileNotFoundError as exc:
            raise HTTPException(
                status_code=400,
                detail="Import this user's key archive before activation",
            ) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        account = LocalAccount(context, profile)
        app.state.accounts[request.user_id] = account
        balance_ct = crypto.encrypt_scalar(context, request.initial_balance)
        result = remote(lambda: api.activate(request.user_id, context, balance_ct))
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
        amount_ct = crypto.encrypt_scalar(account.context, request.amount)
        result = remote(lambda: api.topup(request.user_id, amount_ct))
        amount_b64 = StoreAPI._b64(amount_ct.serialize())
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
        discounts = {
            item["discount_code"]: item for item in catalog_data["discounts"]
        }
        product = products.get(request.product_id)
        discount = discounts.get(request.discount_code)
        if product is None:
            raise HTTPException(status_code=400, detail="Unknown product_id")
        if discount is None:
            raise HTTPException(status_code=400, detail="Unknown discount_code")

        quantity_ct = crypto.encrypt_scalar(account.context, request.quantity)
        metadata_ct = crypto.encrypt_metadata(
            account.context,
            [request.product_id, request.quantity, discount["discount_id"]],
        )
        result = remote(
            lambda: api.transact(
                request.user_id,
                request.product_id,
                request.discount_code,
                quantity_ct,
                metadata_ct,
            )
        )
        quantity_b64 = StoreAPI._b64(quantity_ct.serialize())
        metadata_b64 = StoreAPI._b64(metadata_ct.serialize())
        quantity_reading = read_scalar(account, quantity_b64)
        metadata_reading = crypto.decrypt_metadata(account.context, metadata_ct)
        return {
            "user_id": request.user_id,
            "tx_id": result["tx_id"],
            "product": product["name"],
            "discount_code": request.discount_code,
            "quantity": quantity_reading,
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
        discounts = {
            item["discount_id"]: item for item in catalog_data["discounts"]
        }
        result = remote(lambda: api.transactions(user_id))
        rows = []
        for transaction in result["transactions"]:
            metadata_b64 = transaction["metadata_ct_b64"]
            metadata = crypto.decrypt_metadata(
                account.context, _decode_ciphertext(metadata_b64)
            )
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
            if (
                request.user_id in app.state.accounts
                or keystore.user_directory(key_root, request.user_id).exists()
            ):
                raise HTTPException(
                    status_code=409,
                    detail="Local keys already exist; refusing to replace them",
                )
            context, profile = keystore.import_archive(
                key_root,
                request.user_id,
                _b64_decode(request.archive_b64),
                request.profile,
            )
            app.state.accounts[request.user_id] = LocalAccount(context, profile)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Key archive not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"user_id": request.user_id, "profile": profile, "status": "imported"}

    @app.post("/keys/export/{user_id}")
    def export_keys(user_id: str):
        account_for(user_id)
        try:
            archive = keystore.export_archive(key_root, user_id)
        except (OSError, ValueError) as exc:
            raise HTTPException(
                status_code=500, detail="Could not export local keys"
            ) from exc
        return Response(
            content=archive,
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="{user_id}-keys.zip"'
            },
        )

    return app


app = create_app()
