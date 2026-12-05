"""FastAPI endpoints for encrypted account and store operations."""

import base64
import json
import logging
import os
import sqlite3
from pathlib import Path
from typing import Annotated

from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr

from . import evaluator
from .db import Database
from .validators import decode_b64, encode_b64, load_profiles

LOGGER = logging.getLogger("umamorphic.server")
SERVER_DIR = Path(__file__).resolve().parent
CATALOG = json.loads((SERVER_DIR / "catalog.json").read_text(encoding="utf-8"))
PRODUCTS = {item["product_id"]: item for item in CATALOG["products"]}
DISCOUNTS = {item["discount_code"]: item for item in CATALOG["discounts"]}
PROFILES = load_profiles()


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ActivateRequest(StrictModel):
    user_id: Annotated[StrictStr, Field(min_length=1)]
    context_b64: Annotated[StrictStr, Field(min_length=1)]
    balance_ct_b64: Annotated[StrictStr, Field(min_length=1)]


class VerifyRequest(StrictModel):
    user_id: Annotated[StrictStr, Field(min_length=1)]
    public_key: Annotated[StrictStr, Field(min_length=1)]


class TopupRequest(StrictModel):
    user_id: Annotated[StrictStr, Field(min_length=1)]
    amount_ct_b64: Annotated[StrictStr, Field(min_length=1)]


class TransactRequest(StrictModel):
    user_id: Annotated[StrictStr, Field(min_length=1)]
    product_id: StrictInt
    discount_code: StrictStr | None = None
    quantity_ct_b64: Annotated[StrictStr, Field(min_length=1)]
    metadata_ct_b64: Annotated[StrictStr, Field(min_length=1)]


def _client_error(exc: Exception) -> HTTPException:
    LOGGER.info("Rejected request (%s)", type(exc).__name__)
    return HTTPException(status_code=400, detail=str(exc))


def create_app(database_path: str | Path | None = None) -> FastAPI:
    if database_path is None:
        database_path = os.environ.get(
            "DATABASE_PATH", str(SERVER_DIR / "store.sqlite3")
        )
    database = Database(database_path)
    app = FastAPI(title="Umamorphic CKKS Store")
    app.state.database = database

    @app.exception_handler(RequestValidationError)
    async def invalid_request_handler(_request, _exc: RequestValidationError):
        return JSONResponse(status_code=400, content={"detail": "Invalid request"})

    @app.get("/catalog")
    def catalog():
        return CATALOG

    @app.post("/activate", status_code=201)
    def activate(request: ActivateRequest):
        try:
            ctx = evaluator.load_public_context(request.context_b64)
            profile = evaluator.match_profile(ctx, PROFILES)
            balance = evaluator.load_ct(ctx, request.balance_ct_b64)
        except ValueError as exc:
            raise _client_error(exc) from exc
        try:
            database.create_account(
                request.user_id,
                profile,
                base64.b64encode(
                    json.dumps(PROFILES[profile], separators=(",", ":")).encode()
                ).decode("ascii"),
                request.context_b64,
                balance.serialize(),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="Account already exists") from exc
        except Exception as exc:
            LOGGER.error("Account activation failed (%s)", type(exc).__name__)
            raise HTTPException(status_code=500, detail="Account activation failed") from exc
        return {
            "status": "active",
            "user_id": request.user_id,
            "balance_ct_b64": encode_b64(balance.serialize()),
        }

    @app.post("/verify")
    def verify(request: VerifyRequest) -> bool:
        try:
            candidate = evaluator.load_public_context(request.public_key)
            candidate_key = evaluator.public_key_bytes(candidate)
        except ValueError as exc:
            raise _client_error(exc) from exc
        context_b64 = database.public_context(request.user_id)
        if context_b64 is None:
            return False
        stored = evaluator.load_public_context(context_b64)
        return evaluator.public_key_bytes(stored) == candidate_key

    @app.get("/balance/{user_id}")
    def get_balance(user_id: str):
        account = database.get_account(user_id)
        if account is None:
            raise HTTPException(status_code=404, detail="Account not found")
        return {
            "user_id": user_id,
            "balance_ct_b64": encode_b64(bytes(account["balance_ct"])),
        }

    @app.post("/topup")
    def topup(request: TopupRequest):
        try:
            topup_bytes = decode_b64(request.amount_ct_b64)

            def operation(account):
                ctx = evaluator.load_public_context(account["context_b64"])
                balance = evaluator.load_ct(ctx, encode_b64(bytes(account["balance_ct"])))
                amount = evaluator.load_ct(ctx, encode_b64(topup_bytes))
                return evaluator.add_balance(ctx, balance, amount).serialize()

            balance_bytes = database.account_operation(request.user_id, operation)
        except ValueError as exc:
            raise _client_error(exc) from exc
        if balance_bytes is None:
            raise HTTPException(status_code=404, detail="Account not found")
        return {
            "user_id": request.user_id,
            "balance_ct_b64": encode_b64(balance_bytes),
        }

    @app.post("/transact", status_code=201)
    def transact(request: TransactRequest):
        if request.product_id not in PRODUCTS:
            raise HTTPException(status_code=400, detail="Unknown product_id")
        discount_code = request.discount_code or "NONE"
        if discount_code not in DISCOUNTS:
            raise HTTPException(status_code=400, detail="Unknown discount_code")
        try:
            quantity_bytes = decode_b64(request.quantity_ct_b64)
            metadata_bytes = decode_b64(request.metadata_ct_b64)

            def operation(account):
                ctx = evaluator.load_public_context(account["context_b64"])
                quantity = evaluator.load_ct(ctx, encode_b64(quantity_bytes))
                metadata = evaluator.load_ct(ctx, encode_b64(metadata_bytes))
                balance = evaluator.load_ct(
                    ctx, encode_b64(bytes(account["balance_ct"]))
                )
                if quantity.size() != 1 or metadata.size() != 3:
                    raise ValueError(
                        "Quantity must have one slot and metadata must have three slots"
                    )
                bill, updated_balance = evaluator.evaluate_bill(
                    ctx, quantity, PRODUCTS[request.product_id],
                    DISCOUNTS[discount_code], balance
                )
                return metadata.serialize(), bill.serialize(), updated_balance.serialize()

            result = database.transact(
                request.user_id, operation, request.product_id, discount_code
            )
        except ValueError as exc:
            raise _client_error(exc) from exc
        if result is None:
            raise HTTPException(status_code=404, detail="Account not found")
        tx_id, bill_bytes, balance_bytes = result
        return {
            "tx_id": tx_id,
            "bill_ct_b64": encode_b64(bill_bytes),
            "balance_ct_b64": encode_b64(balance_bytes),
        }

    @app.get("/transactions/{user_id}")
    def transactions(user_id: str):
        records = database.transactions(user_id)
        if records is None:
            raise HTTPException(status_code=404, detail="Account not found")
        return {
            "user_id": user_id,
            "transactions": [
                {
                    "tx_id": row["tx_id"],
                    "metadata_ct_b64": encode_b64(bytes(row["metadata_ct"])),
                    "bill_ct_b64": encode_b64(bytes(row["bill_ct"])),
                }
                for row in records
            ],
        }

    return app


app = create_app()
