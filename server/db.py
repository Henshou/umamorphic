"""SQLite persistence with atomic encrypted balance/history updates."""

import sqlite3
from pathlib import Path
from typing import Callable


SCHEMA_PATH = Path(__file__).with_name("schema.sql")


class Database:
    def __init__(self, path: str | Path):
        self.path = str(path)
        connection = self.connect()
        try:
            connection.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
            connection.execute("PRAGMA journal_mode=WAL")
        finally:
            connection.close()

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=30000")
        return connection

    def create_account(
        self,
        user_id: str,
        profile: str,
        params_b64: str,
        context_b64: str,
        balance_ct: bytes,
    ) -> None:
        connection = self.connect()
        try:
            connection.execute(
                """INSERT INTO accounts
                   (user_id, profile, params_b64, context_b64, balance_ct)
                   VALUES (?, ?, ?, ?, ?)""",
                (user_id, profile, params_b64, context_b64, balance_ct),
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def get_account(self, user_id: str) -> sqlite3.Row | None:
        connection = self.connect()
        try:
            return connection.execute(
                "SELECT * FROM accounts WHERE user_id = ?", (user_id,)
            ).fetchone()
        finally:
            connection.close()

    def public_context(self, user_id: str) -> str | None:
        connection = self.connect()
        try:
            row = connection.execute(
                "SELECT context_b64 FROM accounts WHERE user_id = ?", (user_id,)
            ).fetchone()
            return str(row["context_b64"]) if row is not None else None
        finally:
            connection.close()

    def account_operation(
        self,
        user_id: str,
        operation: Callable[[sqlite3.Row], bytes],
    ) -> bytes | None:
        """Read, evaluate and update an account in one write transaction."""
        connection = self.connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            account = connection.execute(
                "SELECT * FROM accounts WHERE user_id = ?", (user_id,)
            ).fetchone()
            if account is None:
                connection.rollback()
                return None
            updated_balance = operation(account)
            connection.execute(
                "UPDATE accounts SET balance_ct = ? WHERE user_id = ?",
                (updated_balance, user_id),
            )
            connection.commit()
            return updated_balance
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def transact(
        self,
        user_id: str,
        operation: Callable[[sqlite3.Row], tuple[bytes, bytes]],
        product_id: int,
        discount_code: str,
    ) -> tuple[int, bytes, bytes] | None:
        """Atomically update the balance and append the encrypted transaction."""
        connection = self.connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            account = connection.execute(
                "SELECT * FROM accounts WHERE user_id = ?", (user_id,)
            ).fetchone()
            if account is None:
                connection.rollback()
                return None
            metadata_ct, bill_ct, balance_ct = operation(account)
            connection.execute(
                "UPDATE accounts SET balance_ct = ? WHERE user_id = ?",
                (balance_ct, user_id),
            )
            tx_id = self._insert_transaction(
                connection, user_id, metadata_ct, bill_ct, product_id, discount_code
            )
            connection.commit()
            return tx_id, bill_ct, balance_ct
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _insert_transaction(
        connection: sqlite3.Connection,
        user_id: str,
        metadata_ct: bytes,
        bill_ct: bytes,
        product_id: int,
        discount_code: str,
    ) -> int:
        cursor = connection.execute(
            """INSERT INTO transactions
               (user_id, metadata_ct, bill_ct, product_id, discount_code)
               VALUES (?, ?, ?, ?, ?)""",
            (user_id, metadata_ct, bill_ct, product_id, discount_code),
        )
        return int(cursor.lastrowid)

    def transactions(self, user_id: str) -> list[sqlite3.Row] | None:
        connection = self.connect()
        try:
            exists = connection.execute(
                "SELECT 1 FROM accounts WHERE user_id = ?", (user_id,)
            ).fetchone()
            if exists is None:
                return None
            return connection.execute(
                """SELECT tx_id, metadata_ct, bill_ct
                   FROM transactions WHERE user_id = ? ORDER BY tx_id""",
                (user_id,),
            ).fetchall()
        finally:
            connection.close()
