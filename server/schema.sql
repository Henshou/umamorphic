CREATE TABLE IF NOT EXISTS accounts (
    user_id TEXT PRIMARY KEY,
    profile TEXT NOT NULL,
    params_b64 TEXT NOT NULL,
    context_b64 TEXT NOT NULL,
    balance_ct BLOB NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS transactions (
    tx_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL REFERENCES accounts(user_id),
    metadata_ct BLOB NOT NULL,
    bill_ct BLOB NOT NULL,
    product_id INTEGER NOT NULL,
    discount_code TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS transactions_user_id_idx ON transactions(user_id, tx_id);
