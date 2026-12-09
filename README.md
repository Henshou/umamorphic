# Umamorphic CKKS Store

A simple online store whose balances and purchases stay encrypted on the
server. It uses the Cheon–Kim–Kim–Song (CKKS) homomorphic encryption scheme:
the user's device generates the keys, encrypts top-up amounts, quantities and
transaction metadata, and decrypts the results. The server activates accounts,
adds top-ups to the encrypted balance, computes each bill
`t = p × q × (1 − d) − k` and subtracts it from the balance directly on
ciphertexts, and stores the encrypted balance and history. The secret key never
leaves the user's device.

Five services are available through a web GUI and an HTTP REST API: Activate,
CheckBalance, Topup, Transact and GetTransact. Course assignment: IF4020
Kriptografi, Tugas 4, 2026/2027.

## Tech stack

| Component | Technology |
|---|---|
| Language | Python 3.11 |
| Homomorphic encryption | [TenSEAL](https://github.com/OpenMined/TenSEAL) 0.3.16 (CKKS, built on Microsoft SEAL, NTT built in). Documentation and tutorials: https://github.com/OpenMined/TenSEAL/tree/main/tutorials |
| Server (remote store) | FastAPI 0.115.12 on Uvicorn 0.34.2, port 8000 |
| Server storage | SQLite (`server/schema.sql`), file `server/store.sqlite3` or the `server-data` Docker volume |
| Client (trusted local service) | FastAPI + Uvicorn on port 8001, httpx 0.28.1 to call the server |
| Web GUI | Plain HTML, CSS and JavaScript (`client/static/`), served by the client |
| Validation | Pydantic 2.11.3 |
| Tests | pytest 8.3.5 |
| Packaging | Docker and Docker Compose (`Dockerfile`, `compose.yaml`) |

Exact versions are pinned in `requirements.txt`.

## Run the services

### Docker (recommended)

Build and start the remote store and local client:

```powershell
docker compose up --build
```

Open http://localhost:8001.

The server API is available at http://localhost:8000. Docker Compose stores
the server SQLite database in a named volume, while the client keystore uses
temporary storage:

- `umamorphic_server-data` — server SQLite database
- `/app/accounts` — client private keys in a tmpfs mount; Docker clears this
  folder when the client container stops or restarts

Stop the containers with:

```powershell
docker compose down
```

The server database, including server-side account records and transaction
history, remains persistent. Clearing the client keystore does not delete that
server data. Add `-v` only when you intentionally want to delete the server
database volume:

```powershell
docker compose down -v
```

If you previously used the persistent client-keystore volume, it remains
unused after this change. After confirming you no longer need its keys, remove
that old volume separately with `docker volume rm umamorphic_client-keystore`;
this does not delete the server database.

### Local Python

Install dependencies with `python -m pip install -r requirements.txt`, then
start both processes from this directory:

```powershell
uvicorn server.app:app --host 127.0.0.1 --port 8000
uvicorn client.service:app --host 127.0.0.1 --port 8001
```

Open http://127.0.0.1:8001. Set `SERVER_URL` to change the remote server URL,
`DATABASE_PATH` to change the server SQLite file, and `KEYSTORE_DIR` to change
the local private-key folder. By default, local keys are stored in
`accounts/<user_id>/`. The client binds to loopback by default; do not expose
this trusted service to an untrusted network.

The browser communicates only with the local client service. The local service
encrypts amounts, quantities, and metadata before sending them to the remote
server, and decrypts returned values locally. The remote server receives the
public context, public catalog identifiers, and ciphertext only.

The account card lists accounts with keys in the local keystore. Selecting one
fills the activation form.

## Using the GUI

Open the client at http://localhost:8001 (Docker) or http://127.0.0.1:8001
(local Python). Every result panel shows three things side by side: the
rounded value, the raw decrypted float before rounding, and a Base64 preview
of the ciphertext that travelled over the network.

1. **Activate**: press **Activate**, enter a **User ID**, choose a **CKKS
   profile** (Profile A by default, or Profile B), then press **Activate
   account**. The client generates `sk`, `pk` and `rk` locally, encrypts the
   initial balance 0 and sends only the public context and the ciphertext to
   the server. The new account appears in **Account list** and becomes the
   current account.
2. **Choose the current account**: pick it in the **User ID** selector of the
   **Current account** card, or click it in **Account list**. All other
   actions apply to this account.
3. **CheckBalance**: press **Check balance**. The client fetches the encrypted
   balance and decrypts it. A red warning appears when the decrypted balance is
   negative.
4. **Topup**: in **Add funds**, enter an integer or decimal amount and press
   **Encrypt and top up**. The panel shows the encrypted amount and the new
   balance.
5. **Transact**: in **Checkout**, choose a **Product**, a whole **Quantity**
   and a **Discount code** (NONE, SAVE10, LESS500, COMBO), then press
   **Encrypt and checkout**. Quantity and the metadata vector
   `[product_id, quantity, discount_id]` are encrypted; the panel shows the
   decrypted quantity, bill, new balance and metadata. The purchase still
   succeeds when the balance is too low, and the balance then shows as
   negative.
6. **GetTransact**: in **Transactions**, press **Refresh history**. Each row
   shows the transaction ID, the product, quantity and discount recovered from
   the encrypted metadata, the decrypted bill with its raw value, and a
   ciphertext preview.
7. **Export key**: press **Export key** to download `<user_id>-keys.zip`
   (`params.json`, `private_context.bin`, `public_context.bin`). Store it
   safely: it contains the secret key.
8. **Import key** (restore after the local keys are lost, for example after the
   client container restarts): activate the same **User ID** again with the
   same **CKKS profile**. The server already knows the account, so the client
   shows a key-mismatch message and marks the new local keys as needing
   import. Select the account, press **Import key** and choose the exported
   ZIP. The client asks the server (`POST /verify`) whether the archive's
   public key belongs to that user; keys from another account are rejected.
   The old balance and history decrypt correctly again.

## Profiles, keystore, and security

CKKS settings are loaded from `config/profile_*.json`, separate from the
application code:

| Parameter | Profile A | Profile B |
|---|---|---|
| Polynomial modulus degree `N` | 8192 | 16384 |
| Slots per ciphertext (`N/2`) | 4096 | 8192 |
| Coefficient modulus chain (bits) | `[50, 40, 40, 40, 48]` | `[60, 40, 40, 40, 40, 60]` |
| Total modulus size | 218 bits | 280 bits |
| Scaling factor Δ | 2^40 | 2^40 |
| Ciphertext × ciphertext multiplications without bootstrapping | 3 | 4 |
| Security level | 128-bit (TenSEAL/SEAL default check, left enabled) | 128-bit |

The transaction flow needs 2 consecutive multiplications, so both profiles
run every service. The measured depth limit is in
`tests/results/u07_depth_<profile>.json`. Profile A uses a
218-bit coefficient-modulus chain because the originally requested 240-bit
chain exceeds TenSEAL's enforced 128-bit-security limit for degree 8192. The
library security checks remain enabled; Profile B uses its 16384-degree chain.
An account's context and keys are isolated from every other account.

Each user has a local folder containing `private_context.bin`,
`public_context.bin`, `params.json`, and `profile.json`. The account identity
comes from the local folder name; a separate `account.json` is not used.
TenSEAL stores both the public key and relinearization key inside the serialized
public context. Therefore:

- `secret.key` is equivalent to `private_context.bin` (SK+PK+RK); it never leaves
  the local keystore.
- `public.key` plus `relin.key` are equivalent to `public_context.bin`
  (PK+RK); this file is sent to the remote store.

Key export downloads only `params.json`, `private_context.bin`, and
`public_context.bin` as a ZIP. Import derives and writes `profile.json` from
`params.json`. The local keystore, `.bin` files, `profile.json`, and
`*-keys.zip` archives are ignored by `.gitignore`. Never commit or share private
key material.

The UI shows the raw approximate CKKS decryption beside cent-rounded money.
Transaction IDs and quantities are rounded only when each raw value is within
0.01 of an integer; metadata outside that tolerance is marked unreliable.
Encrypted metadata slot order is `[product_id, quantity, discount_id]`; the
product and discount labels are looked up from the public `/catalog` response.

## REST API contract (server, port 8000)

All bodies are JSON (`Content-Type: application/json`). Every ciphertext and
the public context are TenSEAL 0.3.16 native serializations encoded as
**standard Base64** (RFC 4648, with padding, no line breaks). Plaintext values
of balances, top-up amounts, quantities and bills never appear in requests,
responses, the database or the server log.

Data that is sent in the clear on purpose: `user_id`, `product_id`,
`discount_code`, `tx_id`, and the public catalog. The server also sees request
times, request counts and message sizes.

### Status codes

| Code | Meaning |
|---|---|
| `200 OK` | Read or top-up succeeded |
| `201 Created` | Account activated or transaction recorded |
| `400 Bad Request` | Malformed JSON, wrong type, missing or extra field, empty string, invalid Base64, object that fails to load, CKKS parameters that match no allowed profile, context containing a secret key, wrong metadata slot count, unknown `product_id` or `discount_code` |
| `404 Not Found` | `user_id` has not been activated (**chosen convention** for inactive accounts) |
| `409 Conflict` | `POST /activate` for a `user_id` that already exists; the existing account is left untouched |
| `500 Internal Server Error` | Unexpected storage failure; the database transaction is rolled back |

Request validation runs before the account lookup, so a malformed request for
an unknown user returns `400`, not `404`. A rejected request never changes the
stored balance or history. Errors have the shape `{"detail": "<message>"}`;
schema errors always return `{"detail": "Invalid request"}`.

### `GET /catalog`

Public product list and discount rules (from `server/catalog.json`).

```json
{
  "products": [{"product_id": 1, "name": "Notebook", "price": 12500}, "..."],
  "discounts": [
    {"discount_code": "NONE",    "discount_id": 0, "percent": 0.0, "fixed": 0},
    {"discount_code": "SAVE10",  "discount_id": 1, "percent": 0.1, "fixed": 0},
    {"discount_code": "LESS500", "discount_id": 2, "percent": 0.0, "fixed": 500},
    {"discount_code": "COMBO",   "discount_id": 3, "percent": 0.1, "fixed": 500}
  ]
}
```

### Activate: `POST /activate` → `201`

| Field | Type | Description |
|---|---|---|
| `user_id` | string, non-empty | Account identifier |
| `context_b64` | string (Base64) | Public TenSEAL context: CKKS parameters + public key `pk` + relinearization key `rk`. Must **not** contain the secret key |
| `balance_ct_b64` | string (Base64) | Ciphertext of the initial balance `0`, encrypted by the client |

The server loads the context, rejects it if it holds a secret key or lacks
`pk`/`rk`, and checks that degree, modulus chain and scale match one of
`config/profile_*.json`. It stores the context, the matched profile and the
balance ciphertext under `user_id`.

```json
// request
{"user_id": "alice", "context_b64": "ClZeoRAEAQ...", "balance_ct_b64": "CgEB..."}
// response 201
{"status": "active", "user_id": "alice", "balance_ct_b64": "CgEB..."}
```

### Verify key ownership: `POST /verify` → `200`

Used by the client after a key import to check that the imported keys belong
to an existing account. Not one of the five spec services.

| Field | Type | Description |
|---|---|---|
| `user_id` | string, non-empty | Account identifier |
| `public_key` | string (Base64) | Public TenSEAL context (same format as `context_b64`); must not contain the secret key |

The server compares the serialized public key with the one stored for
`user_id`. The response body is a bare JSON boolean: `true` if they match,
`false` if they differ **or the account does not exist** (this endpoint does
not return `404`). An invalid or secret-key-bearing context returns `400`.

```json
// request
{"user_id": "alice", "public_key": "ClZeoRAEAQ..."}
// response 200
true
```

### CheckBalance: `GET /balance/{user_id}` → `200`

```json
{"user_id": "alice", "balance_ct_b64": "CgEB..."}
```

### Topup: `POST /topup` → `200`

| Field | Type | Description |
|---|---|---|
| `user_id` | string, non-empty | Account identifier |
| `amount_ct_b64` | string (Base64) | Ciphertext of the top-up amount (integer or decimal) |

The server computes `balance' = balance ⊕ amount` (levels aligned with
TenSEAL `auto_mod_switch`) and stores it.

```json
// request
{"user_id": "alice", "amount_ct_b64": "CgEB..."}
// response 200
{"user_id": "alice", "balance_ct_b64": "CgEB..."}
```

### Transact: `POST /transact` → `201`

| Field | Type | Description |
|---|---|---|
| `user_id` | string, non-empty | Account identifier |
| `product_id` | integer | Must exist in the catalog |
| `discount_code` | string or `null` (optional) | Must exist in the catalog; omitted or `null` means `NONE` |
| `quantity_ct_b64` | string (Base64) | Ciphertext of the quantity, 1 slot |
| `metadata_ct_b64` | string (Base64) | Ciphertext vector of 3 slots: `[product_id, quantity, discount_id]` |

The server evaluates Algorithm 1 of the spec: it encrypts the price `p`,
`1 − d` and `k` with the account's `pk`, then computes
`t = ((Enc(p) ⊗ Enc(q)) ⊗ Enc(1−d)) ⊖ Enc(k)` and `balance' = balance ⊖ t`.
Each `⊗` is a ciphertext-by-ciphertext multiplication followed by
relinearization and rescaling (TenSEAL `auto_relin`/`auto_rescale`). The
balance update and the new history row are committed in one SQLite
transaction. The balance may become negative; the client detects this after
decryption.

```json
// request
{"user_id": "alice", "product_id": 1, "discount_code": "COMBO",
 "quantity_ct_b64": "CgEB...", "metadata_ct_b64": "CgEB..."}
// response 201
{"tx_id": 1, "bill_ct_b64": "CgEB...", "balance_ct_b64": "CgEB..."}
```

### GetTransact: `GET /transactions/{user_id}` → `200`

History in `tx_id` order. An active account with no purchases returns an
empty list.

```json
{"user_id": "alice",
 "transactions": [{"tx_id": 1, "metadata_ct_b64": "CgEB...", "bill_ct_b64": "CgEB..."}]}
```

## Validation

Run all tests with `python -m pytest tests` (on Windows with the Python
launcher: `py -3 -m pytest tests`). Client integration tests start a live
local HTTP server and exercise the trusted service against it.

| File | Covers |
|---|---|
| `tests/test_server.py` | U01, U02 (server restart), U03, U04/U05 chain, rollback on failed history insert |
| `tests/test_limits.py` | U07 depth limit per profile (writes `tests/results/u07_depth_<profile>.json`), U08 invalid payloads and undetected forged ciphertexts, U09 foreign relinearization key, U10 inactive account |
| `tests/test_client.py` | End-to-end flow, key export/import and restart, error metrics |

| `tests/test_client_keystore.py`, `tests/test_client_readings.py` | Local keystore import/export, rounding of decrypted readings |
| `tests/test_key_management.py`, `tests/test_multi_account.py`, `tests/test_serialization.py` | Crypto module: private/public context split, key reload, two accounts, Base64 serialization |

### Performance and accuracy (both profiles)

All scripts run from this directory, use every profile in `config/`, and write
CSV summaries plus raw JSON to `benchmarks/results/`. Timings use
`time.perf_counter_ns`, 5 warm-up + 30 measured runs, and P95 by nearest rank
(position `ceil(0.95 n)` in the sorted samples, 1-based).

```powershell
py -3 benchmarks/server_benchmark.py
```

```powershell
py -3 benchmarks/client_benchmark.py
```

```powershell
py -3 benchmarks/accuracy_test.py
```

| Script | Measures | Output |
|---|---|---|
| `server_benchmark.py` | Server evaluation: Add, Sub, Mult, relinearization, rescale, mod-switch, Enc of catalog values, full Algorithm 1; artifact sizes (binary and Base64). No network, no database | `server_summary.csv`, `server_artifact_sizes.csv`, `server_raw_<profile>.json` |
| `client_benchmark.py` | Key generation; client encode+encrypt and decrypt+decode; end-to-end Topup and Transact over HTTP against the real server with SQLite | `client_summary.csv`, `client_raw_<profile>.json` |
| `accuracy_test.py` | Five sequential transaction sequences per profile from `benchmarks/data/accuracy_sequences.json` (topups, purchases with and without discounts, negative balance). Absolute and relative error after every balance change and for every bill, raw values before rounding, metadata ID recovery | `accuracy_steps.csv`, `accuracy_summary.csv`, `accuracy_raw.json` |

`benchmarks/results/environment.json` records the OS, CPU, Python and TenSEAL
versions used for the committed results.

Test data: `server/catalog.json` (products and discount rules),
`config/profile_*.json` (CKKS parameters) and
`benchmarks/data/accuracy_sequences.json` (accuracy sequences; the accepted
absolute error of 1.0 was fixed in that file before the run).