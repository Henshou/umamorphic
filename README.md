# Umamorphic CKKS Store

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

## Profiles, keystore, and security

CKKS settings are loaded from `config/profile_*.json`. Profile A uses a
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

## Validation

Run all tests with `python -m pytest tests`. Client integration tests start a
live local HTTP server and exercise the trusted service against it.