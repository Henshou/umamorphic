# Umamorphic CKKS Store

## Run the services

Install dependencies with `python -m pip install -r requirements.txt`, then
start both processes from this directory:

```powershell
uvicorn server.app:app --host 127.0.0.1 --port 8000
uvicorn client.service:app --host 127.0.0.1 --port 8001
```

Open http://127.0.0.1:8001. Set `SERVER_URL` to change the remote server URL,
`DATABASE_PATH` to change the server SQLite file, and `KEYSTORE_DIR` to change
the local private-key folder. The client binds to loopback by default; do not
expose this trusted service to an untrusted network.

The browser communicates only with the local client service. The local service
encrypts amounts, quantities, and metadata before sending them to the remote
server, and decrypts returned values locally. The remote server receives the
public context, public catalog identifiers, and ciphertext only.

## Profiles, keystore, and security

CKKS settings are loaded from `config/profile_*.json`. Profile A uses a
218-bit coefficient-modulus chain because the originally requested 240-bit
chain exceeds TenSEAL's enforced 128-bit-security limit for degree 8192. The
library security checks remain enabled; Profile B uses its 16384-degree chain.
An account's context and keys are isolated from every other account.

Each user has a local folder containing `params.json`, `secret.key`,
`public.key`, `relin.key`, and `private.context`. These key files use native
TenSEAL 0.3.16 serialization; `params.json` records the profile and exact TenSEAL
version. The combined private context lets the client reload the same keys
after a restart. Key export downloads these files as a ZIP; key import restores
that archive locally.

`secret.key`, `private.context`, the local keystore, and key archives contain
private key material. They are ignored by `.gitignore`; never commit, upload to
the remote store, or share them. Keep protected backups. The remote server
rejects contexts that contain a secret key.

The UI shows the raw approximate CKKS decryption beside cent-rounded money.
Transaction IDs and quantities are rounded only when each raw value is within
0.01 of an integer; metadata outside that tolerance is marked unreliable.
Encrypted metadata slot order is `[product_id, quantity, discount_id]`; the
product and discount labels are looked up from the public `/catalog` response.

## Validation

Run all tests with `python -m pytest tests`. Client integration tests start a
live local HTTP server and exercise the trusted service against it.