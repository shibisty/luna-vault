# luna-vault

The secrets of applications registered in luna-dashboard: passwords, API keys of other services,
connection data, SSH keys, notes. For the helpdesk and the integrations that come next; for now the
developer keeps them through the dashboard.

An API-only [fullstack](https://github.com/shibisty/fullstack.go) application on Postgres. It has
**no public API**: only the dashboard calls its `/internal/v1` (nginx routes nothing here). Design
notes: the project doc `luna-vault.md`.

## Keys

```
VAULT_MASTER_KEYS (env, versioned)            vault passphrase (per developer)
  │ AES-256-GCM                                 │ Argon2id
  ▼                                             ▼
data key of a *server* vault           developer's X25519 private key   (a copy sealed by the recovery code)
  │                                             │ sealed box
  │                                             ▼
  │                                    data key of a *sealed* vault (one copy per member)
  ▼                                             ▼
a secret's fields: one JSON, AES-256-GCM, bound to vault, secret, version and key version
```

- **Server vault**: the data key is wrapped by the active master key. Luna's services will be able
  to read it without a person (not yet). People still need to unlock with their passphrase to see
  or change anything: that is access control.
- **Sealed vault**: the data key is sealed to its members' public keys only. Without a member's
  passphrase (or recovery code) nobody decrypts it, the server included, even with the database
  and the master keys. A forgotten passphrase without the recovery code loses it, by design.
- **Unlock**: `POST /internal/v1/me/unlock` checks the passphrase and returns a token for
  `VAULT_UNLOCK_TTL` (15 min). The developer's private key is kept in `vault_unlocks` sealed by a
  key derived from that token; the dashboard holds the token in an HttpOnly cookie. The table alone
  opens nothing, and any replica can serve.
- **Binding**: every blob carries its place in its AAD (`luna-vault/secret/v1|vault|secret|version|key
  version`, `luna-vault/dek/v1|vault|version|holder`, …): a blob copied into another row does not
  open. Blob format `0x01 | nonce (12) | ciphertext+tag`.
- Five wrong passphrases (`VAULT_UNLOCK_ATTEMPTS`) lock unlocking for `VAULT_UNLOCK_LOCKOUT`.
  Argon2id parameters are stored per developer and raised at the next unlock when the configuration
  asks for more. At most `VAULT_KDF_CONCURRENCY` derivations run at once (each takes its memory).

## What is plain, what is not

Plain (lists and search): vault names and kinds; secret names, kinds, addresses (`url`; one with a
user or password in it is refused), tags, dates, who changed them. Encrypted: every field of a
secret, secret or not. The API hides secret fields' values until `…/reveal`, which is logged with
the field names and limited to `VAULT_REVEAL_RATE` (30) a minute per developer. A `PUT` with a
secret field's `"value": null` keeps its value, so editing needs no reveal.

## Audit log

`vault_audit` gets a line for every setup, unlock (and failure), lock, passphrase change, recovery,
vault and secret change and reveal: who, from where, which vault/secret, which fields, never
values. A trigger refuses `UPDATE`, `DELETE` and `TRUNCATE`; each line carries the SHA-256 of the
one before, and `go run . vault:audit-verify` walks the chain.

## Master keys

```bash
go run . vault:new-master-key v2       # v2:<base64>
# add it: VAULT_MASTER_KEYS=v1:…,v2:…  VAULT_MASTER_KEY_ACTIVE=v2, restart, then
go run . vault:rotate-master           # rewraps the data keys of server vaults
# now v1 may leave VAULT_MASTER_KEYS
```

Database backups hold ciphertext only; back up the master keys apart (two offline copies).

## API

[`docs/internal.yaml`](docs/internal.yaml) (OpenAPI 3.1) at `GET /internal/openapi.yaml`, Swagger UI
at `/internal/docs` with `API_DOCS=true`. A test keeps it in step with the routes. Every request
carries `Authorization: Bearer <VAULT_DASHBOARD_TOKEN>`, `X-Luna-User` (the developer),
`X-Luna-Client-IP` and, where needed, `X-Vault-Unlock`. No answer is cached.

| Request | |
|---|---|
| `GET /internal/v1/me` | passphrase set? unlocked until? locked until? |
| `POST /internal/v1/me/setup` · `unlock` · `lock` · `passphrase` · `recover` · `recovery-code` | the passphrase and the recovery code |
| `GET /internal/v1/me/audit` | what the developer did |
| `GET/POST /internal/v1/apps/{app}/vaults`, `GET/PATCH/DELETE …/vaults/{vault}` | vaults (`DELETE /internal/v1/apps/{app}`: all of them) |
| `GET/POST …/vaults/{vault}/secrets`, `GET/PUT/DELETE …/secrets/{secret}` | secrets; `PUT` with `If-Match` |
| `POST …/secrets/{secret}/reveal` | values |
| `GET …/secrets/{secret}/versions`, `POST …/versions/{n}/restore` | the previous `VAULT_KEEP_VERSIONS` (10) |
| `GET …/vaults/{vault}/audit` | the vault's log |

## Not yet

Luna's services reading server vaults (grants, a Go client), sharing sealed vaults with other
developers (members, a new data key when one leaves), export/import, a KMS instead of env master
keys. The rate limit counts in memory (one replica).

## Run

From the workspace root (`luna/`): `gtr install`. Then here:

```bash
cp .env.example .env     # DATABASE_DSN, VAULT_MASTER_KEYS (go run . vault:new-master-key), VAULT_DASHBOARD_TOKEN
gtr dev                  # http://localhost:8085
```

## Tests

```bash
TEST_DATABASE_DSN=postgres://… go test ./...
```

The database tests need an empty Postgres database (15 or newer) and are skipped without it.

## License

MIT
