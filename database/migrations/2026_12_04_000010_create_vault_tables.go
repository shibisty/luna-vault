package migrations

import (
	"context"

	ormstore "migration-orm"
)

// The vault (see README.md for the keys and what each blob is bound to).
//
// A principal is a dashboard developer who set a vault passphrase: an
// X25519 key pair whose private key is sealed twice, by the passphrase
// (Argon2id, parameters in kdf) and by a recovery code.
//
// A vault belongs to an application. Its data key (DEK) is kept wrapped in
// vault_keys: by a master key for a "server" vault (holder 'master', the
// master key's id), or to each member's public key for a "sealed" vault
// (holder 'principal', the member's user id). Secrets are one encrypted
// JSON payload each; name, kind, url and tags stay plain for lists and
// search. secret_versions keeps the previous payloads.
//
// vault_unlocks holds a developer's private key sealed by a key derived
// from an unlock token the dashboard keeps in a cookie: the row alone
// opens nothing. vault_audit is append-only (a trigger refuses UPDATE,
// DELETE and TRUNCATE) and chained by SHA-256.
const createVault = `
CREATE TABLE vault_principals (
    user_id                 varchar(64) PRIMARY KEY,
    public_key              bytea NOT NULL,
    private_key_enc         bytea NOT NULL,
    recovery_enc            bytea NOT NULL,
    kdf                     jsonb NOT NULL,
    failed_unlocks          integer NOT NULL DEFAULT 0,
    locked_until            timestamp,
    created_at              timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    passphrase_changed_at   timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    recovery_changed_at     timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'UTC')
);

CREATE TABLE vaults (
    id           uuid PRIMARY KEY,
    app_id       uuid NOT NULL,
    name         varchar(100) NOT NULL,
    kind         varchar(16) NOT NULL CHECK (kind IN ('server', 'sealed')),
    dek_version  integer NOT NULL DEFAULT 1,
    created_by   varchar(64) NOT NULL,
    created_at   timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    updated_at   timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'UTC')
);
CREATE UNIQUE INDEX vaults_name ON vaults (app_id, lower(name));

CREATE TABLE vault_keys (
    vault_id     uuid NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
    dek_version  integer NOT NULL,
    holder_kind  varchar(16) NOT NULL CHECK (holder_kind IN ('master', 'principal')),
    holder_id    varchar(64) NOT NULL,
    wrapped      bytea NOT NULL,
    created_at   timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    PRIMARY KEY (vault_id, dek_version, holder_kind, holder_id)
);

CREATE TABLE vault_members (
    vault_id  uuid NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
    user_id   varchar(64) NOT NULL,
    role      varchar(16) NOT NULL CHECK (role IN ('owner', 'editor', 'viewer')),
    added_by  varchar(64) NOT NULL,
    added_at  timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    PRIMARY KEY (vault_id, user_id)
);
CREATE INDEX vault_members_user ON vault_members (user_id);

CREATE TABLE secrets (
    id            uuid PRIMARY KEY,
    vault_id      uuid NOT NULL REFERENCES vaults (id) ON DELETE CASCADE,
    name          varchar(200) NOT NULL,
    kind          varchar(16) NOT NULL,
    url           varchar(2000) NOT NULL DEFAULT '',
    tags          jsonb NOT NULL DEFAULT '[]',
    version       integer NOT NULL DEFAULT 1,
    dek_version   integer NOT NULL,
    payload       bytea NOT NULL,
    rotate_after  timestamp,
    created_by    varchar(64) NOT NULL,
    updated_by    varchar(64) NOT NULL,
    created_at    timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    updated_at    timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'UTC')
);
CREATE UNIQUE INDEX secrets_name ON secrets (vault_id, lower(name));

CREATE TABLE secret_versions (
    secret_id    uuid NOT NULL REFERENCES secrets (id) ON DELETE CASCADE,
    version      integer NOT NULL,
    dek_version  integer NOT NULL,
    payload      bytea NOT NULL,
    updated_by   varchar(64) NOT NULL,
    updated_at   timestamp NOT NULL,
    PRIMARY KEY (secret_id, version)
);

CREATE TABLE vault_unlocks (
    token_hash       bytea PRIMARY KEY,
    user_id          varchar(64) NOT NULL REFERENCES vault_principals (user_id) ON DELETE CASCADE,
    private_key_enc  bytea NOT NULL,
    ip               varchar(64) NOT NULL DEFAULT '',
    created_at       timestamp NOT NULL DEFAULT (now() AT TIME ZONE 'UTC'),
    expires_at       timestamp NOT NULL
);
CREATE INDEX vault_unlocks_user ON vault_unlocks (user_id, expires_at);

CREATE TABLE vault_audit (
    id         bigint PRIMARY KEY,
    at         timestamp NOT NULL,
    actor      varchar(80) NOT NULL,
    ip         varchar(64) NOT NULL DEFAULT '',
    action     varchar(32) NOT NULL,
    app_id     uuid,
    vault_id   uuid,
    secret_id  uuid,
    subject    varchar(200) NOT NULL DEFAULT '',
    fields     jsonb NOT NULL DEFAULT '[]',
    ok         boolean NOT NULL,
    detail     jsonb NOT NULL DEFAULT '{}',
    prev_hash  bytea NOT NULL,
    hash       bytea NOT NULL
);
CREATE SEQUENCE vault_audit_id_seq OWNED BY vault_audit.id;
CREATE INDEX vault_audit_vault ON vault_audit (vault_id, id DESC);
CREATE INDEX vault_audit_actor ON vault_audit (actor, id DESC);

CREATE FUNCTION vault_audit_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'vault_audit is append-only';
END
$$ LANGUAGE plpgsql;
CREATE TRIGGER vault_audit_no_change BEFORE UPDATE OR DELETE ON vault_audit
    FOR EACH ROW EXECUTE FUNCTION vault_audit_append_only();
CREATE TRIGGER vault_audit_no_truncate BEFORE TRUNCATE ON vault_audit
    FOR EACH STATEMENT EXECUTE FUNCTION vault_audit_append_only();
`

func init() {
	register(ormstore.Migration{
		Name: "2026_12_04_000010_create_vault_tables",
		Up: func(ctx context.Context, db *ormstore.DB) error {
			_, err := db.ExecContext(ctx, createVault)
			return err
		},
		Down: func(ctx context.Context, db *ormstore.DB) error {
			_, err := db.ExecContext(ctx, `
DROP TABLE IF EXISTS vault_audit, vault_unlocks, secret_versions, secrets, vault_members, vault_keys, vaults, vault_principals;
DROP SEQUENCE IF EXISTS vault_audit_id_seq;
DROP FUNCTION IF EXISTS vault_audit_append_only();`)
			return err
		},
	})
}
