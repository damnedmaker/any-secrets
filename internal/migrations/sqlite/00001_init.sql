-- +goose Up

CREATE TABLE tenant_keys (
    tenant_id     TEXT NOT NULL PRIMARY KEY,
    master_key_id TEXT NOT NULL,
    wrapped_key   BLOB NOT NULL,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE secrets (
    id          TEXT NOT NULL PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    name        TEXT NOT NULL,
    description TEXT NOT NULL,
    origin      TEXT NOT NULL CHECK (origin IN ('helm', 'generated')),
    version     INTEGER NOT NULL,
    author      TEXT NOT NULL,
    updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (tenant_id, name)
);

-- charset is empty for a value from helm.
CREATE TABLE secret_values (
    secret_id  TEXT NOT NULL REFERENCES secrets (id) ON DELETE CASCADE,
    key_name   TEXT NOT NULL,
    version    INTEGER NOT NULL,
    charset    TEXT NOT NULL,
    ciphertext BLOB NOT NULL,
    PRIMARY KEY (secret_id, key_name)
);

CREATE TABLE written_files (
    tenant_id  TEXT NOT NULL,
    key_hmac   BLOB NOT NULL,
    digest     BLOB NOT NULL,
    written_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    PRIMARY KEY (tenant_id, key_hmac)
);
