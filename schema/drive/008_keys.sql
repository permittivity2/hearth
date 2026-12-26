-- drive 008: the drive's blobs encrypted at rest (docs/drive.md, "Encryption at rest"). One key per account, made on
-- first need by the drive or webdav daemon (or hearth drive encrypt): 32 random bytes wrapped with AES-256-GCM by the
-- suite key (/etc/hearth/secrets/drive.key, never in the database), the account id as the associated data. A blob's
-- header names its key_id; the blob's own key is derived from the account key and the blob's uuid and is never stored.
-- Rotating the suite key re-wraps these rows and touches no blob. The key goes with the account (ON DELETE CASCADE).
CREATE TABLE drive.keys (
    key_id     serial      PRIMARY KEY,
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    wrapped    bytea       NOT NULL,
    created    timestamptz NOT NULL DEFAULT now(),
    UNIQUE (account_id)
);
