-- identity 006: one-time links -- a password reset asked for on the sign-in page, or an
-- invitation to a new account -- as tokens. Only the SHA-256 of a token is stored; the
-- token itself travels in the mail (or is handed over by an admin) and is spent on first
-- use. Expired and spent ones are purged with the sessions.
CREATE TABLE identity.tokens (
    token_hash  text        PRIMARY KEY,
    account_id  bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    kind        text        NOT NULL CHECK (kind IN ('reset', 'invite')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    used_at     timestamptz
);
CREATE INDEX tokens_account_idx ON identity.tokens (account_id);
CREATE INDEX tokens_expires_idx ON identity.tokens (expires_at);
