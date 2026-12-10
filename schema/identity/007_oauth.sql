-- identity 007: OAuth2 for the suite's own apps that cannot ride the session cookie -- Roundcube signs in
-- with an authorization code and speaks XOAUTH2 to Dovecot, which asks the login service about the token.
-- Codes and tokens hang off the session: a logout deletes the session and every token with it, so one
-- logout signs out everywhere. Only SHA-256 hashes are stored; the secrets travel once.
CREATE TABLE identity.oauth_clients (
    client_id    text        PRIMARY KEY,
    name         text        NOT NULL,
    secret_hash  text        NOT NULL,
    redirect_uri text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE identity.oauth_codes (
    code_hash    text        PRIMARY KEY,
    client_id    text        NOT NULL REFERENCES identity.oauth_clients (client_id) ON DELETE CASCADE,
    session_id   text        NOT NULL REFERENCES identity.sessions (session_id) ON DELETE CASCADE,
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    redirect_uri text        NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);
CREATE INDEX oauth_codes_expires_idx ON identity.oauth_codes (expires_at);
CREATE TABLE identity.oauth_tokens (
    token_hash   text        PRIMARY KEY,
    kind         text        NOT NULL CHECK (kind IN ('access', 'refresh')),
    client_id    text        NOT NULL REFERENCES identity.oauth_clients (client_id) ON DELETE CASCADE,
    session_id   text        NOT NULL REFERENCES identity.sessions (session_id) ON DELETE CASCADE,
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL
);
CREATE INDEX oauth_tokens_session_idx ON identity.oauth_tokens (session_id);
CREATE INDEX oauth_tokens_expires_idx ON identity.oauth_tokens (expires_at);
