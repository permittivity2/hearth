-- identity 012: OAuth 2.1 for apps and AI clients (docs/login.md "Apps and AI clients", docs/api.md "Apps and AI
-- clients"). identity.oauth_clients grows what a client that registered itself (RFC 7591: a phone's or a laptop's
-- Claude, a script) needs beside the suite's own (Roundcube, hearth-api, hearth-search): kind ('suite' | 'app'),
-- public (no secret -- PKCE stands in for one, so secret_hash may be null), several redirect URIs (redirect_uris as a
-- list; redirect_uri keeps the first for the code that reads one), the client's own words (client_uri, logo_uri), the
-- scopes it may ask for, who registered it (registered_by: the client address), the registration document as it came
-- (metadata) and when a token of its last opened a door. identity.oauth_consents is what an account allowed a client:
-- the scopes, when, and when last used; the row gone (Disconnect on the account page or over the API) takes the
-- client's tokens of that account with it. identity.oauth_codes grows PKCE (code_challenge, S256 only), the scope
-- asked for and the resource the client named. identity.oauth_tokens takes a fifth kind, 'app': an access token of a
-- registered app, bound to no session (signing out of a browser must not disconnect a phone's Claude), resolved by
-- api_token_resolve like the rest; its refresh token is kind 'refresh' under the app's client id, with no session
-- either, rotated with the same grace window as the API's own.
-- IF NOT EXISTS where it can be said: several identity nodes apply their migrations at an upgrade, and the second to
-- get here must not fail on what the first added.
ALTER TABLE identity.oauth_clients
    ADD COLUMN IF NOT EXISTS kind          text        NOT NULL DEFAULT 'suite' CHECK (kind IN ('suite', 'app')),
    ADD COLUMN IF NOT EXISTS public        boolean     NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS redirect_uris jsonb,
    ADD COLUMN IF NOT EXISTS client_uri    text,
    ADD COLUMN IF NOT EXISTS logo_uri      text,
    ADD COLUMN IF NOT EXISTS scope         text,
    ADD COLUMN IF NOT EXISTS registered_by text,
    ADD COLUMN IF NOT EXISTS metadata      jsonb,
    ADD COLUMN IF NOT EXISTS last_used_at  timestamptz;
ALTER TABLE identity.oauth_clients ALTER COLUMN secret_hash DROP NOT NULL;
CREATE TABLE IF NOT EXISTS identity.oauth_consents (
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    client_id    text        NOT NULL REFERENCES identity.oauth_clients (client_id) ON DELETE CASCADE,
    scope        text        NOT NULL,
    granted_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    PRIMARY KEY (account_id, client_id)
);
CREATE INDEX IF NOT EXISTS oauth_consents_client_idx ON identity.oauth_consents (client_id);
ALTER TABLE identity.oauth_codes
    ADD COLUMN IF NOT EXISTS code_challenge text,
    ADD COLUMN IF NOT EXISTS scope          text,
    ADD COLUMN IF NOT EXISTS resource       text;
ALTER TABLE identity.oauth_tokens DROP CONSTRAINT IF EXISTS oauth_tokens_kind_check;
ALTER TABLE identity.oauth_tokens ADD CONSTRAINT oauth_tokens_kind_check CHECK (kind IN ('access', 'refresh', 'personal', 'admin', 'app'));
CREATE INDEX IF NOT EXISTS oauth_tokens_client_account_idx ON identity.oauth_tokens (client_id, account_id);
