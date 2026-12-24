-- identity 010: the API's tokens (docs/api.md). identity.oauth_tokens grows a third kind, 'personal': a token a
-- person mints through the API, with a name and a scope (read, write or admin), that outlives sign-ins by design --
-- so session_id becomes nullable (a personal token has no session; an access or refresh token still dies with its
-- session by the CASCADE). last_used_at says when a token last opened a door (touched at most once a minute).
-- successor_hash and rotated_at are the refresh rotation's memory: a spent refresh token keeps its row until it
-- expires, pointing at the pair that replaced it, so a client that lost the answer to its refresh may present the
-- old token once more within the grace window and still end up with a working pair
-- (Hearth::Identity::Store::api_refresh has the reasoning).
-- identity.accounts grows recovery_email: when set, the forgot-password link is mailed there instead of to the
-- mailbox the person may be locked out of. identity.sessions grows via and user_agent: a session the API made says
-- so ('api') and remembers the client's user agent, so the sessions list can tell a script from a browser.
-- IF NOT EXISTS where it can be said: several identity nodes apply their migrations at an upgrade, and the second
-- to get here must not fail on what the first added.
ALTER TABLE identity.oauth_tokens DROP CONSTRAINT IF EXISTS oauth_tokens_kind_check;
ALTER TABLE identity.oauth_tokens ADD CONSTRAINT oauth_tokens_kind_check CHECK (kind IN ('access', 'refresh', 'personal'));
ALTER TABLE identity.oauth_tokens ALTER COLUMN session_id DROP NOT NULL;
ALTER TABLE identity.oauth_tokens
    ADD COLUMN IF NOT EXISTS name           text,
    ADD COLUMN IF NOT EXISTS scope          text        NOT NULL DEFAULT 'write' CHECK (scope IN ('read', 'write', 'admin')),
    ADD COLUMN IF NOT EXISTS last_used_at   timestamptz,
    ADD COLUMN IF NOT EXISTS successor_hash text,
    ADD COLUMN IF NOT EXISTS rotated_at     timestamptz;
CREATE INDEX IF NOT EXISTS oauth_tokens_personal_idx ON identity.oauth_tokens (account_id) WHERE kind = 'personal';
ALTER TABLE identity.accounts ADD COLUMN IF NOT EXISTS recovery_email text;
ALTER TABLE identity.sessions
    ADD COLUMN IF NOT EXISTS via        text,
    ADD COLUMN IF NOT EXISTS user_agent text;
