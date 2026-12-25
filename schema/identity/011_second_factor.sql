-- identity 011: the second factor and the admin step-up (docs/login.md "The second factor", docs/api.md "Tokens").
-- identity.second_factors holds an account's authenticator app (kind totp): the app's key sealed under the suite's
-- login secret (Hearth::Identity::TOTP::seal -- a copy of the database alone gives up no keys), when it was enrolled,
-- when the first code confirmed it (an unconfirmed row counts for nothing), when a code was last accepted, and the
-- time step of that code (last_code_at), so a code is never accepted twice. identity.recovery_codes are the ten
-- one-time codes handed out at enrolment, hashed like the other one-time secrets, each spent once (used_at).
-- identity.sessions.second_factor_at says when the session last proved the factor: the admin page asks again after
-- an hour. identity.oauth_tokens takes a fourth kind, 'admin': the one-hour token the API's admin abilities need,
-- minted by the step-up (POST /auth/admin-token) and bound to the sign-in's session like an access token. Personal
-- tokens of scope admin are revoked here: admin abilities run on the step-up's token from now on, never on a token
-- that outlives sign-ins -- each revocation leaves an audit row, so the account page and Activity say what happened.
-- IF NOT EXISTS where it can be said: several identity nodes apply their migrations at an upgrade, and the second to
-- get here must not fail on what the first added.
CREATE TABLE IF NOT EXISTS identity.second_factors (
    account_id    bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    kind          text        NOT NULL CHECK (kind IN ('totp')),
    secret        text        NOT NULL,
    enrolled_at   timestamptz NOT NULL DEFAULT now(),
    confirmed_at  timestamptz,
    last_used_at  timestamptz,
    last_code_at  bigint,
    PRIMARY KEY (account_id, kind)
);
CREATE TABLE IF NOT EXISTS identity.recovery_codes (
    code_hash   text        PRIMARY KEY,
    account_id  bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    created_at  timestamptz NOT NULL DEFAULT now(),
    used_at     timestamptz
);
CREATE INDEX IF NOT EXISTS recovery_codes_account_idx ON identity.recovery_codes (account_id);
ALTER TABLE identity.sessions ADD COLUMN IF NOT EXISTS second_factor_at timestamptz;
ALTER TABLE identity.oauth_tokens DROP CONSTRAINT IF EXISTS oauth_tokens_kind_check;
ALTER TABLE identity.oauth_tokens ADD CONSTRAINT oauth_tokens_kind_check CHECK (kind IN ('access', 'refresh', 'personal', 'admin'));
INSERT INTO identity.audit (account_id, event, details)
    SELECT account_id, 'token.revoked', jsonb_build_object('id', left(token_hash, 12), 'name', name, 'reason', 'admin abilities run on the one-hour admin token now')
      FROM identity.oauth_tokens WHERE kind = 'personal' AND scope = 'admin';
DELETE FROM identity.oauth_tokens WHERE kind = 'personal' AND scope = 'admin';
