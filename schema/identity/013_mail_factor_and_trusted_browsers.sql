-- identity 013: the mail factor and trusted browsers (docs/login.md "The second factor", steps 2 and 3 of the plan).
-- identity.second_factors takes a second kind, 'mail': a one-time code mailed to the account's recovery address, for a
-- person without an authenticator app or as the fallback beside one; for that kind `secret` holds the address the factor
-- was enrolled for (no key: the mailbox is the factor) and confirmed_at is set at once, since the address was confirmed
-- before. identity.accounts.recovery_email_confirmed_at says when the recovery address was confirmed by its own link
-- (cleared when the address changes; the mail factor goes with it); second_factor_required marks an account an operator
-- told to enrol (hearth account 2fa require). identity.tokens takes a third kind, 'confirm': the recovery address's
-- confirmation link. identity.second_factor_challenges is one sign-in or step-up waiting for the factor: a login
-- (the browser's or a client's attempt token, hashed, before any session exists) or a step-up (bound to the session);
-- when a code is mailed the row keeps its hash, the approve link's hash, where it went and when, the tries; approved_at
-- says the code was right or the link's Approve button pressed, refused_at that "This wasn't me" was, used_at that the
-- sign-in or step-up it bought is done -- a challenge is spent once. identity.trusted_browsers are the browsers (and
-- hearth-cli devices) a person ticked "trust this browser for 30 days" on: a random token in a cookie, hashed here, bound
-- to the account, with a name read from the user agent; a sign-in from one skips the factor, the admin step-up never does.
-- IF NOT EXISTS where it can be said: several identity nodes apply their migrations at an upgrade, and the second to
-- get here must not fail on what the first added.
ALTER TABLE identity.second_factors DROP CONSTRAINT IF EXISTS second_factors_kind_check;
ALTER TABLE identity.second_factors ADD CONSTRAINT second_factors_kind_check CHECK (kind IN ('totp', 'mail'));
ALTER TABLE identity.accounts ADD COLUMN IF NOT EXISTS recovery_email_confirmed_at timestamptz;
ALTER TABLE identity.accounts ADD COLUMN IF NOT EXISTS second_factor_required boolean NOT NULL DEFAULT false;
ALTER TABLE identity.tokens DROP CONSTRAINT IF EXISTS tokens_kind_check;
ALTER TABLE identity.tokens ADD CONSTRAINT tokens_kind_check CHECK (kind IN ('reset', 'invite', 'confirm'));
CREATE TABLE IF NOT EXISTS identity.second_factor_challenges (
    challenge_id  bigserial    PRIMARY KEY,
    account_id    bigint       NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    kind          text         NOT NULL CHECK (kind IN ('login', 'step-up')),
    attempt_hash  text,
    session_id    text         REFERENCES identity.sessions (session_id) ON DELETE CASCADE,
    client        text,
    user_agent    text,
    next_path     text,
    created_at    timestamptz  NOT NULL DEFAULT now(),
    expires_at    timestamptz  NOT NULL,
    code_hash     text,
    link_hash     text,
    sent_to       text,
    sent_at       timestamptz,
    tries         integer      NOT NULL DEFAULT 0,
    approved_at   timestamptz,
    approved_via  text,
    refused_at    timestamptz,
    used_at       timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS second_factor_challenges_attempt_idx ON identity.second_factor_challenges (attempt_hash) WHERE attempt_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS second_factor_challenges_session_idx ON identity.second_factor_challenges (session_id) WHERE session_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS second_factor_challenges_link_idx ON identity.second_factor_challenges (link_hash) WHERE link_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS second_factor_challenges_account_idx ON identity.second_factor_challenges (account_id, created_at);
CREATE TABLE IF NOT EXISTS identity.trusted_browsers (
    token_hash    text         PRIMARY KEY,
    account_id    bigint       NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    name          text,
    client        text,
    user_agent    text,
    created_at    timestamptz  NOT NULL DEFAULT now(),
    last_seen_at  timestamptz  NOT NULL DEFAULT now(),
    expires_at    timestamptz  NOT NULL
);
CREATE INDEX IF NOT EXISTS trusted_browsers_account_idx ON identity.trusted_browsers (account_id);
