-- identity 030: security notices and the account lock (docs/login.md "Security notices" and "Locking an account";
-- docs/glossary.md "lock"). Additive only: two nullable columns on identity.accounts (no default, so the ALTER does not
-- rewrite a populated table), new tables, two new one-time link kinds, and two functions replaced with the lock added.
-- IF NOT EXISTS / OR REPLACE where it can be said: several identity nodes apply their migrations at an upgrade.
--
-- The lock: locked_at set = nothing signs in to the account on any door (the sign-in page, the API, HTTP Basic, IMAP and
-- SMTP submission through Dovecot's passdb, XOAUTH2, DAV, OAuth) and nothing is sent from it (send_check below), while
-- mail TO it is still delivered -- unlike a suspension (status disabled), which refuses mail too. status stays as it is.
ALTER TABLE identity.accounts ADD COLUMN IF NOT EXISTS locked_at timestamptz;
ALTER TABLE identity.accounts ADD COLUMN IF NOT EXISTS locked_why text;

-- the security events of an account, queued for the notice mails (Hearth::Security::Notice): what happened (kind), the
-- details a mail names (info: the client address, the browser, who did it, an old address), when; mailed_at and
-- digest_id once a mail carried it
CREATE TABLE IF NOT EXISTS identity.security_mails (
    mail_id    bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    kind       text        NOT NULL CHECK (kind IN ('first', 'digest', 'urgent')),
    sent_at    timestamptz NOT NULL DEFAULT now(),
    events     integer     NOT NULL DEFAULT 0,
    sent_to    text        NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS security_mails_account_idx ON identity.security_mails (account_id, sent_at DESC);
CREATE TABLE IF NOT EXISTS identity.security_events (
    id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    kind       text        NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_]*$'),
    info       jsonb       NOT NULL DEFAULT '{}'::jsonb,
    at         timestamptz NOT NULL DEFAULT now(),
    mailed_at  timestamptz,
    digest_id  bigint      REFERENCES identity.security_mails (mail_id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS security_events_pending_idx ON identity.security_events (account_id, at) WHERE mailed_at IS NULL;
CREATE INDEX IF NOT EXISTS security_events_at_idx ON identity.security_events (at);

-- the places an account signed in from: the client's network (an IPv4 /24, an IPv6 /64) and the browser's family
-- ("Firefox on Linux"); a sign-in from a pair not seen in 30 days is a new place (the notice new_place)
CREATE TABLE IF NOT EXISTS identity.signin_places (
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    place      text        NOT NULL,
    browser    text        NOT NULL DEFAULT '',
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, place, browser)
);

-- the credentials a lock revoked, by their hash: a call that still sends one is answered "your account is locked" (and how
-- to unlock it) rather than a bare 401, until the token would have run out (90 days at most) or the account is unlocked
CREATE TABLE IF NOT EXISTS identity.lock_tombstones (
    token_hash text        PRIMARY KEY,
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS lock_tombstones_account_idx ON identity.lock_tombstones (account_id);

-- the code a locked account asks for to unlock itself: mailed to its confirmed recovery address, ten digits, hashed here
CREATE TABLE IF NOT EXISTS identity.unlock_codes (
    account_id bigint      PRIMARY KEY REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    code_hash  text        NOT NULL,
    sent_at    timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    tries      integer     NOT NULL DEFAULT 0
);

-- a locked account's request to the administrators: open until one approves (the account is unlocked) or denies it
CREATE TABLE IF NOT EXISTS identity.unlock_requests (
    id          bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id  bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    at          timestamptz NOT NULL DEFAULT now(),
    via         text        NOT NULL DEFAULT 'page',
    client      text,
    note        text        NOT NULL DEFAULT '',
    state       text        NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'approved', 'denied', 'closed')),
    answered_at timestamptz,
    answered_by text,
    answer_note text
);
CREATE INDEX IF NOT EXISTS unlock_requests_open_idx ON identity.unlock_requests (state, at DESC);
CREATE INDEX IF NOT EXISTS unlock_requests_account_idx ON identity.unlock_requests (account_id);

-- two more one-time link kinds: lock (the "Lock my account" link of a notice mail, 7 days) and unlockreq (the link of the
-- lock's own mail that files a request to the administrators without typing the address, 7 days)
ALTER TABLE identity.tokens DROP CONSTRAINT IF EXISTS tokens_kind_check;
ALTER TABLE identity.tokens ADD CONSTRAINT tokens_kind_check CHECK (kind IN ('reset', 'invite', 'confirm', 'lock', 'unlockreq'));

-- Roundcube's password change (identity 026's function): as before, and the change queued as a security notice
CREATE OR REPLACE FUNCTION identity.set_password(p_email text, p_hash text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = identity, pg_temp AS $fn$
DECLARE
    v_id bigint;
    v_n integer;
BEGIN
    IF p_hash IS NULL OR p_hash !~ '^[$](6|2[aby]|argon2(id|i))[$]' THEN
        RAISE EXCEPTION 'set_password: not a password hash';
    END IF;
    SELECT account_id INTO v_id FROM identity.accounts WHERE lower(email) = lower(p_email) AND status = 'active' AND locked_at IS NULL;
    IF v_id IS NULL THEN
        RAISE EXCEPTION 'set_password: % is not an active account', p_email;
    END IF;
    INSERT INTO identity.credentials (account_id, kind, secret_hash) VALUES (v_id, 'password', p_hash)
        ON CONFLICT (account_id, kind) DO UPDATE SET secret_hash = EXCLUDED.secret_hash, created_at = now();
    INSERT INTO identity.audit (account_id, event, details) VALUES (v_id, 'password.set', '{"via": "set_password"}'::jsonb);
    DELETE FROM identity.sessions WHERE account_id = v_id;
    GET DIAGNOSTICS v_n = ROW_COUNT;
    IF v_n > 0 THEN
        INSERT INTO identity.audit (account_id, event, details) VALUES (v_id, 'sessions.cleared', jsonb_build_object('count', v_n, 'via', 'set_password'));
    END IF;
    INSERT INTO identity.security_events (account_id, kind, info) VALUES (v_id, 'password_changed', '{"via": "webmail"}'::jsonb);
    RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION identity.set_password(text, text) FROM PUBLIC;

-- Postfix's submission check (identity 020's function): as before, and a locked account sends nothing
CREATE OR REPLACE FUNCTION identity.send_check(p_login text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = identity, pg_temp AS $fn$
DECLARE
    v_id bigint;
    v_standing text;
    v_own integer;
    v_site text;
    v_cap integer;
    v_n integer;
    v_locked timestamptz;
BEGIN
    SELECT account_id, standing, send_limit, locked_at INTO v_id, v_standing, v_own, v_locked FROM identity.accounts WHERE lower(email) = lower(p_login) AND status = 'active';
    IF v_id IS NOT NULL AND v_locked IS NOT NULL THEN
        RETURN 'REJECT 5.7.1 This account is locked: nothing is sent from it until it is unlocked';
    END IF;
    -- good standing: never counted, never refused
    IF v_id IS NULL OR v_standing = 'good' THEN
        RETURN 'DUNNO';
    END IF;
    IF v_standing = 'banned' THEN
        RETURN 'REJECT 5.7.1 This account is banned: it may write only to the whathappened address of this suite';
    END IF;
    -- limited, and an administrator lifted the clamp for this account
    IF v_own = -1 THEN
        RETURN 'DUNNO';
    END IF;
    IF v_own IS NOT NULL THEN
        v_cap := v_own;
    ELSE
        SELECT value INTO v_site FROM identity.settings WHERE name = 'limited_daily_sends';
        IF v_site ~ '^[0-9]{1,6}$' THEN
            v_cap := v_site::integer;
        ELSE
            SELECT coalesce((SELECT value FROM identity.scs_rules WHERE name = 'limited_daily_sends'), 20)::integer INTO v_cap;
        END IF;
    END IF;
    IF v_cap <= 0 THEN
        RETURN 'REJECT 5.7.1 This account is limited: no mail goes out from it while the limit lasts';
    END IF;
    INSERT INTO identity.send_counts (account_id, day, sent) VALUES (v_id, current_date, 0) ON CONFLICT DO NOTHING;
    UPDATE identity.send_counts SET sent = sent + 1 WHERE account_id = v_id AND day = current_date AND sent < v_cap RETURNING sent INTO v_n;
    IF v_n IS NULL THEN
        RETURN 'REJECT 5.7.1 This account is limited to ' || v_cap || ' recipients a day; try again tomorrow';
    END IF;
    RETURN 'DUNNO';
END
$fn$;
