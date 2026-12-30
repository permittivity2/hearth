-- identity 031: app passwords (docs/login.md "App passwords"; Hearth::Identity::AppPasswords; security review 2026-12-30, #3).
--
--   app_passwords        passwords Hearth makes for one mail program, calendar app or file manager each: four groups of
--                        four characters from a 32-letter alphabet (80 bits from a CSPRNG), shown once. Stored as the
--                        account password is (secret_hash: SHA-512 crypt), with `lookup` = the first four characters in the
--                        clear so a check finds the one candidate row of the account and spends one hash on it -- the four
--                        characters say nothing of the other twelve. scopes: the services it opens (mail = IMAP and SMTP
--                        submission, calendar and contacts = CalDAV/CardDAV, files = WebDAV); NEVER the sign-in page, the
--                        account page, the admin page, the API's sign-in or OAuth. device_id: the device it was made for
--                        (identity 029): removing the device revokes it. revoked_at: revoked (kept 90 days, then deleted).
--   app_password_policy  per account: opted_in (the owner asked that the main password be refused on those services) and
--                        required_since (when the requirement first held: the grace runs from there).
--
-- The rule (one place, used by Dovecot's passdb and by the login's HTTP Basic alike): app_password_state(account) says
-- whether the account's MAIN password is refused on the services -- required when the owner opted in, or by the realm
-- setting app_passwords_enforce (identity.settings: second_factor (the default) = every account with a confirmed second
-- factor, all, off); a requirement that comes from the realm gives app_passwords_grace_days (14 by default, 0 = none) of
-- grace from required_since, during which the main password still works and each use queues a security notice
-- (app_password_needed, at most one a day). State: off | grace | on.
--
-- New tables and functions only: safe on a populated realm. IF NOT EXISTS / OR REPLACE (several identity nodes apply their
-- migrations at an upgrade).
CREATE TABLE IF NOT EXISTS identity.app_passwords (
    id                bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account_id        bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    name              text        NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    lookup            text        NOT NULL CHECK (lookup ~ '^[a-z0-9]{4}$'),
    secret_hash       text        NOT NULL,
    scopes            text[]      NOT NULL DEFAULT ARRAY['mail', 'calendar', 'contacts', 'files']
                                  CHECK (cardinality(scopes) > 0 AND scopes <@ ARRAY['mail', 'calendar', 'contacts', 'files']),
    device_id         bigint,
    created_at        timestamptz NOT NULL DEFAULT now(),
    last_used_at      timestamptz,
    last_used_addr    text,
    last_used_service text,
    revoked_at        timestamptz,
    revoked_why       text
);
-- a live app password's four characters are the account's own: the check finds at most one row
CREATE UNIQUE INDEX IF NOT EXISTS app_passwords_live_lookup ON identity.app_passwords (account_id, lookup) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS app_passwords_account_idx ON identity.app_passwords (account_id);
CREATE INDEX IF NOT EXISTS app_passwords_device_idx ON identity.app_passwords (device_id) WHERE device_id IS NOT NULL;

-- the device (identity 029) it belongs to: removing the device revokes it (Hearth::Identity::Devices' hook); the key only
-- where 029's table is there (a database that ran a branch's migrations out of order gets it when 031 runs after 029 -- else the
-- hook alone ties them)
DO $do$
BEGIN
    IF to_regclass('identity.devices') IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'app_passwords_device_fk' AND conrelid = 'identity.app_passwords'::regclass) THEN
        ALTER TABLE identity.app_passwords ADD CONSTRAINT app_passwords_device_fk FOREIGN KEY (device_id) REFERENCES identity.devices (device_id) ON DELETE SET NULL;
    END IF;
END
$do$;

CREATE TABLE IF NOT EXISTS identity.app_password_policy (
    account_id     bigint      PRIMARY KEY REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    opted_in       boolean     NOT NULL DEFAULT false,
    required_since timestamptz,
    updated_at     timestamptz NOT NULL DEFAULT now()
);

-- Is the main password refused on the services? required (bool), why (opted_in | second_factor | realm | NULL), since, until
-- (the grace's end), state (off | grace | on). Starts the grace's clock the first time a requirement holds and clears it when
-- none does (an account that loses its factor and gets one again a year later is given its grace again).
CREATE OR REPLACE FUNCTION identity.app_password_state(p_account bigint, OUT required boolean, OUT why text, OUT since timestamptz, OUT until timestamptz, OUT state text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = identity, pg_temp AS $fn$
DECLARE
    v_enforce text;
    v_val text;
    v_days integer;
    v_factor boolean;
    v_opt boolean;
    v_since timestamptz;
BEGIN
    SELECT lower(btrim(value)) INTO v_enforce FROM identity.settings WHERE name = 'app_passwords_enforce';
    IF v_enforce IS NULL OR v_enforce NOT IN ('second_factor', 'all', 'off') THEN v_enforce := 'second_factor'; END IF;
    SELECT btrim(value) INTO v_val FROM identity.settings WHERE name = 'app_passwords_grace_days';
    v_days := CASE WHEN v_val ~ '^[0-9]{1,3}$' AND v_val::integer <= 90 THEN v_val::integer ELSE 14 END;
    v_factor := EXISTS (SELECT 1 FROM identity.second_factors f WHERE f.account_id = p_account AND f.confirmed_at IS NOT NULL);
    SELECT p.opted_in, p.required_since INTO v_opt, v_since FROM identity.app_password_policy p WHERE p.account_id = p_account;
    v_opt := coalesce(v_opt, false);
    why := CASE WHEN v_opt THEN 'opted_in'
                WHEN v_enforce = 'all' THEN 'realm'
                WHEN v_enforce = 'second_factor' AND v_factor THEN 'second_factor' END;
    required := why IS NOT NULL;
    IF required THEN
        IF v_since IS NULL THEN
            INSERT INTO identity.app_password_policy (account_id, required_since) VALUES (p_account, now())
                ON CONFLICT (account_id) DO UPDATE SET required_since = coalesce(identity.app_password_policy.required_since, now()), updated_at = now()
                RETURNING identity.app_password_policy.required_since INTO v_since;
        END IF;
        since := v_since;
        -- the owner's own choice holds at once; the realm's comes with the grace
        until := CASE WHEN why = 'opted_in' THEN v_since ELSE v_since + make_interval(days => v_days) END;
        state := CASE WHEN now() < until THEN 'grace' ELSE 'on' END;
    ELSE
        IF v_since IS NOT NULL THEN
            UPDATE identity.app_password_policy SET required_since = NULL, updated_at = now() WHERE account_id = p_account;
        END IF;
        state := 'off';
    END IF;
END
$fn$;
REVOKE ALL ON FUNCTION identity.app_password_state(bigint) FROM PUBLIC;

-- Dovecot's main passdb asks this beside the password: false = the main password is refused on IMAP and submission
CREATE OR REPLACE FUNCTION identity.main_password_allowed(p_account bigint) RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = identity, pg_temp AS $fn$
    SELECT (identity.app_password_state(p_account)).state <> 'on';
$fn$;
REVOKE ALL ON FUNCTION identity.main_password_allowed(bigint) FROM PUBLIC;

-- The main password opened a service during the grace: one security notice a day (kind app_password_needed) saying to make
-- app passwords and when the main password stops working there. true when a notice was queued.
CREATE OR REPLACE FUNCTION identity.app_password_main_used(p_login text, p_service text, p_client text) RETURNS boolean
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = identity, pg_temp AS $fn$
DECLARE
    v_id bigint;
    v_state record;
BEGIN
    SELECT account_id INTO v_id FROM identity.accounts WHERE lower(email) = lower(p_login) AND status = 'active';
    IF v_id IS NULL THEN RETURN false; END IF;
    SELECT * INTO v_state FROM identity.app_password_state(v_id);
    IF v_state.state <> 'grace' THEN RETURN false; END IF;
    IF EXISTS (SELECT 1 FROM identity.security_events WHERE account_id = v_id AND kind = 'app_password_needed' AND at > now() - interval '24 hours') THEN
        RETURN false;
    END IF;
    INSERT INTO identity.security_events (account_id, kind, info)
        VALUES (v_id, 'app_password_needed', jsonb_strip_nulls(jsonb_build_object('service', p_service, 'client', nullif(p_client, ''),
                'until', to_char(v_state.until AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))));
    INSERT INTO identity.audit (account_id, event, details)
        VALUES (v_id, 'app_password.main_used', jsonb_strip_nulls(jsonb_build_object('service', p_service, 'client', nullif(p_client, ''), 'until', v_state.until)));
    RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION identity.app_password_main_used(text, text, text) FROM PUBLIC;

-- Dovecot's app-password passdb: the one live app password of an active, unlocked, unbanned account whose four characters
-- are p_lookup and whose scopes take p_service, as (username, password hash) -- Dovecot checks the password against it. The
-- row's last use is noted (at most once a minute): an attempt reaches it only with the right four characters.
CREATE OR REPLACE FUNCTION identity.app_password_lookup(p_login text, p_lookup text, p_service text, p_client text)
RETURNS TABLE (username text, password text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = identity, pg_temp AS $fn$
DECLARE
    v_id bigint;
    v_email text;
    v_pid bigint;
    v_hash text;
BEGIN
    IF p_lookup IS NULL OR lower(p_lookup) !~ '^[a-z0-9]{4}$' THEN RETURN; END IF;
    SELECT a.account_id, lower(a.email) INTO v_id, v_email FROM identity.accounts a
     WHERE lower(a.email) = lower(p_login) AND a.status = 'active' AND a.locked_at IS NULL AND a.standing <> 'banned';
    IF v_id IS NULL THEN RETURN; END IF;
    SELECT p.id, p.secret_hash INTO v_pid, v_hash FROM identity.app_passwords p
     WHERE p.account_id = v_id AND p.lookup = lower(p_lookup) AND p.revoked_at IS NULL AND p_service = ANY (p.scopes);
    IF v_pid IS NULL THEN RETURN; END IF;
    UPDATE identity.app_passwords SET last_used_at = now(), last_used_addr = nullif(p_client, ''), last_used_service = p_service
     WHERE id = v_pid AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute');
    username := v_email;
    password := v_hash;
    RETURN NEXT;
END
$fn$;
REVOKE ALL ON FUNCTION identity.app_password_lookup(text, text, text, text) FROM PUBLIC;

-- the grace starts for the accounts the default rule (a second factor) already covers: a date each can be told, the same for
-- every account of the realm that has a factor today -- nobody is cut off before it
INSERT INTO identity.app_password_policy (account_id, required_since)
SELECT DISTINCT f.account_id, now() FROM identity.second_factors f JOIN identity.accounts a USING (account_id)
 WHERE f.confirmed_at IS NOT NULL AND a.status <> 'deleted'
ON CONFLICT (account_id) DO NOTHING;
