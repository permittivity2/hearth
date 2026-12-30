-- identity 032: app passwords are required of nobody by default (Gardner, 2026-12-30; docs/login.md "App passwords").
--
-- 031 made the realm's app_passwords_enforce default to second_factor and started a grace for every account that had a
-- second factor on the day it was applied. From here:
--
--   * unset or a value that does not parse = off: the main password keeps working on IMAP, SMTP submission, CalDAV/CardDAV
--     and WebDAV for every account but those whose owner opted in (which holds at once, as before);
--   * the grace of a requirement that comes from the REALM (second_factor, all) never starts before the moment that
--     setting was last written (identity.settings.updated_at) -- nor, for second_factor, before the account's factor was
--     confirmed. So the rows 031 back-filled (a since of the 031 migration day) can never cut anyone off: a realm that
--     sets second_factor next month gives every account with a factor its full grace from that moment. A since recorded
--     while the setting was on and left behind when it went off (an account not looked at in between) is overtaken the
--     same way when the setting comes back.
--   * the back-filled starts are cleared here as well, unless the realm has already set the requirement itself.
--
-- Only functions replaced and one UPDATE of a small table: safe on a populated realm. 031 is released and stays as it is.
CREATE OR REPLACE FUNCTION identity.app_password_state(p_account bigint, OUT required boolean, OUT why text, OUT since timestamptz, OUT until timestamptz, OUT state text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = identity, pg_temp AS $fn$
DECLARE
    v_enforce text;
    v_set_at timestamptz;
    v_val text;
    v_days integer;
    v_factor_at timestamptz;
    v_opt boolean;
    v_since timestamptz;
BEGIN
    SELECT lower(btrim(value)), updated_at INTO v_enforce, v_set_at FROM identity.settings WHERE name = 'app_passwords_enforce';
    IF v_enforce IS NULL OR v_enforce NOT IN ('second_factor', 'all', 'off') THEN v_enforce := 'off'; END IF;
    SELECT btrim(value) INTO v_val FROM identity.settings WHERE name = 'app_passwords_grace_days';
    v_days := CASE WHEN v_val ~ '^[0-9]{1,3}$' AND v_val::integer <= 90 THEN v_val::integer ELSE 14 END;
    SELECT max(f.confirmed_at) INTO v_factor_at FROM identity.second_factors f WHERE f.account_id = p_account AND f.confirmed_at IS NOT NULL;
    SELECT p.opted_in, p.required_since INTO v_opt, v_since FROM identity.app_password_policy p WHERE p.account_id = p_account;
    v_opt := coalesce(v_opt, false);
    why := CASE WHEN v_opt THEN 'opted_in'
                WHEN v_enforce = 'all' THEN 'realm'
                WHEN v_enforce = 'second_factor' AND v_factor_at IS NOT NULL THEN 'second_factor' END;
    required := why IS NOT NULL;
    IF required THEN
        IF v_since IS NULL THEN
            INSERT INTO identity.app_password_policy (account_id, required_since) VALUES (p_account, now())
                ON CONFLICT (account_id) DO UPDATE SET required_since = coalesce(identity.app_password_policy.required_since, now()), updated_at = now()
                RETURNING identity.app_password_policy.required_since INTO v_since;
        END IF;
        -- a requirement of the realm's starts no earlier than the setting that made it (and the factor it is about)
        IF why = 'realm' THEN
            v_since := greatest(v_since, v_set_at);
        ELSIF why = 'second_factor' THEN
            v_since := greatest(v_since, v_set_at, v_factor_at);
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

-- 031's back-filled starts: gone, unless the realm already chose a requirement of its own (then the rule above keeps any
-- grace from starting before that choice anyway). An owner's opt-in is left alone.
UPDATE identity.app_password_policy SET required_since = NULL, updated_at = now()
 WHERE NOT opted_in AND required_since IS NOT NULL
   AND NOT EXISTS (SELECT 1 FROM identity.settings WHERE name = 'app_passwords_enforce' AND lower(btrim(value)) IN ('second_factor', 'all'));
