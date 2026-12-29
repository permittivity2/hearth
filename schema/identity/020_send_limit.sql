-- identity 020: the mail-out number of a limited account is an administrator's setting (docs/invites.md "Mail out while
-- limited", docs/mail.md "Standing"). An account in GOOD standing has no limit on mail out, ever: send_check answers it
-- DUNNO before anything is counted (a hard rule; t/82 fails if that changes). The number applies only to a LIMITED
-- account, and is, in this order:
--   identity.accounts.send_limit (new)   the account's own: NULL = the suite's number (the default), -1 = no limit even
--                                         while limited (the clamp never applies to it), N >= 0 = N recipients a day
--   identity.settings 'limited_daily_sends'   the suite's number (the admin page's Limits, the API's
--                                         set-send-limit-settings, `hearth account send-settings`), 0 to 100000
--   identity.scs_rules 'limited_daily_sends'   the rules' number (20), as before
-- 0 means what it says: a limited account then sends nothing out (whathappened@<base_domain> stays allowed -- the
-- submission lets it through before send_check is asked). A banned account is refused as before.
-- IF NOT EXISTS / OR REPLACE where it can be said: several identity nodes apply their migrations at an upgrade.
ALTER TABLE identity.accounts ADD COLUMN IF NOT EXISTS send_limit integer;
ALTER TABLE identity.accounts DROP CONSTRAINT IF EXISTS accounts_send_limit_check;
ALTER TABLE identity.accounts ADD CONSTRAINT accounts_send_limit_check CHECK (send_limit IS NULL OR send_limit BETWEEN -1 AND 100000);

-- as in identity 015 (SECURITY DEFINER, the search path, the grants), with the number looked up as above
CREATE OR REPLACE FUNCTION identity.send_check(p_login text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = identity, pg_temp AS $fn$
DECLARE
    v_id bigint;
    v_standing text;
    v_own integer;
    v_site text;
    v_cap integer;
    v_n integer;
BEGIN
    SELECT account_id, standing, send_limit INTO v_id, v_standing, v_own FROM identity.accounts WHERE lower(email) = lower(p_login) AND status = 'active';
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
REVOKE ALL ON FUNCTION identity.send_check(text) FROM PUBLIC;

DO $grant$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mail') THEN
        GRANT SELECT (standing) ON identity.accounts TO mail;
        GRANT SELECT (account_id, role) ON identity.account_roles TO mail;
        GRANT EXECUTE ON FUNCTION identity.send_check(text) TO mail;
    END IF;
END
$grant$;
