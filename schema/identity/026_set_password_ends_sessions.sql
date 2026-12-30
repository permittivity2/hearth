-- A password changed through identity.set_password() (Roundcube's Settings > Password) ends the account's sessions, as
-- every other password change does (docs/login.md "What a new password ends"; security review 2026-12-30, #2). The
-- function cannot tell which session is the person's own, so every one ends -- webmail's included: Roundcube's next
-- call finds its token gone and the person signs in again with the new password. Personal API tokens, connected apps
-- and trusted browsers stay, as on the account page's change without "Also disconnect apps ..." (the person knew the
-- old password). The audit row counts the sessions.
CREATE OR REPLACE FUNCTION identity.set_password(p_email text, p_hash text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = identity, pg_temp AS $fn$
DECLARE
    v_id bigint;
    v_n integer;
BEGIN
    IF p_hash IS NULL OR p_hash !~ '^[$](6|2[aby]|argon2(id|i))[$]' THEN
        RAISE EXCEPTION 'set_password: not a password hash';
    END IF;
    SELECT account_id INTO v_id FROM identity.accounts WHERE lower(email) = lower(p_email) AND status = 'active';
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
    RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION identity.set_password(text, text) FROM PUBLIC;
