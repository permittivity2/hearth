-- A password change from outside hearth's own code (Roundcube's password plugin, Settings >
-- Password): the caller hashes the password the way hearth does (SHA-512 crypt) and this
-- function, running as the schema's owner, writes the credential and the audit entry -- so the
-- caller needs EXECUTE on it and nothing else. It raises when the address is not an active
-- account or the hash is not one: Roundcube's SQL driver counts a fetched row as success.
CREATE OR REPLACE FUNCTION identity.set_password(p_email text, p_hash text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = identity, pg_temp AS $fn$
DECLARE
    v_id bigint;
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
    RETURN true;
END
$fn$;
REVOKE ALL ON FUNCTION identity.set_password(text, text) FROM PUBLIC;
