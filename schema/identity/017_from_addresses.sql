-- identity 017: the addresses an account may write from, for callers outside hearth's Perl (Roundcube's hearth_sso
-- plugin, docs/webmail.md "Identities"). The rule is the one Postfix's submission keeps (Hearth::Mail::sender_query)
-- and Hearth::Identity::Store::address_kind says in Perl; Hearth::Identity::Account::from_addresses is the same list
-- in Perl, and t/80-identities.t holds the two to each other. Both run as the schema's owner (SECURITY DEFINER), so
-- the roundcube role needs EXECUTE on them and nothing else: an account's rows are never read whole by Roundcube.
--
-- identity.from_addresses(email, domains): one row per address or pattern, in this order --
--   own                 the account's address (is_default), identity = the address
--   own-domain-pattern  '*@<local>.<domain>' -- every address at the account's own domain is its; only when the
--                       account's domain is one of `domains` (the mail domains; NULL: taken as one), identity NULL
--                       (no identity per masked address: Roundcube allows any of them typed by hand)
--   alias               an exact alias row of the account that delivers to it (no forward), not paused, not at its own
--                       domain (those are masked addresses, covered by the pattern), identity = the address -- NULL
--                       when the account's own catch-all covers its domain (that domain's one identity stands for it)
--   catch-all-domain    '*@<domain>' for a catch-all row of the account (not paused, no forward, not its own domain),
--                       identity = '<local>@<domain>' when no account and no alias row has that address, else NULL
-- Nothing for an address that is not an active account.
CREATE OR REPLACE FUNCTION identity.from_addresses(p_email text, p_domains text[] DEFAULT NULL)
RETURNS TABLE (address text, kind text, name text, is_default boolean, identity text)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = identity, pg_temp AS $fn$
#variable_conflict use_column
DECLARE
    v_id    bigint;
    v_email text;
    v_name  text;
    v_local text;
    v_own   text;
    r       record;
    v_cand  text;
BEGIN
    SELECT a.account_id, lower(a.email), coalesce(a.display_name, '') INTO v_id, v_email, v_name
      FROM identity.accounts a WHERE lower(a.email) = lower(btrim(p_email)) AND a.status = 'active';
    IF v_id IS NULL THEN
        RETURN;
    END IF;
    v_local := split_part(v_email, '@', 1);
    IF p_domains IS NULL OR split_part(v_email, '@', 2) IN (SELECT lower(d) FROM unnest(p_domains) AS d) THEN
        v_own := replace(v_email, '@', '.');
    END IF;
    address := v_email; kind := 'own'; name := v_name; is_default := true; identity := v_email;
    RETURN NEXT;
    is_default := false;
    IF v_own IS NOT NULL THEN
        address := '*@' || v_own; kind := 'own-domain-pattern'; identity := NULL;
        RETURN NEXT;
    END IF;
    FOR r IN SELECT lower(l.address) AS a FROM identity.aliases l
              WHERE l.account_id = v_id AND l.address NOT LIKE '@%' AND l.forward_to IS NULL AND l.enabled
                AND split_part(lower(l.address), '@', 2) IS DISTINCT FROM v_own
              ORDER BY 1 LOOP
        address := r.a; kind := 'alias';
        identity := CASE WHEN EXISTS (SELECT 1 FROM identity.aliases c WHERE c.account_id = v_id AND lower(c.address) = '@' || split_part(r.a, '@', 2)
                                         AND c.enabled AND c.forward_to IS NULL)
                         THEN NULL ELSE r.a END;
        RETURN NEXT;
    END LOOP;
    FOR r IN SELECT substr(lower(l.address), 2) AS d FROM identity.aliases l
              WHERE l.account_id = v_id AND l.address LIKE '@%' AND l.forward_to IS NULL AND l.enabled
                AND substr(lower(l.address), 2) IS DISTINCT FROM v_own
              ORDER BY 1 LOOP
        v_cand := v_local || '@' || r.d;
        address := '*@' || r.d; kind := 'catch-all-domain';
        identity := CASE WHEN EXISTS (SELECT 1 FROM identity.accounts x WHERE lower(x.email) = v_cand)
                           OR EXISTS (SELECT 1 FROM identity.aliases y WHERE lower(y.address) = v_cand)
                         THEN NULL ELSE v_cand END;
        RETURN NEXT;
    END LOOP;
END
$fn$;
REVOKE ALL ON FUNCTION identity.from_addresses(text, text[]) FROM PUBLIC;

-- identity.may_send_from(email, address, domains): may this active account write from this address -- its own
-- address; an exact alias row of its own (paused or forwarding too: still its); an address its enabled catch-all
-- takes when no exact row holds it; any address at its own domain when nothing else holds it (Hearth::Identity::
-- Store::address_kind, line for line). Another account's address or alias row is never its.
CREATE OR REPLACE FUNCTION identity.may_send_from(p_email text, p_address text, p_domains text[] DEFAULT NULL)
RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = identity, pg_temp AS $fn$
DECLARE
    v_id     bigint;
    v_email  text;
    v_addr   text := lower(btrim(coalesce(p_address, '')));
    v_domain text;
    v_owner  bigint;
    v_on     boolean;
BEGIN
    IF v_addr !~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$' THEN
        RETURN false;
    END IF;
    v_domain := split_part(v_addr, '@', 2);
    SELECT a.account_id, lower(a.email) INTO v_id, v_email FROM identity.accounts a WHERE lower(a.email) = lower(btrim(p_email)) AND a.status = 'active';
    IF v_id IS NULL THEN
        RETURN false;
    END IF;
    IF v_addr = v_email THEN
        RETURN true;
    END IF;
    IF EXISTS (SELECT 1 FROM identity.accounts x WHERE lower(x.email) = v_addr) THEN
        RETURN false;
    END IF;
    SELECT l.account_id INTO v_owner FROM identity.aliases l WHERE lower(l.address) = v_addr;
    IF FOUND THEN
        RETURN v_owner = v_id;
    END IF;
    SELECT l.account_id, l.enabled INTO v_owner, v_on FROM identity.aliases l WHERE lower(l.address) = '@' || v_domain;
    IF FOUND AND v_on THEN
        RETURN v_owner = v_id;
    END IF;
    RETURN v_domain = replace(v_email, '@', '.')
       AND (p_domains IS NULL OR split_part(v_email, '@', 2) IN (SELECT lower(d) FROM unnest(p_domains) AS d));
END
$fn$;
REVOKE ALL ON FUNCTION identity.may_send_from(text, text, text[]) FROM PUBLIC;
