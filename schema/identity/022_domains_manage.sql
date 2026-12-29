-- identity 022: the domains table becomes the source of the suite's domain list (docs/domains.md "The table is the
-- source"). Until now every domain the suite serves sat in hand-edited config (features.mail.domains, features.dns.zones);
-- from here a row says what the suite does for its domain and every feature reads "the config plus the table":
--   serves    what the row brings: 'mail' (Postfix takes it, a DKIM key, MX/SPF/DMARC), 'dns' (the suite's nameservers
--             serve its zone), 'names' (the zone gets mail.<domain> at the edges). An import records what the config and
--             the facts already do, so turning the table on changes nothing; a domain added through the API serves all three.
--             Rows of stage 1 have none until `hearth domains import` runs again: no reader takes a row that serves nothing.
--   delegate  where the administrator wants the domain's DNS: 'suite' (the registrar names the suite's nameservers) or
--             'registrar' (handed back to the registrar's own DNS: the checks stop calling its delegation a fault)
--   pending   the registrar write that waits for a node holding the registrar account: { action: 'set-glue', to:
--             'suite'|'registrar', by, at, request_id, waiting, error }; NULL when nothing waits
--   removal   a removal under way (state 'removing'): { by, at, force, restore_registrar_dns, aliases }
ALTER TABLE identity.domains ADD COLUMN IF NOT EXISTS serves   text[] NOT NULL DEFAULT '{}';
ALTER TABLE identity.domains ADD COLUMN IF NOT EXISTS delegate text   NOT NULL DEFAULT 'suite';
ALTER TABLE identity.domains ADD COLUMN IF NOT EXISTS pending  jsonb;
ALTER TABLE identity.domains ADD COLUMN IF NOT EXISTS removal  jsonb;
DO $do$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'domains_delegate_check' AND conrelid = 'identity.domains'::regclass) THEN
        ALTER TABLE identity.domains ADD CONSTRAINT domains_delegate_check CHECK (delegate IN ('suite', 'registrar'));
    END IF;
END $do$;
