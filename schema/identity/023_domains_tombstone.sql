-- identity 023: a removed domain is a TOMBSTONE (docs/domains.md "Removing"). Until now a domain the config names
-- (features.mail.domains, features.dns.zones) could not be removed: the config would bring it back. From here a row in
-- state 'removed' (or 'removing') SUBTRACTS its domain from every derived list -- the mail domains, the dns zones, the
-- certificate bundles' domains, the DKIM keys signed with -- even where a node's config still names it, and
-- `hearth domains import` never adds it again. The tombstone stays `keep_until` (features.domains.keep_days, 14 by
-- default): until then `hearth domains restore` brings everything back; after it the checker purges the row once no
-- node's config names the domain any more.
--   removed       the state after 'removing': the zone is no longer served (the world asks elsewhere, or forced), mail
--                 refused with a sentence of its own ("<d> was removed from this realm")
--   keep_until    when the tombstone may be purged (set when the removal starts)
--   no_registrar  added with `--registrar none`: a domain no registrar account of the realm holds (a test domain, an
--                 expired one): shown as TEST, never a registrar call
DO $do$ BEGIN
    IF EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'domains_state_check' AND conrelid = 'identity.domains'::regclass
               AND pg_get_constraintdef(oid) NOT LIKE '%removed%') THEN
        ALTER TABLE identity.domains DROP CONSTRAINT domains_state_check;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'domains_state_check' AND conrelid = 'identity.domains'::regclass) THEN
        ALTER TABLE identity.domains ADD CONSTRAINT domains_state_check CHECK (state IN ('added', 'glue-pending', 'active', 'removing', 'removed'));
    END IF;
END $do$;
ALTER TABLE identity.domains ADD COLUMN IF NOT EXISTS keep_until   timestamptz;
ALTER TABLE identity.domains ADD COLUMN IF NOT EXISTS no_registrar boolean NOT NULL DEFAULT false;
