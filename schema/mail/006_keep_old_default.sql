-- mail 006: nothing shrinks when the built-in default limit does. Until this release a mailbox without a row in mail.quotas
-- had a terabyte (features.mail.quota unset: 1T); from now on the built-in default is 100G. Every account that exists
-- when this runs and has no limit of its own gets the old default written as its own limit -- but only on a suite whose
-- recorded default (mail.settings default_quota_mb, written by every mail node at apply since 0.88.0) is still the old
-- terabyte: a suite that set features.mail.quota to something else keeps following its own setting, and a new suite
-- (nothing recorded yet) has nobody to keep anything for. A migration runs once per suite (hearth.schema_migrations)
-- and under the module's lock, so a pool of mail nodes upgrading at once writes the rows once. Deleted accounts are left
-- out; an account made after this has no row and gets the new default. docs/mail.md "Quotas".
INSERT INTO mail.quotas (account_id, quota_mb)
SELECT a.account_id, 1048576
  FROM identity.accounts a
 WHERE a.status <> 'deleted'
   AND EXISTS (SELECT 1 FROM mail.settings s WHERE s.key = 'default_quota_mb' AND s.value = '1048576')
ON CONFLICT (account_id) DO NOTHING;
