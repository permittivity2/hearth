-- drive 009: nothing shrinks when the built-in default limit does. Until this release a drive folder without a row in
-- drive.quotas had a terabyte (features.drive.quota unset: 1T); from now on the built-in default is 100G. Every
-- account that exists when this runs and has no limit of its own gets the old default written as its own limit -- but
-- only on a suite whose recorded default (drive.settings default_quota_mb, written by every drive node at apply) is
-- still the old terabyte: a suite that set features.drive.quota to something else keeps following its own setting, and
-- a new suite (nothing recorded yet) has nobody to keep anything for. Runs once per suite, under the module's lock.
-- Deleted accounts are left out; an account made after this gets the new default. docs/drive.md "Quotas".
INSERT INTO drive.quotas (account_id, quota_mb)
SELECT a.account_id, 1048576
  FROM identity.accounts a
 WHERE a.status <> 'deleted'
   AND EXISTS (SELECT 1 FROM drive.settings s WHERE s.key = 'default_quota_mb' AND s.value = '1048576')
ON CONFLICT (account_id) DO NOTHING;
