-- identity 016: an administrator's own number of invites for one account (docs/invites.md "An account's own number").
--
-- identity.accounts.invite_quota overrides the rules (features.login.invites.quota plus the score's extra invites):
--   NULL   the rules, as for every account (the default; "Default" on the admin page puts it back)
--   -1     unlimited: the account never runs out (the 14-day wait of a new account and a limit or a ban still apply)
--   N >= 0 the account's total: invites out or accepted count against it as against the quota, so an invite that runs
--          out unused or is withdrawn gives its place back. The admin page, `hearth account invites <email> --set N`
--          and the API's set-invite-allowance take the number LEFT and store used + N (0 = unlimited).
-- IF NOT EXISTS where it can be said: several identity nodes apply their migrations at an upgrade.
ALTER TABLE identity.accounts ADD COLUMN IF NOT EXISTS invite_quota integer;
ALTER TABLE identity.accounts DROP CONSTRAINT IF EXISTS accounts_invite_quota_check;
ALTER TABLE identity.accounts ADD CONSTRAINT accounts_invite_quota_check CHECK (invite_quota IS NULL OR invite_quota >= -1);
