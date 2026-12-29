-- identity 018: invites per rolling window (docs/invites.md "How many"). An account may send at most N invites within
-- any trailing D days -- by default features.login.invites.quota (5) plus what its score earns, in
-- features.login.invites.window_days (30) days. Invites out or accepted that were SENT in the last D days count; one
-- that ran out unused or was withdrawn gives its place back (the rule of identity 015/016, kept).
--
-- identity.accounts.invite_quota (identity 016) keeps its values and now means the count PER WINDOW:
--   NULL   the suite's number (the default)
--   -1     unlimited
--   N >= 0 N invites per window. An existing own number (016 stored a total: invites used + the number left when it
--          was set) is read as N per window from this migration on -- no row is rewritten; with the default window an
--          account that had k invites left of its total keeps at least k left today.
-- identity.accounts.invite_window_days (new): NULL = the suite's window, D >= 1 the account's own window in days.
-- identity.invite_settings (new): the suite-wide numbers an administrator sets on the admin page (Invite), with
-- `hearth account invite-settings` or the API's set-invite-settings -- 'quota' (N) and 'window_days' (D); a name
-- without a row falls back to features.login.invites in the config, then to the defaults 5 and 30.
-- IF NOT EXISTS where it can be said: several identity nodes apply their migrations at an upgrade.
ALTER TABLE identity.accounts ADD COLUMN IF NOT EXISTS invite_window_days integer;
ALTER TABLE identity.accounts DROP CONSTRAINT IF EXISTS accounts_invite_window_days_check;
ALTER TABLE identity.accounts ADD CONSTRAINT accounts_invite_window_days_check CHECK (invite_window_days IS NULL OR invite_window_days BETWEEN 1 AND 3650);
CREATE TABLE IF NOT EXISTS identity.invite_settings (
    name    text        PRIMARY KEY CHECK (name IN ('quota', 'window_days')),
    value   integer     NOT NULL CHECK (value BETWEEN 1 AND 100000),
    set_by  text,
    set_at  timestamptz NOT NULL DEFAULT now()
);
-- the window's count reads the account's invites by when they were sent
CREATE INDEX IF NOT EXISTS invites_account_created ON identity.invites (account_id, created_at);
