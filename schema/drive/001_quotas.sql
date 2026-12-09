-- drive 001: per-account folder quotas. The default for everyone comes from
-- features.drive.quota (0: unlimited); a row here overrides it for one account.
-- Owned by the account: ON DELETE CASCADE (REWRITE-PLAN §K). The drive daemon
-- reads it to refuse an upload (either door) that would go over; hearth drive
-- quota writes it.
CREATE SCHEMA IF NOT EXISTS drive;
CREATE TABLE drive.quotas (
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    quota_mb   integer     NOT NULL CHECK (quota_mb >= 0),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id)
);
