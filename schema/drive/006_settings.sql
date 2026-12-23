-- drive 006: the suite-wide default. default_quota_mb is the effective features.drive.quota of the
-- drive nodes (a terabyte unless set), recorded at every apply, so the admin page on the login
-- nodes -- which have no drive config -- can show the default beside the per-account rows of
-- drive.quotas and the running totals of drive.usage. The drive daemon reads its own config.
CREATE TABLE drive.settings (
    key        text        PRIMARY KEY,
    value      text        NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
