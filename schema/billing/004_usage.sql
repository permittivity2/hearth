-- billing 004: the meter -- one row per account, area and day: the peak bytes that day (docs/billing.md). Made here so the
-- schema is whole; nothing writes it in this release (the meter is a later stage).
CREATE TABLE billing.usage_daily (
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    area       text        NOT NULL CHECK (area IN ('mail', 'drive', 'offsite')),
    day        date        NOT NULL,
    peak_bytes bigint      NOT NULL DEFAULT 0,
    samples    integer     NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id, area, day)
);
