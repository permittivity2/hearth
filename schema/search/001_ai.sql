-- search 001: Ask mode. ai_consent records, per account, which notice the person agreed to (the
-- consent tag: "search:" + the sha256 of the notice text); a changed notice makes the stored tag
-- stale and the person is asked again. withdrawing deletes the row. ai_usage counts the questions
-- an account asked on a day, for features.search.ai.per_account_per_day. Both belong to the
-- account (ON DELETE CASCADE, REWRITE-PLAN §K): deprovisioning takes them along.
CREATE SCHEMA IF NOT EXISTS search;
CREATE TABLE search.ai_consent (
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    consent    text        NOT NULL,
    agreed_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id)
);
CREATE TABLE search.ai_usage (
    account_id bigint  NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    day        date    NOT NULL DEFAULT current_date,
    asks       integer NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id, day)
);
