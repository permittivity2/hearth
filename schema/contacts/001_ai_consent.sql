-- contacts 001: who agreed to the contacts' AI notice (Merge & fix: "The AI thinks", "Suggest the merged card"),
-- and to which words. One row per account; `consent` is the sha256 (hex) of the notice text the person saw when
-- pressing Agree (Hearth::Contacts::AI::Consent), so a changed notice asks everyone again. Nothing is sent to the
-- AI service for an account whose row does not match today's notice. Owned by the account: ON DELETE CASCADE
-- (REWRITE-PLAN §K), so deprovisioning an account takes its consent with it.
CREATE SCHEMA IF NOT EXISTS contacts;
CREATE TABLE contacts.ai_consent (
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    consent    text        NOT NULL,
    agreed_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id)
);
