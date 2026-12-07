-- mail 001: per-account mailbox quotas. The default for everyone comes from
-- features.mail.quota; a row here overrides it for one account (0: unlimited).
-- Owned by the account: ON DELETE CASCADE (REWRITE-PLAN §K). Dovecot reads it
-- through the mail role (its userdb query joins it); hearth mail quota writes it.
CREATE SCHEMA IF NOT EXISTS mail;
CREATE TABLE mail.quotas (
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    quota_mb   integer     NOT NULL CHECK (quota_mb >= 0),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id)
);
