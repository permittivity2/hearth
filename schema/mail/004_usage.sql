-- mail 004: what every mailbox holds, and the suite-wide default.
-- mail.usage is Dovecot's answer (doveadm quota get -A) as the mail feature last recorded it:
-- every ten minutes on the node that holds the mail vip (hearth-mail-usage.timer), and for one
-- account when hearth mail quota <email> runs. Bytes (Dovecot counts kilobytes; stored as bytes
-- like drive.usage), messages, when. Read by the admin page on the login nodes, the mail doctor
-- (an account over its limit) and mail.prom. Owned by the account: ON DELETE CASCADE.
-- mail.settings holds default_quota_mb, the effective features.mail.quota of the mail nodes,
-- recorded at every apply so a node without the mail config (the login) can show the default
-- beside the per-account rows. Dovecot reads neither: its limit comes from the userdb query.
CREATE TABLE mail.usage (
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    bytes      bigint      NOT NULL DEFAULT 0 CHECK (bytes >= 0),
    messages   bigint      NOT NULL DEFAULT 0 CHECK (messages >= 0),
    counted_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id)
);
CREATE TABLE mail.settings (
    key        text        PRIMARY KEY,
    value      text        NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
