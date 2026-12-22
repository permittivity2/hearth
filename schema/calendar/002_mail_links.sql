-- calendar 002: "Add this to your calendar" links in inbound mail (docs/calendar.md, "Mail links").
--
-- account_settings: one row per account that touched a switch. mail_links_enabled: the mail feature's milter
-- (Hearth::Mail::BlockLink) puts a link and a footnote into the account's inbound mail. auto_propose: the runner
-- (`hearth calendar propose-links`) asks the AI about the account's mail as it arrives, which only counts when
-- auto_consent is the sha256 of today's "auto" notice (Hearth::Calendar::AI::Consent) and only for mail that came
-- after auto_consent_at.
--
-- mail_links: one row per message that has a link (shared by every consenting recipient: accounts is the JSON array of
-- their account ids). The excerpt is the only part of the mail kept, for the days the link lives (expires_at, 30 by
-- default; `hearth calendar purge` drops the row, and the proposal and facts with it). The runner's columns:
-- proposal/facts (what the AI said), job_state (running | done | skipped | failed; NULL = waiting), job_attempts.
-- No account_id column on purpose: a link outlives nothing, and a deleted account cannot sign in to use one.
--
-- mail_link_events: the events an account made from a link (the calendar and file it landed in), so a reused link can
-- offer Open / Update / Add another. mail_link_dismissals: a suggestion an account dismissed (the sender counts: three
-- in 60 days and the gate stops sending that sender's mail to the AI).
CREATE SCHEMA IF NOT EXISTS calendar;

CREATE TABLE calendar.account_settings (
    account_id         bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    mail_links_enabled boolean     NOT NULL DEFAULT false,
    auto_propose       boolean     NOT NULL DEFAULT false,
    auto_consent       text,
    auto_consent_at    timestamptz,
    updated_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id)
);

CREATE TABLE calendar.mail_links (
    token         text        PRIMARY KEY,
    accounts      jsonb       NOT NULL,
    message_id    text,
    subject       text,
    sender        text,
    sent_at       text,
    excerpt       text        NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL,
    proposal      jsonb,
    facts         jsonb,
    proposed_at   timestamptz,
    job_state     text        CHECK (job_state IN ('running', 'done', 'skipped', 'failed')),
    job_attempts  integer     NOT NULL DEFAULT 0,
    job_claimed_at timestamptz,
    job_error     text
);
CREATE INDEX mail_links_expires_idx ON calendar.mail_links (expires_at);
CREATE INDEX mail_links_accounts_idx ON calendar.mail_links USING gin (accounts);
CREATE INDEX mail_links_pending_idx ON calendar.mail_links (created_at) WHERE proposal IS NULL AND job_state IS NULL;

CREATE TABLE calendar.mail_link_events (
    token      text        NOT NULL,
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    cal_slug   text        NOT NULL,
    file       text        NOT NULL,
    uid        text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (token, account_id, uid)
);

CREATE TABLE calendar.mail_link_dismissals (
    token        text        NOT NULL,
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    sender       text        NOT NULL,
    dismissed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (token, account_id)
);
CREATE INDEX mail_link_dismissals_sender_idx ON calendar.mail_link_dismissals (account_id, sender, dismissed_at);
