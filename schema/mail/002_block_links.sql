-- mail 002: the click-to-block links the mail feature's milter puts into inbound
-- mail (features.mail.block_link). One row per message: the token in the link and
-- the recipients the message resolved to ({address, account_id, kind} each, kind
-- alias | catchall | primary). The login service's /block/<token> page shows a
-- signed-in visitor only the entries that are theirs. No account_id column on
-- purpose: a link outlives nothing -- rows go after 90 days (hearth mail
-- blocklink purge), and a deleted account cannot sign in to use one.
CREATE TABLE mail.block_links (
    token      text        PRIMARY KEY,
    recipients jsonb       NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX block_links_created_idx ON mail.block_links (created_at);
