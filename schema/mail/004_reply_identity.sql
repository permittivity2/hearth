-- mail 004: the reply identity (features.mail.reply_identity; Hearth::Mail::BlockLink). For every inbound
-- message that came to a masked address of an account, the milter records which address it came to -- the
-- same choice as the footer's "Reply from the alias" line: the account's first address on the To line,
-- else the first on Cc, else the first envelope recipient; nothing when it came to the account's own
-- address. On submission, a reply by that account whose In-Reply-To names a recorded message goes out
-- from the recorded address. One row per (account, Message-ID); a second copy of one message is a no-op.
-- Only the id and the address: never the sender, the subject or the body. Rows go after 400 days
-- (hearth mail blocklink purge, the same timer as the links). Deletability: cascades from the account.
CREATE TABLE mail.reply_identity (
    account_id  bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    message_id  text        NOT NULL,
    address     text        NOT NULL,
    via         text        NOT NULL CHECK (via IN ('to', 'cc', 'envelope')),
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, message_id)
);
CREATE INDEX reply_identity_received_idx ON mail.reply_identity (received_at);
