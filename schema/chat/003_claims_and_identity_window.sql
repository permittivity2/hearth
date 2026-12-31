-- chat 003 (the hardening after the chat relay's review; docs/chat.md "Limits per account"): how often one account may
-- claim another one's key packages, the window in which an account without a second factor may replace its chat
-- identity key, and two indexes for the per-account count of stored (undelivered) bytes. Safe on a populated schema:
-- additive only, every statement idempotent, no row rewritten.
--
-- ************************************************************************************************************
-- *  As in 001 and 002: NEVER a message's text, a conversation's name, a file's name, a key. These tables     *
-- *  hold COUNTERS (who claimed whose key packages how often in a window). Honest note on the social graph:   *
-- *  since 002 the chat schema DOES hold who chatted with whom, who declined or blocked whom, and the         *
-- *  contacts list an account's apps upload (chat.known, chat.group_accounts, chat.blocks) -- routing and     *
-- *  choices the server needs to apply the person's own settings, readable by the operator. docs/chat.md      *
-- *  "What the server sees" lists all of it.                                                                   *
-- ************************************************************************************************************

-- how often one account (account_id) claimed another one's (target_account_id) key packages: one row per window
-- (`hour`, `day`), and `last_resort` = the hour in which it was handed the target's last-resort package. Old windows go
-- with the clean-up (as chat.rate's do). NEVER: which key package, which conversation.
CREATE TABLE IF NOT EXISTS chat.claims (
    account_id        bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    target_account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    what              text        NOT NULL CHECK (what IN ('hour', 'day', 'last_resort')),
    window_start      timestamptz NOT NULL,
    n                 integer     NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id, target_account_id, what, window_start)
);

-- chat.rate counts one more thing: `identity` = a replacement of the account's chat identity KEY by an account without a
-- second factor (once an hour by default; one with a second factor types a code instead). The check constraint 001/002
-- made is replaced by one that knows the word (the original is dropped if it is there under PostgreSQL's own name).
ALTER TABLE chat.rate DROP CONSTRAINT IF EXISTS rate_what_check;
ALTER TABLE chat.rate DROP CONSTRAINT IF EXISTS chat_rate_what_check;
ALTER TABLE chat.rate ADD CONSTRAINT chat_rate_what_check CHECK (what IN ('conversation', 'message', 'lookup', 'report', 'identity'));

-- the per-account count of stored bytes (Hearth::Chat::Store::undelivered_bytes) reads posts and Welcomes by their sender
CREATE INDEX IF NOT EXISTS chat_messages_sender_idx ON chat.messages (sender_device);
CREATE INDEX IF NOT EXISTS chat_welcomes_sender_idx ON chat.welcomes (sender_device);
