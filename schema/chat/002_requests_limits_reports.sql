-- chat 002 (stage M1 of the chat plan; docs/chat.md): who may start a chat with whom, message requests, blocks, the
-- per-account rate limits, abuse reports that say what they are about. Safe on a populated schema: every change is
-- additive or rewrites a value in place, and the new tables are filled from what 001's tables already say.
--
-- ************************************************************************************************************
-- *  As in 001: NEVER a message's text, a conversation's name, a file's name, a key. The new tables hold     *
-- *  ROUTING and CHOICES (who blocked whom, who has chatted with whom, a count of posts in a minute). The     *
-- *  one place readable text may appear stays chat.reports.proof (+ comment): what a member CHOSE to send.   *
-- ************************************************************************************************************

-- who may start a chat with the account: 001's words stay -- `anyone` (the default) or `known` (people the account has, or
-- had, a conversation with, or keeps on its chat contacts list: chat.known). The plan's anyone_in_realm and
-- contacts_or_chatted are taken as the same two words by the API.

-- the device whose commit or conversation brought a Welcome (the relay contract: a Welcome item names its sender)
ALTER TABLE chat.welcomes ADD COLUMN IF NOT EXISTS sender_device text;

-- an account's standing in a conversation: member; request (someone it does not know added it: the conversation sits in
-- its Requests until it accepts -- or posts, which accepts); declined (it said no: nothing more reaches its devices);
-- blocked (it had blocked the one who added it, or does not take chats from strangers: the adder is told nothing, the
-- account's devices get nothing). added_by: the account whose device added it. NEVER: anything of the content.
CREATE TABLE chat.group_accounts (
    group_id    bytea       NOT NULL REFERENCES chat.groups (group_id) ON DELETE CASCADE,
    account_id  bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    state       text        NOT NULL DEFAULT 'member' CHECK (state IN ('member', 'request', 'declined', 'blocked')),
    added_by    bigint      REFERENCES identity.accounts (account_id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    decided_at  timestamptz,
    PRIMARY KEY (group_id, account_id)
);
CREATE INDEX chat_group_accounts_account_idx ON chat.group_accounts (account_id, state);
INSERT INTO chat.group_accounts (group_id, account_id, state)
SELECT DISTINCT gm.group_id, d.account_id, 'member' FROM chat.group_members gm JOIN chat.devices d ON d.device_id = gm.device_id
ON CONFLICT DO NOTHING;

-- whom an account knows, for "contacts or people I have chatted with": `chatted` the server writes itself (a
-- conversation the account started, accepted or posted in), `contact` the account's own list (its apps fill it from
-- its contacts, with its say-so). NEVER: anything but the two accounts.
CREATE TABLE chat.known (
    account_id       bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    other_account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    source           text        NOT NULL CHECK (source IN ('chatted', 'contact')),
    created_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, other_account_id, source),
    CHECK (account_id <> other_account_id)
);
INSERT INTO chat.known (account_id, other_account_id, source)
SELECT DISTINCT a.account_id, b.account_id, 'chatted' FROM chat.group_accounts a JOIN chat.group_accounts b ON b.group_id = a.group_id AND b.account_id <> a.account_id
ON CONFLICT DO NOTHING;

-- an account's blocks: the blocked account finds it nowhere (lookup and key packages answer as for an address the realm
-- does not have), its messages in a shared conversation are not delivered to the blocker, and it is told nothing.
CREATE TABLE chat.blocks (
    account_id         bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    blocked_account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    created_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, blocked_account_id),
    CHECK (account_id <> blocked_account_id)
);
CREATE INDEX chat_blocks_blocked_idx ON chat.blocks (blocked_account_id);

-- the rate limits' counters: how many of a thing an account did in a window (a minute, an hour, a day), the window
-- named by its start. Old windows go with the clean-up. NEVER: what was posted.
CREATE TABLE chat.rate (
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    what         text        NOT NULL CHECK (what IN ('conversation', 'message', 'lookup', 'report')),
    window_start timestamptz NOT NULL,
    n            integer     NOT NULL DEFAULT 0,
    PRIMARY KEY (account_id, what, window_start)
);

-- abuse reports (the plan's 2.9): which device the report is about, a reason from a short list, the reporter's own
-- words (up to 1000 characters), who closed it. The proof is checked (verified) in stage M4; until then verified stays
-- false and an administrator reads it as "what the reporter says".
ALTER TABLE chat.reports ADD COLUMN IF NOT EXISTS reported_device text;
ALTER TABLE chat.reports ADD COLUMN IF NOT EXISTS reason text NOT NULL DEFAULT 'other' CHECK (reason IN ('spam', 'abuse', 'harassment', 'illegal', 'other'));
ALTER TABLE chat.reports ADD COLUMN IF NOT EXISTS comment text NOT NULL DEFAULT '' CHECK (length(comment) <= 1000);
ALTER TABLE chat.reports ADD COLUMN IF NOT EXISTS resolved_by bigint REFERENCES identity.accounts (account_id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS chat_reports_state_idx ON chat.reports (state, created_at);

-- a device's earlier spans in a conversation: when a device that was removed (or declined) is added again, the span it
-- had -- (joined_seq, left_seq] -- moves here before its membership row starts afresh, so the device still fetches
-- every post up to and including the commit that removed it, then its new Welcome, then what follows, and nothing of
-- the time it was out. Gone once the device has acked past left_seq (or after the retention). NEVER: anything but seqs.
CREATE TABLE chat.member_spans (
    group_id   bytea       NOT NULL REFERENCES chat.groups (group_id) ON DELETE CASCADE,
    device_id  text        NOT NULL REFERENCES chat.devices (device_id) ON DELETE CASCADE,
    joined_seq bigint      NOT NULL,
    left_seq   bigint      NOT NULL CHECK (left_seq > joined_seq),
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (group_id, device_id, joined_seq)
);
CREATE INDEX chat_member_spans_device_idx ON chat.member_spans (device_id);
