-- chat 004 (chat release 1, the strict setup): every chat setup made during the ALPHA is dumped. Gardner's decision
-- 2026-12-31: no migration and no "make your passcode stronger" path; every account starts chat afresh ("Chat has been
-- reset. Set it up again.", docs/chat.md "The reset at upgrade").
--
-- What goes (for EVERY account): the identity keys and signed device lists (chat.identities), the devices with their key
-- packages, cursors and push tokens (chat.devices), the conversations with their posts, Welcomes, attachment rows and
-- membership (chat.groups), the one-time link boxes (chat.links), the ledgers of which conversations an account is
-- "known" from having chatted (chat.known, source 'chatted'), and the counters (chat.rate, chat.claims).
-- What stays: a person's own choices (chat.settings, chat.blocks, the contacts list chat.known source 'contact'), the abuse
-- reports (chat.reports: evidence a member chose to send), and everything outside the chat schema -- mail, drive and the
-- rest are never touched. The chat feature's configuration and secrets are files, not rows: untouched.
--
-- The reset epoch: chat.reset_epochs records each reset (1, 2, ...); the relay tells every client the highest one
-- (`reset_epoch`), and a device that set up under an older one wipes its local store (docs/chat.md). The wipe runs only
-- when this migration records epoch 1 itself, so running the file again changes nothing (the runner records it once in
-- hearth.schema_migrations as well). On a realm that never had chat data it records epoch 1 with zeros.

CREATE TABLE IF NOT EXISTS chat.reset_epochs (
    epoch    integer     PRIMARY KEY CHECK (epoch >= 1),
    at       timestamptz NOT NULL DEFAULT now(),
    accounts integer     NOT NULL DEFAULT 0,      -- accounts that had a chat identity or a device at the reset
    devices  integer     NOT NULL DEFAULT 0,
    groups   integer     NOT NULL DEFAULT 0,
    note     text        NOT NULL DEFAULT '' CHECK (length(note) <= 200)
);

DO $reset$
DECLARE
    n_accounts integer;
    n_devices  integer;
    n_groups   integer;
    did        integer;
BEGIN
    SELECT count(*) INTO n_accounts FROM (SELECT account_id FROM chat.identities UNION SELECT account_id FROM chat.devices) x;
    SELECT count(*) INTO n_devices FROM chat.devices;
    SELECT count(*) INTO n_groups FROM chat.groups;
    INSERT INTO chat.reset_epochs (epoch, accounts, devices, groups, note)
    SELECT 1, n_accounts, n_devices, n_groups, 'alpha reset: every chat setup dumped (chat 004)'
    WHERE NOT EXISTS (SELECT 1 FROM chat.reset_epochs);
    GET DIAGNOSTICS did = ROW_COUNT;
    IF did = 1 THEN
        DELETE FROM chat.links;
        DELETE FROM chat.groups;        -- cascades: messages, welcomes, attachments, members, spans, group_accounts
        DELETE FROM chat.devices;       -- cascades: key packages, cursors, push tokens, members
        DELETE FROM chat.identities;
        DELETE FROM chat.known WHERE source = 'chatted';
        DELETE FROM chat.rate;
        DELETE FROM chat.claims;
    END IF;
END
$reset$;
