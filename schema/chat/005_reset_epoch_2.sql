-- chat 005 (the Vault model, V1a's server part): reset epoch 2. The chat stores made during release 1's alpha are locked
-- with the four words; from now on a device keeps its chat store under its own device key and the words belong to the
-- Vault (docs/vault.md, docs/chat.md "The reset at upgrade"). The two kinds of store cannot be told apart, so every account
-- starts chat afresh once more: the same wipe as chat 004, the same tables, and reset epoch 2 recorded beside epoch 1.
--
-- What goes (for EVERY account): the identity keys and signed device lists (chat.identities), the devices with their key
-- packages, cursors and push tokens (chat.devices), the conversations with their posts, Welcomes, attachment rows and
-- membership (chat.groups), the one-time link boxes (chat.links), the ledgers of which conversations an account is
-- "known" from having chatted (chat.known, source 'chatted'), and the counters (chat.rate, chat.claims).
-- What stays: a person's own choices (chat.settings, chat.blocks, chat.known source 'contact'), the abuse reports
-- (chat.reports), and everything outside the chat schema.
--
-- The relay's machinery is unchanged: it tells every client the highest epoch (`reset_epoch`); a client that set up under
-- epoch 1 is refused with 409 chat_reset_required until it wipes and sets up again. The wipe runs only when this migration
-- records epoch 2 itself (so running the file again changes nothing; the runner records it once in
-- hearth.schema_migrations as well). The release order -- the clients that set up under epoch 2 before this runs -- is the
-- operator's: see docs/vault.md.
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
    SELECT 2, n_accounts, n_devices, n_groups, 'every chat setup dumped: device keys replace the four words (chat 005)'
    WHERE NOT EXISTS (SELECT 1 FROM chat.reset_epochs WHERE epoch = 2);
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
