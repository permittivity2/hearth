-- identity 033: two more kinds of security-notice mail (the review of 2026-12-31, S3; docs/login.md "Security notices").
--
-- identity.security_mails.kind said first | digest | urgent. From here a notice of what changes the account itself (a new
-- password, the recovery address, a second factor, an app password, a personal token, a device) goes out at once as
-- `at_once` -- never folded into the window, never counted toward the day's cap of plain notice mails -- and a reset link
-- asked for, which anyone who knows the address can cause, goes as `passive`: it opens no window and spends nothing of the
-- cap, one such mail a day at most when nothing else is pending.
--
-- One constraint swapped on a small table: safe on a populated realm, re-runnable. The sender maps the two new kinds onto
-- the old three until this has run (Hearth::Security::Notice::mail_kinds_wide), so a node ahead of the migration keeps
-- sending.
ALTER TABLE identity.security_mails DROP CONSTRAINT IF EXISTS security_mails_kind_check;
ALTER TABLE identity.security_mails ADD CONSTRAINT security_mails_kind_check CHECK (kind IN ('first', 'digest', 'urgent', 'at_once', 'passive'));
