-- identity 029: devices and notifications (docs/notifications.md; Hearth::Identity::Devices, Hearth::Notifications).
--
--   devices        one row per device an account signs in from: a phone app, a terminal's hearth-cli profile, a browser.
--                  The device makes its own uuid (device_uuid) and sends it with the sign-in; it is unique per account, the
--                  same uuid may belong to another account or another realm. A label, never a credential: knowing a
--                  device's uuid opens nothing. name is the person's (renameable); kind one of cli, android, ios, web,
--                  other. revoked_at: the person removed it (its tokens went with it); a later sign-in that names it again
--                  brings it back. notify_seq is the device's notification counter (below); push_token waits for push.
--   sessions.device_id, oauth_tokens.device_id
--                  the device a session (and so every token of it: the API's access, refresh and admin tokens) or a
--                  session-less token (a personal token, an app's) belongs to; NULL for everything made before or without
--                  one. Removing a device ends its sessions and deletes its tokens.
--   notifications  one row per notification and device: the notification's uuid (the same on every device it went to),
--                  seq (the device's counter at the write: strictly growing per device, so a cursor is a number), kind (a
--                  registry in code: Hearth::Notifications::Kinds), payload (at most 4 KB of JSON), created_at, expires_at
--                  (28 days on), delivered_at (first handed to the device), acked_at (the device said it has it). Expired
--                  rows are deleted every minute (hearth fleet requests run).
--
-- New tables and two new nullable columns: safe on a populated realm (no row is rewritten; the foreign keys are checked
-- against NULLs). IF NOT EXISTS everywhere (several identity nodes apply their migrations at an upgrade).
CREATE TABLE IF NOT EXISTS identity.devices (
    device_id      bigserial   PRIMARY KEY,
    account_id     bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    device_uuid    uuid        NOT NULL,
    name           text        NOT NULL DEFAULT '' CHECK (length(name) <= 100),
    kind           text        NOT NULL DEFAULT 'other' CHECK (kind IN ('cli', 'android', 'ios', 'web', 'other')),
    created_at     timestamptz NOT NULL DEFAULT now(),
    last_seen_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_addr text,
    push_token     text,
    revoked_at     timestamptz,
    notify_seq     bigint      NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS devices_account_uuid_idx ON identity.devices (account_id, device_uuid);

ALTER TABLE identity.sessions     ADD COLUMN IF NOT EXISTS device_id bigint REFERENCES identity.devices (device_id) ON DELETE SET NULL;
ALTER TABLE identity.oauth_tokens ADD COLUMN IF NOT EXISTS device_id bigint REFERENCES identity.devices (device_id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS sessions_device_idx     ON identity.sessions (device_id)     WHERE device_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS oauth_tokens_device_idx ON identity.oauth_tokens (device_id) WHERE device_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS identity.notifications (
    uuid         uuid        NOT NULL,
    device_id    bigint      NOT NULL REFERENCES identity.devices (device_id) ON DELETE CASCADE,
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    seq          bigint      NOT NULL,
    kind         text        NOT NULL CHECK (kind ~ '^[a-z][a-z-]{0,31}$'),
    payload      jsonb       NOT NULL DEFAULT '{}'::jsonb,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    delivered_at timestamptz,
    acked_at     timestamptz,
    PRIMARY KEY (device_id, uuid)
);
CREATE UNIQUE INDEX IF NOT EXISTS notifications_device_seq_idx ON identity.notifications (device_id, seq);
CREATE INDEX IF NOT EXISTS notifications_expires_idx ON identity.notifications (expires_at);
CREATE INDEX IF NOT EXISTS notifications_account_idx ON identity.notifications (account_id, created_at DESC);
