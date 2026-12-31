-- chat 001: Hearth Chat's relay (docs/chat.md; the plan's section 2.2). Chat is end-to-end encrypted with MLS
-- (RFC 9420) on the people's own devices; this schema holds what the server needs to DELIVER and NOTHING IT COULD
-- READ: ciphertext it has no key for, and routing (who is in which conversation, which device posted, when, sizes).
--
-- ************************************************************************************************************
-- *  NEVER, IN ANY TABLE HERE: a message's text, a conversation's name or picture, a reaction, a reply, a     *
-- *  read receipt, a file's name, type or key, a private key of any kind. Every `body`/`proof` column is the  *
-- *  bytes a client encrypted (or a public key package / a signed public list) and the server never parses   *
-- *  it. The no-plaintext check (t/94-chat-store.t, the sandbox proof, CI) sends a canary string and finds    *
-- *  it in no dump of this schema. A column that would hold anything readable is a bug in the plan.           *
-- ************************************************************************************************************
--
-- One realm-wide order: chat.seq numbers every commit, message and Welcome. A device fetches "everything after my
-- cursor" (chat-changes) across all its conversations; Hearth::Chat::Store takes one advisory lock around every
-- post so the numbers become visible in the order they were given. Accounts own their rows by ON DELETE CASCADE
-- (deprovisioning takes the account's devices, key packages, cursors, settings with it).
CREATE SCHEMA IF NOT EXISTS chat;
CREATE SEQUENCE chat.seq;

-- An account's chat identity key (Ed25519, PUBLIC) and its signed device list (CBOR signed by that key on the
-- account's own device). NEVER: the private identity key -- it exists only on the person's devices. (Used from M1.)
CREATE TABLE chat.identities (
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    identity_key bytea       NOT NULL,
    device_list  bytea,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id)
);

-- A device: one phone, one browser, one hearth-cli. Each is its own MLS member in every conversation of its
-- account. The label is the person's own name for it ("Pixel"). Revoked: the server delivers nothing to it any
-- more and refuses its posts. NEVER: a key of the device (its MLS keys live on the device).
CREATE TABLE chat.devices (
    device_id    text        PRIMARY KEY CHECK (device_id ~ '^[A-Za-z0-9_-]{16,64}$'),
    account_id   bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    label        text        NOT NULL DEFAULT '' CHECK (length(label) <= 100),
    kind         text        NOT NULL CHECK (kind IN ('web', 'android', 'ios', 'cli')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz,
    revoked_at   timestamptz
);
CREATE INDEX chat_devices_account_idx ON chat.devices (account_id) WHERE revoked_at IS NULL;

-- The key package directory: PUBLIC cards a device uploads ahead of time ("this device of this account can be
-- added"), each handed out once (the last-resort one again and again). NEVER: the private half (on the device).
CREATE TABLE chat.key_packages (
    key_package_id    bigserial   PRIMARY KEY,
    device_id         text        NOT NULL REFERENCES chat.devices (device_id) ON DELETE CASCADE,
    body              bytea       NOT NULL CHECK (length(body) BETWEEN 64 AND 16384),
    last_resort       boolean     NOT NULL DEFAULT false,
    created_at        timestamptz NOT NULL DEFAULT now(),
    claimed_at        timestamptz,
    claimed_by_device text
);
CREATE INDEX chat_key_packages_free_idx ON chat.key_packages (device_id, key_package_id) WHERE claimed_at IS NULL AND NOT last_resort;
CREATE UNIQUE INDEX chat_key_packages_last_resort_idx ON chat.key_packages (device_id) WHERE last_resort;

-- A conversation (an MLS group; 1:1 is a group of two accounts). The id is random bytes the creating device chose;
-- the epoch is the version of the group's keys, moved on by every commit the server accepts (in order).
-- NEVER: a name, a title, a picture, a topic (those are encrypted group-meta messages).
CREATE TABLE chat.groups (
    group_id          bytea       PRIMARY KEY CHECK (length(group_id) BETWEEN 8 AND 64),
    epoch             bigint      NOT NULL CHECK (epoch >= 0),
    created_by_device text,
    created_at        timestamptz NOT NULL DEFAULT now(),
    last_activity_at  timestamptz NOT NULL DEFAULT now()
);

-- Who gets what: a device receives a conversation's posts numbered after joined_seq and, once removed, up to and
-- including left_seq (the commit that removed it, so it learns it was removed) -- never past it. NEVER: anything
-- beyond routing.
CREATE TABLE chat.group_members (
    group_id   bytea  NOT NULL REFERENCES chat.groups (group_id) ON DELETE CASCADE,
    device_id  text   NOT NULL REFERENCES chat.devices (device_id) ON DELETE CASCADE,
    joined_seq bigint NOT NULL,
    left_seq   bigint,
    PRIMARY KEY (group_id, device_id)
);
CREATE INDEX chat_group_members_device_idx ON chat.group_members (device_id);

-- The posts: commits (group changes), proposals, application messages -- each the ciphertext a member's device
-- made, padded to a size bucket before encryption. added_devices / removed_devices: the membership change a commit's
-- poster declared in clear (every member's client checks it against the commit itself). client_id: the poster's
-- idempotency key, a random value unrelated to the message's id inside the encryption.
-- NEVER: text, a reaction, a reply, a receipt, a file name -- the body is opaque bytes, and nothing here parses it.
CREATE TABLE chat.messages (
    seq             bigint      PRIMARY KEY DEFAULT nextval('chat.seq'),
    group_id        bytea       NOT NULL REFERENCES chat.groups (group_id) ON DELETE CASCADE,
    sender_device   text        REFERENCES chat.devices (device_id) ON DELETE SET NULL,
    kind            text        NOT NULL CHECK (kind IN ('commit', 'proposal', 'app')),
    epoch           bigint      NOT NULL,
    body            bytea       NOT NULL,
    client_id       text        CHECK (client_id ~ '^[A-Za-z0-9_-]{8,64}$'),
    added_devices   text[]      NOT NULL DEFAULT '{}',
    removed_devices text[]      NOT NULL DEFAULT '{}',
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz
);
CREATE INDEX chat_messages_group_idx ON chat.messages (group_id, seq);
CREATE UNIQUE INDEX chat_messages_client_idx ON chat.messages (sender_device, client_id) WHERE client_id IS NOT NULL;

-- A Welcome for one new device (the encrypted keys it joins a conversation with), deleted once the device has
-- fetched and acked it. NEVER: anything but the Welcome's ciphertext.
CREATE TABLE chat.welcomes (
    seq        bigint      PRIMARY KEY DEFAULT nextval('chat.seq'),
    device_id  text        NOT NULL REFERENCES chat.devices (device_id) ON DELETE CASCADE,
    group_id   bytea       NOT NULL REFERENCES chat.groups (group_id) ON DELETE CASCADE,
    body       bytea       NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX chat_welcomes_device_idx ON chat.welcomes (device_id, seq);

-- How far each device has read and acked (the clean-up deletes what every member device has). NEVER: content.
CREATE TABLE chat.cursors (
    device_id  text        PRIMARY KEY REFERENCES chat.devices (device_id) ON DELETE CASCADE,
    acked_seq  bigint      NOT NULL DEFAULT 0,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- An attachment's ciphertext, stored through the drive daemon in the uploader's hidden chat area (M3); any member
-- device of its conversation may fetch it. NEVER: the file's name, its type, its key, a thumbnail -- those travel
-- inside the encrypted message that points at it.
CREATE TABLE chat.attachments (
    attachment_id   text        PRIMARY KEY CHECK (attachment_id ~ '^[A-Za-z0-9_-]{22,64}$'),
    uploader_device text        REFERENCES chat.devices (device_id) ON DELETE SET NULL,
    group_id        bytea       NOT NULL REFERENCES chat.groups (group_id) ON DELETE CASCADE,
    size            bigint      NOT NULL CHECK (size >= 0),
    drive_blob      text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz
);

-- The one-time box for linking a new device by QR (M3): the body is encrypted to a key only the QR carries,
-- gone after ten minutes. NEVER: the identity key in clear, history in clear.
CREATE TABLE chat.links (
    link_id    text        PRIMARY KEY CHECK (link_id ~ '^[A-Za-z0-9_-]{22,64}$'),
    account_id bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    body       bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

-- A device's push token (M3: content-free wake-ups only). NEVER: anything a push would show.
CREATE TABLE chat.push (
    device_id  text        PRIMARY KEY REFERENCES chat.devices (device_id) ON DELETE CASCADE,
    platform   text        NOT NULL CHECK (platform IN ('fcm', 'apns', 'unifiedpush')),
    token      text        NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Who may start a chat with the account (M1). Honest note: since 002 the schema DOES hold a social graph of a kind --
-- who chatted with whom, who declined or blocked whom, and the contacts list an account's apps upload (chat.known,
-- chat.group_accounts, chat.blocks): routing and choices the server needs to apply these settings, readable by the
-- operator, listed in docs/chat.md "What the server sees". NEVER: anything of a message.
CREATE TABLE chat.settings (
    account_id       bigint      NOT NULL REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
    who_may_start    text        NOT NULL DEFAULT 'anyone' CHECK (who_may_start IN ('anyone', 'known')),
    message_requests boolean     NOT NULL DEFAULT true,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id)
);

-- An abuse report (M4): the proof a participant CHOSE to send (the decrypted message, its MLS signature, the
-- sender's credential) -- the one place readable text may appear, and only because a member of the conversation
-- forwarded it. NEVER: anything the server decrypted itself (it cannot).
CREATE TABLE chat.reports (
    report_id        bigserial   PRIMARY KEY,
    reporter_account bigint      REFERENCES identity.accounts (account_id) ON DELETE SET NULL,
    reported_account bigint      REFERENCES identity.accounts (account_id) ON DELETE SET NULL,
    group_id         bytea,
    proof            bytea       NOT NULL,
    verified         boolean     NOT NULL DEFAULT false,
    state            text        NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'resolved', 'dismissed')),
    created_at       timestamptz NOT NULL DEFAULT now(),
    resolved_at      timestamptz
);
