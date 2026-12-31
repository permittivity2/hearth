# Devices and notifications

Every phone app, terminal and browser that signs in to a realm can name itself as a **device** of the account, and the
realm keeps a short queue of **notifications** for each device: "a sign-in from a new place", "mail arrived", "something
new in a conversation", "lock yourself". A device asks for them (a poll, or a long poll that is held open until something
comes); later a WebSocket or a push ping can carry the same queue without a change to the tables. Part of the identity
feature (schema `identity/029`), served by the API (`docs/api.md` "Devices and notifications").

Code: `Hearth::Identity::Devices` (the devices), `Hearth::Notifications` (the queue; `notify` is the one way in),
`Hearth::Notifications::Kinds` (the registry of kinds), `Hearth::API::Devices` (the abilities).

## Devices

A device is one row of `identity.devices`: the account, the device's own **uuid** (made by the device and kept by it),
a **name** (the person's: renameable; a new device takes the one it suggests, or a word for its kind), a **kind** (`cli`,
`android`, `ios`, `web`, `other`), when it was made, last seen and from which address, `revoked_at` once removed, and a
push address for later (`push_token`, empty today).

- **A uuid is unique per account within a realm.** The same uuid on another account, or in another realm, is another
  device. How a client makes its uuid is the client's choice; the server takes any well-formed uuid.
- **A device is a label, never a credential.** Knowing a device's uuid opens nothing: every ability that names a
  device still needs the account's own token, and a uuid that is not one of the caller's devices answers 404.
- **How a device comes to be.** A client sends `device` `{uuid, name, kind}` with the sign-in (`POST /auth/login`, and
  on `POST /auth/login/second-factor` -- the step that mints the token -- for an account with a second factor), or
  `device_uuid`, `device_name`, `device_kind` beside the code at the login's OAuth token endpoint (`POST
  login.<bd>/oauth/token`, the phone apps). The session the sign-in makes (and so every token of it: the API's access,
  refresh and admin tokens), or the app's tokens and every refresh of them, then **belong to the device**. A client that
  already holds a token (a personal token, a sign-in from before devices) calls `POST /devices` (device-register) once:
  the device is made or found, and the calling token is tied to it. Since the review of 2026-12-31 (S7) an app's token
  may not call it (an app names its device at the token exchange), a token that belongs to a device already registers
  no other (409), a REMOVED device does not come back this way (409: only a sign-in with the password does), and a
  known device keeps its kind. A personal token made by a token of a device belongs to that device too.
- **A known device keeps its name.** A sign-in that names a known device touches it (last seen, the address) and keeps
  the person's name; the name it sends is only a suggestion for a new device.
- **At most 100 live devices per account.** Past that a sign-in goes on without one (its answer says `device_error`);
  device-register answers 409.
- **Removing a device** (`DELETE /devices/<uuid>`, `hearth account devices rm <email> <uuid>`) ends every session the
  device made, deletes every session-less token tied to it (personal, an app's, their refresh tokens) and its
  notifications, at once, in one transaction, audited (`device.removed`). Hooks run inside the same transaction
  (`Hearth::Identity::Devices::on_remove`): app passwords will hang there. The row stays 90 days marked removed, then
  goes. A device that signs in again (with the password and the second factor) is back.
- **What holds is the server.** A `device-control` notification (`lock`, `sign-out`, `wipe-local`, ...) is only a hint to
  the device's own copy; a lost or stolen phone is dealt with by removing it, which revokes its tokens on the server.
  A removed device cannot even read its queue (its tokens are gone).
- **Security notices** (docs/login.md "Security notices"): a device added to an account with a history queues the notice
  `new_device` (mailed); every notice mail is also a `security` notification to each live device; a lock or an unlock
  a `device-control` hint. A device removed while its account is locked goes like any other; an old token of it still
  hears the locked words until the unlock (the lock's tombstones), then a plain 401.
- An app's token (OAuth) may list and name devices but not register or remove one: removing ends sign-ins, the person's
  door (on the account page or with hearth-cli), like ending a session. An app's tokens tied to a device -- the access
  token and its refresh token, through every rotation -- go when the device is removed.
- **Acknowledging is the device's own**: a token that belongs to a device acknowledges that device's notifications only
  (naming another answers 403), and an app's token tied to no device acknowledges nothing.

### hearth-cli's device

Every hearth-cli profile is one device of its realm. `hearth-cli login` sends `{uuid, name: <host name>, kind: cli}`
and keeps the uuid in the profile (`device_uuid` in `~/.config/hearth-cli/config.yml`). The uuid is **HMAC-SHA256 of a
random seed with the realm's base domain**, cut to 128 bits and marked a version-8 UUID: the seed is made once per box
(`~/.config/hearth-cli/device-seed`, mode 0600), so the same box gets the same uuid at a realm after a logout or a profile
made again, and two realms see two unrelated uuids. `hearth-cli devices register` ties a profile signed in before this
to its device.

## Notifications

One row of `identity.notifications` per notification and device: the notification's `uuid` (the same on every device it
went to), the device, the account, `seq`, `kind`, `payload` (JSON), `created_at`, `expires_at` (28 days on),
`delivered_at` (first handed to the device), `acked_at`.

- **Written by `notify`**, the one way in (the security notices, the mail, the chat relay, an operator):

  ```perl
  Hearth::Notifications::notify($store, $account_id, kind => 'security', payload => { event => 'login.new-place', title => '...' },
                                device => undef | <device id> | <device uuid>);
  # -> { uuid, kind, devices => N }   (N = 0: the account has no live device; nothing stored)
  ```

  `$store` is the identity store or a DBI handle on the realm's database; inside the caller's transaction it writes in
  it. It dies with the reason in words for an unknown kind, a payload field the kind does not take, a payload over 4 KB,
  or a device that is not the account's.
- **The fan-out is at write time.** `device => undef` writes one row for every live device the account has **now**; a
  device registered later never sees an older notification.
- **Expiry.** Rows live 28 days; `hearth fleet requests run` (every minute, on every node with the identity feature)
  deletes the expired ones and the devices removed 90 days ago (`hearth account notifications purge` does it by hand).

### Kinds

The registry is code (`Hearth::Notifications::Kinds`); an unknown kind is refused when written. Each kind lists the
payload fields it takes (a string, a number, or a list of plain values), the ones it needs, and whether the device is
expected to acknowledge it (`needs_ack`). `hearth account notifications kinds` prints the registry.

| kind | fields | needs | ack |
|---|---|---|---|
| `security` | event, title, body, at, client, device, link | event | yes |
| `mail` | mailbox, count, uids, from, subject | | no |
| `chat` | event (`new`), conversation_id, conversation (each an opaque base64url id: a sentence is refused), count | | no |
| `device-control` | action (lock, unlock, sign-out, suspend-device, wipe-local), reason, event (what caused it: `locked`, `unlocked`) | action | yes |
| `system` | title, body, link | | no |

### What never goes through here

**Chat message content never goes through this table** -- a chat notification is a wake-up (which conversation, how
many), and the realm cannot read a message anyway (`docs/chat.md`). The chat relay writes `{"event": "new",
"conversation_id": "<base64url>"}` on a post, one unread per account and conversation (`docs/chat.md` "The content-free
notification"); the registry holds the chat kind to ids, a count and that one word. **A push ping, when it comes, carries no content at
all**: it only says "check your notifications"; the device then asks over its own TLS connection with its own token.
A security notification says what happened, never a secret (no code, no token, no password).

## The cursor: the resume contract

`seq` is the device's own counter (`identity.devices.notify_seq`), bumped under the device row's lock in the writing
transaction and committed with the row, so per device it is strictly growing **and committed in order**: a reader that
has seen seq N will never later find a row below N appear. The cursor a check answers is that number as a string --
clients keep it as an opaque token and send it back as `after`:

1. `GET /notifications?after=<cursor>` answers the rows with a greater seq (oldest first, `limit` at a time, `more` when
   there are further ones) and the new cursor (the last row's seq, or the same cursor when there is nothing). Nothing is
   ever skipped, and nothing is repeated by a client that keeps the cursor it was given.
2. Leaving `after` out starts from the beginning: every row of the device not expired. A client that lost its cursor
   starts there and drops what it has already handled by `uuid`.
3. Delivered is not handled: a row of a kind that needs an ack stays un-acked until `POST /notifications/<uuid>/ack`
   (idempotent; the first stamp stays). A client may re-read anything it has not acked with `notification-get`.
4. An empty answer carries `ETag: "n<device uuid>.<cursor>"`; `If-None-Match` with it answers 304 and no body while nothing
   came -- the cheapest possible poll.

## Transports

- **Poll** -- `GET /notifications?after=` with or without the ETag.
- **Long poll** -- `wait=1..50`: when nothing is there the request is held and answered as soon as a row arrives or with
  the empty page when the seconds run out. Every held request of an API daemon is looked after by ONE timer (every 3
  seconds or so) running ONE query -- the newest row of each waiting device -- not a query per request. At most 200 held
  requests per API daemon (503 with `Retry-After: 5`), 6 per account (429), 2 per token (a newer poll of the same token
  answers the oldest with its empty page). Every API node answers for every device: the table is the realm's, so a write
  on one node wakes a waiter on another within a few seconds.
- **Later, without a change to the tables:** a WebSocket would send `{after}` once and receive rows as they come (the
  same cursor, the same rows); PostgreSQL `LISTEN/NOTIFY` on the write can replace the once-a-second look; a push ping
  (FCM, APNs, UnifiedPush) to `identity.devices.push_token` would say only "check" and the device would poll as above.

## The abilities and the verbs

API (`docs/api.md` "Devices and notifications"): `devices`, `device-register`, `device`, `device-rename`,
`device-remove`, `notifications-check`, `notification-get`, `notification-ack`, and the administrator's `admin-devices`
and `admin-notifications-send`. The notification abilities are no MCP tools: an AI client is not a device. hearth-cli:
`devices ls|show|rename|rm|register`, `notifications check [<device>] [--after <cursor>] [--wait <seconds>]`,
`notifications get <uuid>`, `notifications ack [<device>] <uuid>` (this profile's own device when none is named), and
`admin accounts devices|notify`.

```
sudo hearth account devices <email> [--all]               the account's devices
sudo hearth account devices rm <email> <uuid>             remove one: its sessions end, its tokens go (audited)
sudo hearth account notifications ls [<email>] [--device <uuid>] [--last <n>]
sudo hearth account notifications kinds                   the registry
sudo hearth account notifications send <email> --kind <kind> [--payload '<json>'] [--device <uuid>]
sudo hearth account notifications purge                   the expired ones (the minute's job does it too)
```

## Relation to the chat's devices

The chat relay keeps devices of its own today (`chat.devices`, `docs/chat.md`): an MLS member is a chat device. A chat
device may later point at the identity device it runs on, so removing the identity device also removes it from every
conversation; until then they are separate lists.
