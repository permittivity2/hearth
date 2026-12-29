# chat -- chat.<base_domain>

`hearth enable chat` (needs `identity`, `login` and `web` enabled, and the realm's database) runs Hearth's chat daemon,
`hearth-chat.service`, a Mojolicious daemon (user `hearth-chat`, `127.0.0.1:8089`) fronted by the web feature at
`chat.<base_domain>`, behind the login. It has two halves:

- **The page.** `chat.<base_domain>/` is one page in the realm's look -- the shared header with the app launcher and the
  account menu, the skin's stylesheet and footer (`docs/theme.md`) -- whose body says:

  > Coming end of Q1 2027 or before

  Every visitor sees that page until the web client ships (stage M1 of the chat plan), whatever else is switched on. A
  visitor who is not signed in is sent to the login and comes back to the page afterwards, as on every app.

- **The relay** (stage M0 of the chat plan, off by default). Hearth Chat is **end-to-end encrypted** with MLS (RFC 9420):
  all the crypto runs on the people's own devices, in the shared client library `hearth-chat-core` (Rust, OpenMLS; its
  own repository, `permittivity2/hearth-chat-core`, with the format specification `docs/format-v1.md`). The daemon only
  stores and forwards bytes it has no key for. It answers only on a node with `features.chat.preview: true`; elsewhere
  every call of the relay answers 503 `{"error": "chat is not open on this realm yet"}`.

## The promise: what Hearth can never do

Nobody who runs a Hearth realm -- its administrators included -- can read a chat. The server stores and forwards
ciphertext it has no key for.

**Hearth can never:** read a message, a conversation's name or picture, a reaction, a reply, a read receipt, a file sent
in chat or its name; search chats on the server; let the AI feature (or MCP, or an administrator's verb) see a chat;
restore someone's chat history (only their own devices or their own recovery key can); judge a message unless a
participant reports it; add a person or a device to a conversation without the members' apps noticing.

**Hearth does see** (it must, to deliver): which accounts and devices are in which conversation, when each message was
posted and by which device, sizes (padded to buckets), IP addresses, push tokens, who fetched whose key packages (= who
started a chat with whom). A modified app or a screenshot can always keep a copy, so "disappearing" is a courtesy
between honest apps. No federation: two realms never chat with each other.

## What the server stores (schema `chat`)

`schema/chat/001_relay.sql`, applied when the feature is enabled and on every apply. Each table says in a loud comment
what it never holds; none holds anything readable.

| Table | Holds | Never holds |
|---|---|---|
| `chat.identities` | an account's chat identity key (public) and its signed device list (stage M1) | any private key |
| `chat.devices` | a device: id, account, the person's label, kind (web, android, ios, cli), created, last seen, revoked | a key of the device |
| `chat.key_packages` | the key package directory: public cards, each handed out once (the last resort again) | the private half |
| `chat.groups` | a conversation: random id, epoch, created, last activity | name, title, picture |
| `chat.group_members` | which device gets which conversation's posts, from when (joined) to when (removed) | |
| `chat.messages` | commits and messages: the poster's ciphertext, the epoch, a client idempotency key, the membership change a commit's poster declared | text, reactions, replies, receipts, file names |
| `chat.welcomes` | the Welcome of a newly added device, until it acks it | |
| `chat.cursors` | how far each device has read | |
| `chat.attachments` | an attachment's ciphertext through the drive (stage M3) | file name, type, key |
| `chat.links` | the one-time box for linking a device by QR (stage M3) | |
| `chat.push` | a device's push token (stage M3) | anything a push would show |
| `chat.settings` | who may start a chat with the account (stage M1) | |
| `chat.reports` | the proof a participant chose to send with an abuse report (stage M4) | anything the server decrypted itself |

One realm-wide order: every post takes a number from `chat.seq` under one advisory lock, so the numbers become visible in
the order they were given and a device's cursor never skips one.

## How the relay works

- **Devices are members.** Every phone, browser and terminal registers as a device of its account (`chat-device-add`)
  and is its own member of each of the account's conversations. Every call that acts as a device names it with
  `X-Hearth-Device: <device_id>` (the account's own, not revoked: 400 without, 403 otherwise).
- **Key packages.** A device keeps up to 200 key packages in the directory (100 a call, plus a last resort). Starting a
  conversation, or adding someone, claims one per device of each address (`chat-keypackages-claim`).
- **One ordered log, one cursor per device.** `chat-changes` answers everything after the device's cursor in all its
  conversations -- messages, commits, Welcomes -- as a page with an opaque cursor; `chat-wait` is the same held open up
  to 25 seconds (a long poll, checked once a second; PostgreSQL's NOTIFY wakes it at once from stage M1). `chat-ack`
  lets the server delete. A device never receives its own posts.
- **Commits are ordered by the server.** A commit carries the epoch it was made at; the first one at an epoch wins and
  moves the conversation on, every other one is refused 409 `{"error": "the conversation moved on", "epoch": N}` -- the
  app fetches, applies, makes its change again. Messages made up to `epoch_lag` (5) epochs back are accepted.
- **The membership change is said in clear** (`added_devices`, `removed_devices`); every member's app checks it against
  the commit itself and refuses a commit it does not match. A lying server can delay or drop, never add a member.
- **A removed device** receives the commit that removed it (so it learns it was removed) and nothing after it; its
  posts are refused. A device removed from its account (`chat-device-remove`) gets nothing at all any more.
- **Idempotent sends.** `client_id` is the app's own random key for a post, unrelated to the message's id inside the
  encryption: the same one again answers the first post's number and stores nothing.
- **Clean-up** (`Hearth::Chat::Store::prune`; its timer is stage M1): a post every member device has acked goes, and so
  does anything older than 30 days.

## Configuration

```yaml
features:
  chat:
    enabled: true
    listen: http://127.0.0.1:8089   # where the daemon listens (loopback; nginx proxies to it)
    preview: false                  # true: the relay answers (stage M0 of the chat plan: sandboxes only)
    epoch_lag: 5                    # how many epochs back a message may be made and still be accepted
    max_body_kb: 1024               # the largest commit, Welcome or message the relay stores
    balance: hash                   # how the edges share chat.<bd> over the chat nodes (default hash)
```

**A pool of chat nodes.** `chat.<base_domain>` is shared by the edges **sticky per client address** (`balance: hash`,
the default: nginx's `hash $remote_addr consistent`, `docs/edge.md` "Balance"): a client's long connections land on
the node its last ones did, and a node that leaves the pool moves only its own clients. `least_conn` or `round_robin`
here (or `features.edge.balance` on the edges) change it. The API's chat abilities are relayed sticky too: one
device's token reaches one chat node (`docs/api.md`, "Which node"). Every member reads and writes the one schema in
the realm's database, so any node can answer any client; the stickiness spreads the load and keeps a client's calls
together, it holds no state of its own.

The doctor notes a node with `preview: true`.

## API

`API: in` since stage M0 -- every ability under `/api/v1/chat/`, relayed to the chat app like the drive's and the
notes' (`docs/api.md`, "The relay"), `who: signed-in`, bodies of ciphertext as base64, conversation ids base64url:

| Ability | Method, path | What |
|---|---|---|
| `chat-devices` | GET `/chat/devices` | the account's devices (the calling one marked current) |
| `chat-device-add` | POST `/chat/devices` | register this device (`label`, `kind`) -> its id |
| `chat-device-remove` | DELETE `/chat/devices/{id}` | revoke one |
| `chat-keypackages-upload` | POST `/chat/keypackages` | up to 100 + one last resort |
| `chat-keypackages-count` | GET `/chat/keypackages` | how many are left |
| `chat-keypackages-claim` | POST `/chat/keypackages/claim` | `{addresses}` -> one per device of each, and `missing` |
| `chat-conversations` | GET `/chat/conversations` | the device's conversations: id, epoch, member devices |
| `chat-conversation` | GET `/chat/conversations/{id}` | one |
| `chat-conversation-create` | POST `/chat/conversations` | `{group_id, epoch, devices, welcomes}` |
| `chat-commit` | POST `/chat/conversations/{id}/commits` | `{epoch, body, added_devices, removed_devices, welcomes}`; 409 on a stale epoch |
| `chat-send` | POST `/chat/conversations/{id}/messages` | `{epoch, body, client_id, expires_at?}` -> `{seq}` |
| `chat-changes` | GET `/chat/changes?since=&limit=` | **check for new messages** |
| `chat-wait` | GET `/chat/wait?since=&timeout=25` | the same, held open |
| `chat-ack` | POST `/chat/ack` | `{cursor}` |

**Not MCP tools, no AI path, no admin ability:** a server-side caller holds no keys, so there is nothing for it to read;
a script chats only through the core (hearth-cli's `chat` commands from stage M1, the core's test client today). The
same family answers at `chat.<base_domain>/api/...` (without `/chat` in the path) for a page or an app on the realm's
cookie or bearer token. Still to come (the plan's API table): the identity key and device lists, settings, lookup,
proposals (leave), attachments, device linking, push, reports, the administrator's counts.

## The launcher tile

Every app's launcher shows a **Chat** tile (a speech bubble, the icon `chat`) linking to `//chat.<base_domain>/` as soon
as the feature runs on any node of the realm: the tile is derived like every app's (`Hearth::Theme::sites`,
`docs/theme.md` "The launcher"), from the fleet overview in a fleet and from the node's own config on a node alone. A
realm with `theme.sites` set lists its tiles itself: add `{ href: "//chat.example.com/", label: Chat, icon: chat }`
there.

## Names, certificate, DNS

Nothing to set: the site comes from the module (`Hearth::Chat::http_sites`, like notes or search), so the web feature
renders `hearth-chat.conf`, the certificates feature puts `chat.<base_domain>` on the node's certificate, the dns feature
publishes the name (from the node's records, through the fleet listener when the dns feature runs elsewhere) and the
edge routes it to the nodes that serve it.

## Enabling it on a realm

On every node that should serve chat (one node, or each member of a pool such as the search trio):

```
sudo hearth enable chat
```

then, where the realm's DNS and edges learn names from the nodes, nothing more: the dns nodes' refresh timer and the
edge refresh pick the new name up within minutes (`sudo hearth dns refresh` on a dns node and `sudo hearth edge refresh`
on an edge do it at once). With the realm certificate bundles (`features.certificates.scope: suite`,
`docs/certificates.md`) the wildcard `*.<base_domain>` already covers the name; with a certificate per node, the enable
reissues the node's certificate with the new name.

## The verbs

```
hearth chat status [--json]     is the daemon answering, which version, is its database there
hearth chat url                 where it is served
```

No verb shows anything of a conversation: there is nothing readable to show.

## Metrics

The daemon's own counters (`Hearth::App::Metrics`) at `/_hearth/metrics/chat/` on the node's default server, for the
metrics node, as every Hearth daemon's (`docs/metrics-exposed.md`).
