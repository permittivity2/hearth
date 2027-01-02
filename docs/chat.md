# chat -- chat.<base_domain>

`hearth enable chat` (needs `identity`, `login` and `web` enabled, and the realm's database) runs Hearth's chat daemon,
`hearth-chat.service`, a Mojolicious daemon (user `hearth-chat`, `127.0.0.1:8089`) fronted by the web feature at
`chat.<base_domain>`, behind the login. It has two halves:

- **The page.** `chat.<base_domain>/` is one page in the realm's look -- the shared header with the app launcher and the
  account menu, the skin's stylesheet and footer (`docs/theme.md`). Until the web client's files are on the node (see
  "The web client's files" below) its body says:

  > Coming end of Q1 2027 or before

  Once they are, the same address serves the web client's shell. A visitor who is not signed in is sent to the login and
  comes back to the page afterwards, as on every app. Every answer of the chat site carries a strict
  Content-Security-Policy (below).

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

**Hearth does see** (it must, to deliver), and so does whoever runs it, a database backup, or the sentry's dumps -- the
honest list, as the relay's review drew it up:

- **Accounts and devices:** every address of the realm; each chat device's label (the person's own words, 100 characters
  at most), kind (web, android, ios, cli), when it was made, **when it was last seen** (touched once a minute while in
  use: a presence log), when it was removed.
- **Who talks to whom:** which accounts and devices are in which conversation and from when to when (`chat.group_members`,
  `chat.member_spans`), who made a conversation and when it was last active, who claimed whose key packages (= who
  started a chat with whom, and when), who was asked into a conversation by whom and what they answered -- accepted,
  declined, **blocked** (`chat.group_accounts`), whom an account blocks (`chat.blocks`), and **who has chatted with whom**
  plus **the contacts list an account's apps upload** for the `known`-only setting (`chat.known`). That is a social graph
  of a kind; 001's "never a social graph" is no longer true since 002 and the schema comments say so.
- **Each post:** which device posted, the kind (commit, proposal, message), the epoch, the **exact ciphertext length**
  (the core pads to buckets: 256 B, 1 KiB, 4 KiB, 16 KiB, then 16 KiB steps), the time, the client's idempotency key,
  the devices a commit adds and removes; how far each device has read (`chat.cursors`: a read receipt to the operator);
  the rate counters; an abuse report's `proof` and `comment` in clear, by the reporter's choice.
- **Delivery and logs:** IP addresses (nginx logs the client address, the time and the **path** -- so which conversation a
  device posted to, and `/api/identity/<address>` and `/api/lookup?address=`: **who looked up whom**, in clear), push
  tokens (stage M3), one content-free notification row per device with the conversation's id (28 days).
- **To other accounts** (not only the operator): the signed device list -- with each device's **label** and kind -- goes to
  **any signed-in account of the realm** that looks the address up, not only to the people one chats with (so a label
  says who you are to the whole realm: the defaults are plain, "Firefox", "Terminal"); members of a conversation see
  each other's device ids, kinds and removed flags; a key package claim tells the claimer when a person's directory is
  down to its last resort.

A modified app or a screenshot can always keep a copy, so "disappearing" is a courtesy between honest apps. No
federation: two realms never chat with each other.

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
  posts are refused. **Added again later** (a fresh key package, a new Welcome), its old span is kept (`chat.member_spans`,
  schema 002): `chat-changes` hands it everything up to and including the commit that removed it, then the Welcome of its
  new membership, then what follows -- nothing posted while it was out (nor the commit that added it again), no gap and
  no repeat in the cursor. The span goes once the device has acked past it, or after the retention. A device removed from its account (`chat-device-remove`) gets nothing at all any more.
- **Idempotent sends.** `client_id` is the app's own random key for a post, unrelated to the message's id inside the
  encryption: the same one again answers the first post's number and stores nothing.
- **Clean-up** (`Hearth::Chat::Store::prune`, once a minute: below): a post every member device has acked goes, and so
  does anything older than `retention_days` (30) -- the plan's DECIDE 8: ciphertext is kept until every device has it or
  30 days. Welcomes past the same days, the rate counters' old windows, and attachments past `attachment_days` (45; the
  attachments themselves are stage M3, the clean-up's hook for their blobs is there). And what deleted accounts leave
  (`Hearth::Chat::Store::leftovers`): a conversation nobody is in any more -- no member device, left or not, and no kept
  span -- with whatever of it is left (posts, Welcomes, requests, attachments through the hook), key packages claimed
  more than `retention_days` ago or by a device that is gone (an MLS key package is used once), and reports that name no
  account any more (reporter and reported both purged).
- **A deleted account.** `hearth account deprovision --purge` (and the admin page's Delete) takes the account's chat rows
  with it by cascade -- its identity key, devices, key packages, memberships, spans, Welcomes to its devices, cursors,
  push tokens, settings, blocks, contacts, rate counters, requests -- and, at once, every conversation it was in that
  nobody is left in. A conversation that still has other members stays (with the purged devices' posts until those
  members have them, as any post). One with an attachment in the drive waits for the minute's clean-up, which deletes
  the blob.

## Who may chat with whom (stage M1)

The plan's DECIDE 4, as built:

The shapes follow hearth-chat-core's relay contract (`docs/relay-contract-m1.md` in the core's repository; the core is
the reference).

- **Exact addresses only.** `chat-lookup?address=` answers `{address, exists, accepts, has_identity, available}`:
  `exists` an active account **that has a chat identity** (an address that is an account of the realm but never set chat
  up answers exactly as one the realm does not have: the lookup is no oracle for the realm's roster), `accepts` the
  caller may start a conversation with it, `has_identity` the same as `exists` (kept for the apps), `available` all that
  and a chat device with a key package left (never the caller's own). **An account that blocked the caller, or one that
  is suspended, archived or locked, answers exactly as an address the realm does not have** (everything false). One that
  takes chats only from people it knows says `exists: true, accepts: false` (the contract). No search, no suggestions.
  `chat-keypackages-claim` follows the same rule: such an account comes back in `refused` (none of its key packages
  handed out), a blocker in `missing` exactly as an unknown address. `chat-identity` answers 404 alike for no identity,
  no account, a blocker and a suspended, archived or locked account, and counts against the same lookups an hour.
- **Key package claims are counted per person** (chat 003, `chat.claims`): one account may claim another one's
  `claims_per_person_hour` (6) times an hour and `claims_per_person_day` (20) times a day -- a call counts once per
  address whatever its devices -- and a person's **last-resort** key package goes to one claimer once an hour (a fresh
  one again once the owner refills). Past either: 429 with `retry_after` naming the address, nothing of that call handed
  out. (Before this, one account could empty a 200-package directory at the lookup limit's pace and then be handed the
  last resort again and again.)
- **Each account chooses** (`chat-settings-set`): `who_may_start` = `anyone` (the default) or `known` -- only people it
  has, or had, a conversation with (one it started, accepted or posted in, and the other is in or was asked into; a
  conversation the other started that it has NOT answered counts for nothing: an unanswered request never makes the
  stranger known, nor does a declined or never-delivered one) or put on its chat contacts list (the plan's words
  `anyone_in_realm` and `contacts_or_chatted` are taken for the same two) (`contacts_add`/`contacts_remove`: the apps fill it from the
  person's contacts with their say-so; the server keeps only accounts of the realm, an address that is no account is passed
  over without a word).
- **Message requests** (`message_requests`, on by default). A conversation started by someone the account has not chatted
  with lands in its **Requests**: the account's devices still get the Welcome and the messages (so the app can show what
  was sent; the Welcome item says `request: true`, `chat-conversations` says `state: request` and `added_by`), and the
  account answers with `chat-request-accept`, `-decline` or `-block` (`chat-requests` lists them). **Replying accepts.**
  Declining ends the account's devices' membership at the last post (nothing more reaches them; their Welcomes go);
  blocking declines and blocks the one who added it. **The starter is told nothing either way.**
- **Blocks** (`block`/`unblock` in the settings, or a blocked request): the blocked account finds the blocker nowhere
  (above), a conversation it starts with the blocker's devices anyway is made without a word and never delivered to them,
  and in a conversation they share its **messages** are not delivered to the blocker (its commits are: every member needs
  them to keep the group's keys).
- **Groups** are 50 people (accounts) at most (`max_members`; past it 400 `{"error": "a conversation holds 50 people"}`);
  another device of a member is no new person.
- **A Welcome item** carries `request: true|false` (the account's standing in that conversation: decided before the new
  membership is written, false for the account's own devices; once accepted it reads false) and `sender_device`.
- **Limits per account** (`features.chat.limits`; 0 = none), a 429 with `retry_after` and `Retry-After` past each:
  `conversations_per_day` 50, `messages_per_minute` 120 (commits count; a retry of a post that went through does not),
  `lookups_per_hour` 200 (a lookup, a `chat-identity` read, and every address of a key package claim),
  `reports_per_day` 20, `claims_per_person_hour` 6 and `claims_per_person_day` 20 (above),
  `identity_replacements_per_hour` 1 (below).
- **Sizes and the storage quota.** A commit or a Welcome is `max_body_kb` (1024) at most, an application message
  `max_message_kb` (256; the core's padded envelope of a 64 KiB text fits with room; pictures are attachments): 413 past
  them. An account's posts and Welcomes that their recipients' devices have not fetched yet (so the realm still stores
  them) may come to `max_undelivered_mb` (64) -- past it the account's posts answer 429 with `Retry-After: 60` and the
  words say how much is stored and why, until the recipients fetch them or the clean-up frees them (`features.chat.
  max_undelivered_mb: 0` turns it off). Without it one account could fill the realm's shared database by posting to a
  device of its own that never acks. A page of `chat-changes` (and a frame of the live connection) holds 100 items and
  4 MiB of ciphertext at most (the first item always), whatever `limit` asks; the live connection reads the next page
  only once the socket has written the one before, so a device with a large backlog costs the daemon one page of
  memory. The doctor calls the chat schema at 90 % of `max_schema_mb` a problem (a note from 70 %).
- **A suspended, archived or locked account posts nothing** (403 with the reason: `docs/login.md` "Locking an account"),
  and its live connections are closed at the next heartbeat.

## Abuse reports (stage M1; the signature check M4)

`chat-report` (a device of a member): `{group_id, reported_device, reason: spam|abuse|harassment|illegal|other, comment,
proof}`. The proof is what the reporter's app packs -- the decrypted message, its MLS signature, the sender's credential --
the **one** way readable chat text reaches the server, and only because a member chose to send it (64 KB at most). The
server checks both devices are in the conversation; checking the signatures (that the device really wrote it) is stage
M4, until then `verified` is false. The administrator reads them with `admin-chat-reports` (audited
`chat.reports.read`) and closes them with `admin-chat-report` (`resolved`, `dismissed`, or `open` again; audited). A
report changes nobody's standing by itself; the reported account is not told.

## Delivery: the long poll, the live connection, NOTIFY (stage M1)

- **Every post sends `NOTIFY hearth_chat, 'g.<conversation id>.<seq>'`** inside its transaction, so PostgreSQL hands it
  to every chat daemon of the realm at the commit. Each daemon holds **one** extra database connection that LISTENs --
  only while someone waits on it (`Hearth::Chat::Live`) -- and wakes its waiters whose device is a member of that
  conversation; they read their page from the database themselves. A post on one chat node wakes a waiter on another at
  once (`t/95-chat-m1-relays.t`: two daemons, two processes, one database, ~20 ms).
- **Through nginx** the chat site has its own location for `/api/live` with the upgrade (HTTP/1.1, the client's `Upgrade`
  and `Connection` headers, no buffering, read and send timeouts of 120 s against the 25-second heartbeat; the module's
  site says `websocket: ['/api/live']`, `Hearth::Web` renders it), behind the same login check as the rest of the site.
- **The fallback.** Every waiter is also looked for every `wake_fallback_seconds` (5) in case a notification was lost,
  and every second while the LISTEN connection is down (it reconnects by itself every 5 s; `/healthz` says `live:
  listening|idle|down`, the doctor and the alert ChatLiveConnectionDown say it too).
- **`chat-wait`** (the long poll, through the API or at `chat.<bd>/api/wait`) is woken this way.
- **Caps.** One daemon holds `max_connections` (2000) long polls and sockets, one account `max_connections_per_account`
  (30); past them 503 (the node) or 429 (the account), both with `Retry-After: 5`, a WebSocket refused at the handshake.

### The browser's door

The web client talks to `chat.<bd>/api/...` on the realm's session cookie, which the login sets for **every** site of
the base domain (`Domain=<bd>; SameSite=Lax`): a page on `notes.<bd>`, `drive.<bd>` or any other sibling could post to
the chat relay with it, and a browser sends such a same-site request without asking (the review's finding 2: a
sibling-site XSS could accept a request, fill the device slots, or open the live stream and ack it blind). So, for a
request on the cookie alone (no bearer):

- a **write** (POST, PUT, DELETE under `/api/`) must carry `Origin: https://chat.<bd>` **exactly** -- this site, not the
  apex, not a sibling, not a look-alike; a missing Origin is refused (every browser sends one on a write) -- **and** the
  header `X-Hearth-Chat: 1`: a browser puts a custom header on a cross-origin request only after a CORS preflight, which
  the chat site never answers, so a form post or a plain fetch from elsewhere cannot carry it. 403 with the reason
  otherwise. The web client sends the header on every call (`Api.call` in `engine.js`).
- the **WebSocket handshake** (`/api/live`) checks the Origin the same way (no header is possible there).
- a **read** asks nothing: another origin cannot read the answer.
- a **bearer token** (the apps, hearth-cli, the API's relay) is no browser's: nothing of this is asked of it, and the
  API daemon itself never reads the cookie for the chat abilities.

The other apps keep the realm-wide rule of `Hearth::App::Controller::same_origin` (any page under the base domain) for
now; the stricter door is the chat site's own (`Hearth::Chat::App::Controller::Main::same_origin`, `from_this_site`).

### The live connection (WebSocket)

`wss://chat.<base_domain>/api/live?since=<cursor>[&device=<device id>]` -- straight at the chat site (the API does not
relay it). An app sends its bearer token and `X-Hearth-Device`; a browser sends the realm cookie and names the device in
the query (a browser cannot set a header on a WebSocket), and its `Origin` must be `https://chat.<bd>` exactly (above).
Frames are JSON text; a frame of items is one page of `chat-changes` (100 items, 4 MiB at most), the next one read only
once the socket has written it. The server's:

| Frame | When |
|---|---|
| `{"type":"hello","cursor":"c1.N","heartbeat":25}` | first, with the cursor it starts after |
| `{"type":"items","items":[...],"cursor":"c1.N","more":false}` | as posts come: every item exactly as `chat-changes` answers it (ciphertext and ids only); with `more` the next page follows at once |
| `{"type":"acked","acked":"c1.N"}` | the answer to an ack |
| `{"type":"heartbeat"}` | every 25 s (the server also checks then that the device and the account may still chat) |
| `{"type":"pong"}` | the answer to a ping |
| `{"type":"error","error":"...","retry_after":N}` | then the close: 4400 a bad frame, 4403 the device removed or the account may not chat, 4500 the server |

The client's: `{"type":"ack","cursor":"c1.N"}` (as `chat-ack`), `{"type":"ping"}`. **Resume** = reconnect with
`since=<the last cursor the client processed>`: nothing is lost, the server keeps every post until it is acked or its
retention ends. **Backoff** on a drop: 1, 2, 4 ... 60 s with jitter; a refused handshake says `Retry-After`.

### The content-free notification

Each post also writes a `chat` notification (`docs/notifications.md`) for every other account of the conversation
(members and requests, not a blocker of the poster), so a device holding no live connection can be woken later (a push
ping, stage M3): `{"event": "new", "conversation_id": "<base64url>"}` -- **no text, no sender, nothing a person wrote**.
The kind registry allows exactly `event` (only `new`), `conversation_id` and `conversation` (each must be an opaque
base64url id: a sentence is refused) and `count`. One unread wake-up per account and conversation is enough: while one
waits undelivered, no other is written. `features.chat.notify: false` turns them off.

## The web client's files (stage M1)

The web client (hearth-chat-core's WASM and its JavaScript, built elsewhere) is served from one directory,
`features.chat.web_dir` (default `/usr/share/hearth/chat-web`), **only when it holds a manifest**:

```
chat-web.sha256   one line per file, as sha256sum writes it: "<64 hex>  <relative path>"; every file served is listed
app.js            the entry point, an ES module
app.css           optional, the client's stylesheet
VERSION           optional, one line: the hearth-chat-core release the files were built from
...               anything else the client loads by a relative URL under /app/ (the .wasm, a worker script)
```

- `chat.<bd>/` and `chat.<bd>/app` serve the **shell**: the realm's header and footer around `<div id="chat-app"
  data-api="/api" data-live="/api/live" data-version="..." data-address="<the signed-in address>">`, with `<script type="module" src="/app/app.js"
  integrity="sha256-...">` (and `app.css` the same way) -- the integrity hashes taken from the manifest. Without a manifest
  and an `app.js`, the placeholder above.
- `chat.<bd>/app/<file>`: **only a file the manifest names**, its bytes checked against the manifest before it goes out
  (once per change of the file); a file that does not match is refused (500) and named in the log; anything else 404.
  `.wasm` is `application/wasm`.
- `chat.<bd>/app/version` (and the ability `chat-web-version`): `{present, version, manifest_sha256, files: [{path,
  sha256, bytes}], hearthd, source}` -- what the realm serves, to compare with the core release's signed SHA256SUMS. This
  is how the plan's risk 1 (the operator serves the web client's code on every load) is made visible; it is not solved.
  **What "Verify this page" proves, exactly:** the page hashes the files this browser loaded and compares them with
  *this same realm's* list -- it catches a file changed by accident or served broken, and the WebAssembly fingerprint is
  of the very bytes the chat module started from. It is **not** independent proof: a realm that served a changed page
  could serve a matching list, and the check runs inside the page it checks (the page says so, and prints the list's
  full sha256 to compare by hand). The check from outside: `curl -s https://chat.<bd>/app/version`, `sha256sum` each
  file, compare the manifest's hash with the one the hearthd release notes print for that web client version and the
  WASM's with the core release's SHA256SUMS. (Release scripts: print `chat-web.sha256`'s sha256 in the release notes.)
- **Content-Security-Policy on every answer of the chat site** (the shell, the placeholder, the files, the JSON):
  `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self' wss://chat.<bd>;
  img-src 'self' blob: data:; media-src 'self' blob:; style-src 'self'; font-src 'self'; manifest-src 'self';
  frame-ancestors 'none'; base-uri 'none'; form-action 'self' https://login.<bd>; require-trusted-types-for 'script';
  trusted-types hearth-chat` (the header's invite box posts to the login; Trusted Types: the client creates one policy,
  `hearth-chat`, and every other HTML sink is refused), plus `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`.
  One of each on every answer, the daemon's (`Hearth::Chat::Web::safety_headers`): the site record carries them as
  `daemon_headers`, so nginx adds none of its own there (no `X-Frame-Options` -- `frame-ancestors 'none'` says it -- and
  no second `Referrer-Policy`) and says the same ones on the answers it makes itself: the sign-in redirect (302 to the
  login, or the 401 of an `/api/` path), a 429, a 502 while the daemon is away, `/_theme/`. HSTS is nginx's, once.
  No inline script and no inline style anywhere on the chat site (the placeholder's few lines of style are `/chat.css`).
  Contract for the web client's builder: everything it loads is a file in the manifest under `/app/`, it talks only to
  `/api/...` and `wss://chat.<bd>/api/live`, and it puts nothing inline.

## The minute's housekeeping, the doctor, the metrics (stage M1)

- **No timer of its own:** `hearth fleet requests run` (every minute on every node with a database block) calls the
  feature's `minutely`: on a node with `preview: true`, the clean-up above, under the advisory lock
  `hashtext('hearth.chat.prune')` so one node of a pool does it a minute. `sudo hearth chat prune` does it by hand.
- **The doctor** (on a node with `preview: true`): the daemon's LISTEN connection down (a problem); one round trip to the
  realm's database slower than 500 ms (a note); the oldest undelivered post older than a week (a note: some device has not
  come back) or older than the retention and a day (a problem: the clean-up is not running); the chat schema at 70 % of
  `max_schema_mb` (2048; a note) and at 90 % (a problem: raise it, or find who stores so much); open abuse reports (a note).
- **Metrics** at the daemon's `/metrics` (no label per person or conversation, ever): counters
  `hearth_chat_messages_total`, `hearth_chat_commits_total`, `hearth_chat_conversations_total`,
  `hearth_chat_rate_limited_total`, `hearth_chat_connections_refused_total`; gauges of this daemon `hearth_chat_sockets`,
  `hearth_chat_waiters`, `hearth_chat_listener_up`; and the realm's numbers (read at most once a minute; every chat node
  reports the same ones) `hearth_chat_devices`, `hearth_chat_conversations`, `hearth_chat_undelivered`,
  `hearth_chat_oldest_undelivered_seconds`, `hearth_chat_stored_bytes`, `hearth_chat_table_bytes`,
  `hearth_chat_reports_open`. Alerts (`share/metrics/rules/hearth.yml`): ChatLiveConnectionDown, ChatCleanupStalled,
  ChatLimitsBiting.

## hearth-cli chat

The account's side of chat is plain JSON, so hearth-cli generates it from the ability index like every command:

```
hearth-cli chat settings show | set [--who-may-start anyone|known] [--message-requests true|false]
                                    [--block <addr>]... [--unblock <addr>]... [--contacts-add <addr>]... [--contacts-remove <addr>]...
hearth-cli chat lookup <address>
hearth-cli chat requests ls | accept <id> | decline <id> | block <id>
hearth-cli chat report --group-id <id> --reported-device <id> --proof <base64> [--reason spam] [--comment ...]
hearth-cli chat web-version
hearth-cli admin chat status | reports [--state all] | resolve <id> <state>
```

**The messages themselves** are end-to-end encrypted, so sending and reading need the chat core on the box: two
packages, **`python3-hearth-chat`** (the module `hearth_chat_cli`, from this repository's `cli/`, `Architecture: all`,
standard library only) and **`hearth-chat`** (the core's Rust program `hearth-chat`, `hearth-chat(1)`, built in
hearth-chat-core's CI; below). hearth-cli `Recommends: python3-hearth-chat`, which `Depends: hearth-chat`. The
package installs the program **off PATH, as `/usr/libexec/hearth-chat/hearth-chat`**: `/usr/bin/hearth-chat` is
hearthd's relay daemon (above), so the two could not share the path (dpkg refuses a second owner of a file). The
module looks for it in this order: `HEARTH_CHAT_BIN`, `/usr/libexec/hearth-chat/hearth-chat`, then a `hearth-chat` on
PATH only if it is a compiled program (never hearthd's Perl daemon).

> Hearth Chat is alpha software. Use it at your own risk: messages can be lost, and it can change or break without notice.

(One constant, `ALPHA_NOTICE`, in `hearth_chat_cli/runner.py`, the same sentence as the web client's and `hearth-chat`'s
own: one line on standard error at the start of `setup`, `new`, `send`, `watch` and `interactive` -- never with `-j`,
silenced by `HEARTH_CHAT_NO_ALPHA_NOTICE=1`; `interactive` says it once before the screen and keeps "alpha" in its
status line; `setup` also explains, always: lost four words (and no other device) lose the messages on this device, the server cannot
recover them, no external security review yet; and what is true already: end-to-end encrypted, ciphertext only on the
server.)

That is hearth-cli's **extension point**: when the module is importable, hearth-cli calls

```python
hearth_chat_cli.register(chat_subparsers, ids=<the ability ids of this account>, prog="hearth-cli")
```

and the module adds its commands to the `chat` group, each with `func(args, ctx)` like every hearth-cli command; a
module may name generated `chat` groups it replaces in `OWNS` (this one: `requests`, answered on the device and on the
server). Without the module those commands are listed and each says `sudo apt install python3-hearth-chat`.

```
hearth-cli chat setup [--label L] [--join] [--window every-open|daily|weekly] [--wipe-after N|off]
hearth-cli chat status | unlock | lock | lock-settings [--window W] [--wipe-after N|off] | passcode change | start-again [--yes]
hearth-cli chat ls [--offline] | requests [ls|accept|decline|block C] | accept C | decline C | block C
hearth-cli chat new ADDRESS... [--name N]
hearth-cli chat send C|ADDRESS [TEXT... | -] [--reply ID]
hearth-cli chat read C [--since N] [--limit N] [--follow] [--offline]
hearth-cli chat watch [--quiet]
hearth-cli chat verify ADDRESS [--mark] [--accept-new-identity] [--no-qr]
hearth-cli chat members|leave|remove-stale C | add|remove C ADDRESS... | name C NAME...
hearth-cli chat devices [ls | approve ID KEY [--label L] | remove ID]
hearth-cli chat interactive
  every one: [--passcode-fd N | --passcode-file FILE]
```

`C` is a conversation's id, a unique prefix of it (4 characters or more) or its name; an address in `send` is the
one-to-one conversation with it (started when there is none). Exit codes: 0, 1 failed, 2 usage, 3 locked or a wrong
passcode, 4 refused (the other side's settings, a trust check).

**How the pieces travel** (the security design of M1):

- **All the crypto is in `hearth-chat`** (Rust, hearth-chat-core). The Python side runs it once per command
  (`--json`, JSON lines back), or keeps one `hearth-chat serve` open for `watch` and `interactive` (JSON lines both
  ways).
- **The API token**: hearth-cli owns the profile's tokens (`~/.config/hearth-cli/tokens/<realm>.json`, 0600, refreshed
  by it). For each run it writes the current access token into a new pipe and hands the child the read end
  (`--token-fd N`, inherited by that child alone); `serve` gets a refreshed token as a `token` line when it answers
  `unauthorized`. Never a command line (ps), never the environment (inherited by every grandchild, readable in
  `/proc/<pid>/environ` for the process's life), never a second file; and `hearth-chat` never reads hearth-cli's token
  file itself, so one program alone spends refresh tokens.
- **The passcode is four words, made by hearth-chat** (chat release 1, the strict setup; "Strict setup" below).
  It never passes through Python: `hearth-chat setup` generates the four words itself (the core's generator, the same
  list and function the browser and the apps call), shows them once and asks for them to be typed back; every later
  command asks for them at the terminal (`/dev/tty`, echo off; under `interactive` the screen is suspended while it
  asks) or reads `--passcode-fd N` / a `--passcode-file` of mode 0600 (refused otherwise), one line of the four words
  (`words:` in front is accepted) or `animals:NAME,...` (exactly 10: the optional alternative; the **animal grid** on a
  terminal is a numbered list of the 24 animals whose numbering is shuffled every time it is shown). A PIN is refused.
  hearth-cli itself never sees, makes or checks a word.
- **Message text** reaches `hearth-chat` on standard input (or inside a serve request), is printed on the terminal as
  the answer to the person's command, and is in no log, no error line, no window title.
- **The device's state** is `${XDG_DATA_HOME:-~/.local/share}/hearth-chat/<realm>/<account>/` (0700): `store`
  (hearth-chat-store: every record encrypted under a data key wrapped by Argon2id(passcode) mixed with the device
  secret), `device.secret` (32 random bytes, 0600), `lock` (one hearth-chat at a time changes the store; a running
  `serve` reads it again when another one wrote it). The unlock window (`lock-settings --window`; every open by default, as on
  the web: daily or weekly) lets later commands open the store without the passcode **until the computer restarts** (the cached unlock
  is bound to `/proc/sys/kernel/random/boot_id`) or `hearth-cli chat lock`; wrong passcodes are delayed from the fifth
  on; `--wipe-after N` (off by default) erases the store.
- **What the four words protect against, honestly** (the web and the terminal alike): the wrong-try delays and the
  erase-after-N count are kept by the client itself, in the store's own header -- they bind someone **at the keyboard of
  the honest page or terminal**, not someone who copied the browser profile or the data directory, who can put the
  counters back and try offline as fast as their hardware runs Argon2id. Four random words from a 7,772-word list are
  about 51.7 bits, stretched by Argon2id (256 MiB, 3 passes): out of reach for guessing; ten animals from 24 are about 42
  bits. The browser's device key and the terminal's `device.secret` are mixed in, so the copy must include them, but a
  copy of the whole profile does. Where the computer is shared or may be copied, use the every-open window.
- **Live delivery**: `watch`, `read --follow` and `interactive` hold the live connection (`wss://chat.<realm>/api/live`,
  a WebSocket client in the standard library, `hearth_chat_cli/live.py`) as a wake-up only and have `hearth-chat` fetch
  from its saved cursor. The web client's rule: the server sends a frame at least every 25 s; **no frame for 60 s** and
  the socket is closed and opened again at once (the back-off reset), so a half-open connection is not waited out; a
  failed connect backs off 1, 2, 4 ... 60 s with jitter (reset by one that works) while long polls (`chat-wait`) carry
  the messages; TCP keepalive is on; a resume (SIGCONT, after Ctrl-Z/fg or a laptop's sleep) reconnects at once.
  `interactive`'s status line says `live`, `reconnecting` or `polling`; `watch` and `read --follow` say the change on
  standard error (not with `-j`).

**`interactive`**: curses, works over ssh, no mouse: the conversations left (unread counts, `R` for a request), the
thread right, the composer below, a status line (realm, account, live/polling/locked, alpha). Enter sends (or runs a
`/command`: `/new ADDRESS...`, `/add`, `/accept`, `/decline`, `/block`, `/members`, `/verify`, `/leave`, `/name`,
`/help`, `/quit`), Up/Down or Ctrl-P/Ctrl-N another conversation, PgUp/PgDn the history, Tab between list and composer,
Ctrl-L locks now (the screen is cleared and the process drops what it held; Enter unlocks), Ctrl-Q quits. Resizes
redraw. (The plan named Textual; curses was chosen for no dependency at all.)

**Packages and releases.** `python3-hearth-chat` is built with hearthd and hearth-cli (`debian/control`, its files in
`debian/python3-hearth-chat.install`). `hearth-chat` is built by hearth-chat-core's CI (the private repository): the
`build`/`compare` jobs build it twice with the pinned toolchain and compare the hashes, the `deb` job packs
`hearth-chat_<ver>_amd64.deb` (`packaging/deb/build-deb.sh`: reproducible, lintian-clean, the program in
`/usr/libexec/hearth-chat/` and its man page) and, on a tag `hearth-chat-v<ver>`, attaches it and its SHA256SUMS to that GitHub
release. The hearth release script then runs `contrib/chat/fetch-hearth-chat-deb.sh`: the release downloaded by tag, its sha256 checked
against the release's SHA256SUMS **and** the value pinned in `contrib/chat/hearth-chat.pin`, the .deb left beside
hearthd's for `reprepro includedeb`; `contrib/chat/release-step.sh` is the whole step for the release script (the
fetch and both checks, lintian, `reprepro includedeb` unless the repository holds that version already). arm64 is not
built yet (a second runner when a node needs it; until then python3-hearth-chat, `Architecture: all`, cannot be
installed on arm64).

The sandbox proof: `contrib/chat/m1-cli-proof.sh` (two real `hearth-chat`s through hearth-cli against the relay, every
command above, `interactive` through a pty, the canary technique of the M1 proof). Both clients against one relay:
`contrib/chat-web/tests/e2e/combined.mjs` (a web account in headless Firefox on the operator's box, two terminal
accounts on the sandbox through `contrib/chat/m1-combined-proof.sh` with the packaged `hearth-chat`): requests both
ways, messages both ways, a group of three, a leave and a re-add, the lock on both sides, the live connection through
nginx on both sides, the canary in no server-side place, device file or browser store.

## Strict setup: four words (chat release 1, 0.147.0)

**What a person sees.** Chat makes the key; the person never invents one.

1. **Your chat key.** "These four words are the only key to your chats. Hearth cannot reset them." The four words come from
   the core's generator (never from the page's own code), shown large with Show / Hide, and three things to do: **Save to
   password manager**, **Print recovery sheet**, **I saved them**. Hearth keeps the words nowhere: not in Hearth Notes,
   not on the server, not in a backup.
2. **Type them once** ("To make sure you have them."). The core normalises what was typed (any case, spaces, commas or
   hyphens between the words, or the text a scanned sheet gives) and it must be the same four words.
3. **Chat is ready.**

*More options* on the first screen: the name of this browser, how often chat asks for the words (every time it is opened,
once a day, once a week: unchanged), erasing after wrong tries, and **10 animals from the grid instead of words** (exactly
ten; the grid is shuffled and hidden while the page is in the background). There is no PIN and no free-form passphrase.

**Save to password manager (web).** A browser has no "save this secret" call of its own. The page holds a visually hidden
form (a username field holding the account's address, a password field holding the four words, autocomplete
`new-password`), fills it when the button is pressed and submits it without leaving the page, which is what Firefox,
Chrome and Safari password managers offer to save; where the page has the Credential Management API (Chromium) it also
stores a `PasswordCredential`. Whether the browser's offer appears is the browser's choice (a manager may want the page
to navigate, or be off): the page says so and leaves **Print recovery sheet** beside it. On the unlock screen a hidden
username field lets the manager fill the words back in.

**Print recovery sheet.** The title "Hearth chat recovery sheet", "Made on <date> for <address>", the four words large,
the same words as a QR code (the text `hearth-words:v1:word-word-word-word`), and "Keep it somewhere safe. Anyone with
this sheet and your Hearth password can read your chats." The content comes from the core's `recovery_sheet`; the page
lays it out in a print-only element (the print style sheet hides everything else) and removes it after printing.

**Lost the words.** "Without your four words or another device, your old chats cannot be read. You can start again."
with the button **Start again** (web: on the lock screen, erases chat on this browser and sets up as new;
`hearth-cli chat start-again`). **A new device** uses the four words for now (type them, or the recovery sheet's text);
approval by scanning a QR code from an old device comes with the next release.

**The terminal.** `hearth-cli chat setup` runs `hearth-chat setup`, which generates and shows the four words and asks for
them back. If the realm answers `409 chat_reset_required` to any command, hearth-cli erases the chats on the terminal
(`hearth-chat wipe-local`) and says "Chat has been reset. Set it up again. Run: hearth-cli chat setup". A `setup`
refused as "out of date" means the installed `hearth-chat` does not send `setup_epoch` yet: it is not wiped, update the
package.

**The reset in the web client.** The page records the realm's `reset_epoch` in IndexedDB next to the store (readable while
the store is locked), sends it as `setup_epoch` when it registers a new device, and on any answer with a greater
`reset_epoch`, a 409 `chat_reset_required`, or a 404 for its own identity it runs the core's `wipe_local_chat_store`, clears
what the core cannot (the device key and the epoch record) and shows "Chat has been reset. Set it up again." with
**Set up chat**. A store made before this release has no epoch recorded and is treated the same way at once. The lock
timing's cached unlock keeps its session secret in `sessionStorage` only (core 0.1.2): a reload inside the window resumes,
a closed browser never does.

## The reset at upgrade (0.147.0, schema chat/004)

**What happens, in order, when a realm upgrades to 0.147.0** -- so the people in the alpha can be told first ("your chats
will disappear; set chat up again"):

1. The migration `schema/chat/004_alpha_reset.sql` runs once, under the chat module's advisory lock, at the first
   `hearth apply` on any node of the realm (the upgrade does it). Nothing needs to be switched on.
2. It **removes every account's chat setup**: the published identity keys and signed device lists (`chat.identities`), every
   device with its key packages, cursors and push tokens (`chat.devices`), every conversation with its posts, Welcomes,
   attachment rows and membership (`chat.groups`, `chat.messages`, `chat.welcomes`, `chat.group_members`,
   `chat.member_spans`, `chat.group_accounts`, `chat.attachments`), the link boxes (`chat.links`), the "chatted with"
   ledger (`chat.known` rows of source `chatted`), and the counters (`chat.rate`, `chat.claims`).
3. It **keeps** a person's own choices (`chat.settings`, `chat.blocks`, the contacts list, `chat.known` rows of source
   `contact`), the abuse reports (`chat.reports`), the chat feature's configuration and secrets, and everything outside the
   chat schema: mail, drive, calendar, contacts and the rest are not touched. Attachment files stored through the drive
   daemon are removed by the minute's clean-up as their rows are gone.
4. It records **reset epoch 1** with the time and the counts (`chat.reset_epochs`: accounts, devices, conversations). A later
   reset would be epoch 2, and so on. `sudo hearth chat reset-status [--json]` shows it (read-only).
5. Every device that opens chat after that finds its setup gone (below), wipes its local chat store and shows one screen,
   "Chat has been reset. Set it up again." with the button "Set up chat". Old messages are gone for good; nothing of the old
   chat is kept on the server or migrated.

**The rule for clients.** `reset_epoch` (an integer, 1 or more) is in the answers of `chat-devices` (`GET /api/devices`),
`chat-device-add`, `chat-keypackages-count`, `chat-changes`, `chat-wait`, `chat-identity` (also in its 404) and
`chat-identity-set`. A device records the epoch it set up under. It must wipe its local chat store and show the reset
screen when (a) the server's `reset_epoch` is greater than the recorded one, or (b) the server has no identity for the
account the device believes is set up (`chat-identity` of its own address answers 404), or (c) any call answers **HTTP 409
with `"code": "chat_reset_required"`** (the realm does not know the device's id at all). After the wipe it sets chat up as
new: read `reset_epoch` from `GET /api/devices`, register with `setup_epoch` set to it, publish the identity, record the
epoch.

**Old clients.** `POST /api/devices` without `setup_epoch`, or with one that is not the realm's current `reset_epoch`, is
refused **409** `{"error": "...", "code": "chat_reset_required", "reset_epoch": N}`: an old client cannot register a device
over the wiped state. Its old device id is unknown to the realm, so every other call answers the same 409 (a device id that
belongs to another account is still the plain 403). The refusal uses the words "This version of chat is out of date:
update the app, then set chat up again." for a missing or wrong `setup_epoch` and "Chat has been reset. Set it up again."
for an unknown device. Nothing of the old state is recreated: the identity can only be published by a registered device.


**Reset epoch 2 (0.148.0, schema chat/005).** Release 1's stores are locked with the four words; from the Vault model on, a
device keeps its chat store under its own device key and the words belong to the Vault (`docs/vault.md`). The two cannot be
told apart, so `schema/chat/005_reset_epoch_2.sql` does exactly what 004 did (the same tables, the same things kept) and
records epoch 2; `reset_epoch` in the answers is then 2, a client that set up under epoch 1 is refused `409
chat_reset_required`, and `hearth chat reset-status` shows epoch 2. It runs at the first `hearth apply` after the upgrade:
upgrade the realm only when the clients that set up under epoch 2 are out.

## Setting chat up again (core 0.1.1)

A person who loses every device that holds their chat identity -- a cleared browser, "Forget chat on this browser",
a reinstalled phone, a new terminal without the old one's files -- sets chat up again and gets a **new identity** (a
new key, a signed device list naming only the new device). The relay still holds the account's old devices and would
hand out their key packages. hearth-chat-core 0.1.1 settles it (its docs/format-v1.md section 8.5):

- **The new device cleans up after itself.** Right after publishing the new identity every client runs the same four
  steps: register the device (`chat-device-add`), publish the identity (`chat-identity-set`), ask the relay for the
  account's devices (`GET /chat/devices`), pass that answer to the core's `stale_own_devices`, and remove each device
  it names (`DELETE /chat/devices/{id}`). The web client does it on first use and after "Forget chat on this browser"
  (it is retried at the next unlock when the realm cannot be reached; the page says how many old devices went);
  `hearth-cli chat setup` (without `--join`) does it and prints one `removed device` line each; the phone apps call
  `staleOwnDevices` the same way. An old device then gets 403 from the relay and the web page says it is no longer a
  chat device.
- **Until then, others skip the old devices.** A new chat or an add leaves out every claimed device its account's
  signed list does not name -- never an error -- and says so in one line: "*<address> has an old device that was left
  out*" (a system line in the web thread, a `skipped` line in hearth-cli). Only a person with **no** listed device at
  all is refused: "*<address> has not set chat up again on any current device*" (exit 4 in hearth-cli). A listed
  device with another key is still refused: that is an attack, not an old device.
- **In existing conversations the old devices are shown apart.** People who chatted with the person first see their
  safety number change and accept it. The member list then shows the person's current devices only (the core's
  member view: `members`, beside `all_members` and `stale_devices` in the web client's conversation answer); the old
  devices appear as "old devices" -- a banner and a section in "About this conversation" with **Remove old devices**
  on the web, `stale-device` lines in `hearth-cli chat members` and a `stale_devices` count in `chat ls`. Removing them
  is one commit any member may post (`hearth-cli chat remove-stale <conversation>`, the core's `remove_stale`); then
  add the person again (`chat add`) so their new device is in the conversation from now on.

The relay needs nothing new for this: `GET /chat/devices` answers `{"devices": [...]}` with revoked devices kept
(`revoked_at`), and the core leaves those out. The commit and create bodies may carry `skipped_devices`
(informative); the relay ignores keys it does not know.

**Replacing the identity key needs more than the token** (the mobile review's finding 9: with a stolen bearer token
alone, `chat-identity-set` could take an account's chat over -- every peer sees a safety-number change and, once they
accept it, talks to the attacker's device). The relay now tells three cases apart at `PUT /chat/identity`:

| The account | The first identity | A new list under the SAME key (a device approved or removed) | A NEW key (set up again) |
|---|---|---|---|
| without a second factor | free | free | once an hour (`identity_replacements_per_hour`, 429 past it); the owner is mailed a security notice at once with the Lock link (kind `chat_identity_changed`) and the account's other devices get a `security` notification (`event: chat_identity_changed`) |
| with a second factor | free | free | a fresh **`code`** in the body: six digits from the authenticator app, a code mailed for this session, or a recovery code (`Hearth::Identity::StepUp`, purpose `chat.identity-replace`). Without one, or a wrong one: **403** `{"error": "...", "reason": "missing|wrong|reused|expired", "needs": "code"}`; too many wrong codes: 429 with `retry_after`. The owner is mailed the notice too (it says the code confirmed it). |

**What the apps must do:** on a 403 with `needs: "code"` from `chat-identity-set`, ask the person for a code and send
the **same body again with `code`** (a string). Nothing else changes: the fields are additive, the first publication
and every same-key list stay as they were. The web client does this on the setup screen (the code box appears when the
relay asks); hearth-cli's `chat setup` (the core's `hearth-chat`) does not yet -- on an account with a second factor it
reports the relay's 403 words, and the person sets chat up again on the web until the core takes `--code`. Everything
is audited without the bytes: `chat.identity.set` with `key_changed`, `first` and, when a code confirmed it,
`confirmed: totp|mail|recovery`.

## Configuration

```yaml
features:
  chat:
    enabled: true
    listen: http://127.0.0.1:8089   # where the daemon listens (loopback; nginx proxies to it)
    preview: false                  # true: the relay answers (stage M0 of the chat plan: sandboxes only)
    epoch_lag: 5                    # how many epochs back a message may be made and still be accepted
    max_body_kb: 1024               # the largest commit or Welcome the relay stores
    max_message_kb: 256             # the largest application message (never more than max_body_kb)
    max_undelivered_mb: 64          # bytes of one account's posts kept for devices that have not fetched them; past it 429 (0 = none)
    balance: hash                   # how the edges share chat.<bd> over the chat nodes (default hash)
    retention_days: 30              # a post not every device has acked is deleted after this many days
    attachment_days: 45             # an attachment (stage M3) after this many
    max_members: 50                 # people in one conversation
    limits:                         # per account; 0 = none
      conversations_per_day: 50
      messages_per_minute: 120
      lookups_per_hour: 200         # lookups, chat-identity reads, and every address of a key package claim
      reports_per_day: 20
      claims_per_person_hour: 6     # key package claims of one person's by one account
      claims_per_person_day: 20
      identity_replacements_per_hour: 1   # a new identity KEY by an account without a second factor
    max_connections: 2000           # long polls + WebSockets one chat daemon holds
    max_connections_per_account: 30
    wake_fallback_seconds: 5        # how often a waiter is looked for besides NOTIFY (every second while LISTEN is down)
    notify: true                    # the content-free `chat` notification on a post
    web_dir: /usr/share/hearth/chat-web   # the web client's files and their manifest
    max_schema_mb: 2048             # the doctor notes a chat schema past 70 % of this and calls one past 90 % a problem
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
| `chat-changes` | GET `/chat/changes?since=&limit=` | **check for new messages** (100 items and 4 MiB a page at most) |
| `chat-wait` | GET `/chat/wait?since=&timeout=25` | the same, held open |
| `chat-ack` | POST `/chat/ack` | `{cursor}` |
| `chat-identity-set` | PUT `/chat/identity` | `{identity_key (32 bytes), device_list (1..65536 bytes)}`, both base64: shapes only, never parsed; audited without the bytes. A NEW key over an old one: `code` when the account has a second factor (403 `needs: code` without), once an hour and a notice to the owner without one ("Setting chat up again") |
| `chat-identity` | GET `/chat/identity/{address}` | `{address, identity_key, device_list, updated_at}`; 404 alike for no identity, no account, a blocker, a suspended/archived/locked account; counts as a lookup |
| `chat-proposal` | POST `/chat/conversations/{id}/proposals` | `{epoch, body}` (in M1 a leave): members only (403), the current epoch only (409 with the epoch) |
| `chat-settings` | GET `/chat/settings` | who may start a chat with me, message requests, blocked, contacts |
| `chat-settings-set` | PUT `/chat/settings` | `{who_may_start, message_requests, block, unblock, contacts_add, contacts_remove}` |
| `chat-lookup` | GET `/chat/lookup?address=` | `{address, exists, accepts, has_identity, available}`; `exists` = an account WITH a chat identity; a blocker (or a suspended, archived, locked account, or one that never set chat up) answers as an unknown address |
| `chat-requests` | GET `/chat/requests` | the conversations waiting in my Requests |
| `chat-request-accept` / `-decline` / `-block` | POST `/chat/requests/{id}/accept|decline|block` | answer one |
| `chat-report` | POST `/chat/reports` | `{group_id, reported_device, reason, comment, proof}` |
| `chat-web-version` | GET `/chat/app/version` | the web client's files and their sha256 |
| `admin-chat-status` | GET `/admin/chat` | counts only (admin token) |
| `admin-chat-reports` | GET `/admin/chat/reports?state=&limit=` | the abuse reports (admin token; audited) |
| `admin-chat-report` | PATCH `/admin/chat/reports/{id}` | `{state: resolved|dismissed|open}` (admin token; audited) |

The settings, the lookup and the requests are the account's (no `X-Hearth-Device`); the report acts as a device. The
administrator's three are answered by the API daemon from the realm's database (no relay; 503 where the database has no
chat schema). Answer fields added at M1 (additive: no M0 field changed): `state` and `added_by` on a conversation,
`request` and `sender_device` on a Welcome item, `refused` beside `missing` in a key package claim, items of `kind:
proposal` in `chat-changes`. Added by the hardening after the review (additive too): `needs` and `reason` on a 403 of
`chat-identity-set`, the body field `code` it takes, `retry_after` on the new 429s (the storage quota, the claim caps,
the identity replacement); `exists` in `chat-lookup` now means an account with a chat identity (a boolean as before);
`limit` of `chat-changes` is read as 100 at most. `hearth-cli admin chat reports` prints every text field with control
characters replaced (a reporter's `comment` reaches an administrator's terminal), and `hearth_chat_cli` reads
`HEARTH_CHAT_EXTRA_ARGS` only under `HEARTH_CHAT_TEST=1`.

**Not MCP tools, no AI path:** a server-side caller holds no keys, so there is nothing for it to read;
a script chats only through the core (hearth-cli's `chat` commands from stage M1, the core's test client today). The
same family answers at `chat.<base_domain>/api/...` (without `/chat` in the path) for a page or an app on the realm's
cookie or bearer token. Still to come (the plan's API table): attachments, device linking, push. The administrator's chat abilities are no MCP tools either.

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
hearth chat prune [--json]      the clean-up now (the minute's job does it)
hearth chat reset-status [--json]  the reset epoch and what was dumped (read-only; "The reset at upgrade")
```

No verb shows anything of a conversation: there is nothing readable to show.

## Metrics

The daemon's own counters (`Hearth::App::Metrics`) at `/_hearth/metrics/chat/` on the node's default server, for the
metrics node, as every Hearth daemon's (`docs/metrics-exposed.md`); the chat's own `hearth_chat_*` are listed under
"The minute's housekeeping, the doctor, the metrics".

## The no-plaintext proof (stage M1)

`contrib/chat/m1-proof.sh` on a sandbox: throwaway accounts, real MLS traffic from the core's test client through the API,
a canary string in every message, then a search for it (and its base64 at each alignment) in the chat schema's dump, the
whole database's dump, the database's WAL files, every journal, nginx's logs, all of `/var/log`, a dump of the chat schema
as a backup would take it, and a loopback capture of the plain-HTTP hops behind nginx (8087 api, 8089 chat, 8081 login,
and the database's port): **0 hits**, and the canary present on the clients (the check is not vacuous). The daemons log a
call's method, path and status at most -- never a body, at any level (`t/95-chat-m1-api.t` runs the daemons at debug).
