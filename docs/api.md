# api -- the public API at api.<base_domain>

`hearth enable api` (needs `identity` and `web` enabled on the node) runs Hearth's public API,
`hearth-api.service`, a small Mojolicious daemon (user `hearth-api`, group `hearth`, `127.0.0.1:8087`)
fronted by the web feature at `api.<base_domain>`. It is **the one address anything that is not a
browser page talks to**: a script, a phone app, a laptop's or a phone's Claude, another system. It signs
in and holds a token; reads and changes the account's own things; and, for an administrator, the
accounts, the roles, the limits, the fleet's state and the buttons of the admin page. Everything is
versioned under `/api/v1`, every answer is JSON, every error is `{"error": "plain words"}` with the
status that says what went wrong (the unknown path too: `404 {"error": "no such ability"}`), and
every ability is documented **on the same address** with a ready-to-run example -- behind the same
token, and for the asker alone: the reference is a per-login thing, nothing of it is public.

Browser apps never carry a token (they ride the login's cookie as before); everything else holds a
token in a file of its own, mode 0600. **One token everywhere:** an API token -- a sign-in token, a personal
token, the admin token -- is good at every app of the realm too, not only here: `Authorization: Bearer <token>`
opens `drive.<bd>/api/list`, `notes.<bd>/api/notes` or `search.<bd>/api/search` as the account, through nginx's
`auth_request` to the login and the app's own check (`Hearth::App::current` tries a bearer as a session id first,
then as an API token). So a script downloads a file from the drive with its personal token and no session, and
the relay below reaches the apps through their own sites like any client. A `read` token may only read there as
well: anything but a GET or HEAD answers `403 {"error": "this token may only read"}`. The administrator's abilities take one token only, the **one-hour
admin token** an administrator gets by proving a second factor (below, "Tokens"). The daemon reads and writes the identity store in-process --
accounts, sessions, tokens, aliases, blocks, audit: the same `Hearth::Identity::Store` the login and
the account page use -- so it needs `identity` here but not `login`: sessions and tokens live in the
database, and any node with identity can answer.

```
features:
  api:
    enabled: true
    listen: http://127.0.0.1:8087   # where the daemon listens (loopback; nginx proxies to it)
    token_seconds: 86400            # how long a sign-in token lives (a day); the refresh token lives as long as the session
    apt_source: "deb [signed-by=/etc/apt/keyrings/<name>.asc] https://<where>/apt unstable main"
                                    # the realm's apt line hearth-cli installs from (the account page, getting-started);
                                    # unset: the line this node installed hearthd from, read from its apt sources
    apt_key_url: https://<where>/apt/<name>.asc   # where the key that line names is published: the install block downloads it
    mail_host: 198.51.100.141       # the mail server the mail abilities open as the person (IMAP 993, submission 587) -- the mail
                                    # pool's vip. Unset, the API finds it by itself: features.search.mail_host, else
                                    # features.webmail.mail_host, else the mail feature's vip (or the loopback) when mail runs on
                                    # this node, else the fleet overview's word ("Mail", below); with none the mail abilities answer 503
    mail_name: imap.example.com     # the name its certificate carries for IMAP (default imap.<base_domain> for an address, else the host name)
    smtp_name: smtp.example.com     # ... and for submission (default smtp.<base_domain> for an address)
    balance: hash                   # how the edges share api.<bd> over the API nodes (default round robin; docs/edge.md "Balance")
    relay_sticky: [drive]           # more features whose relayed calls stick to one node per client (chat and billing always do)
```

## Placement

The site `api.<base_domain>` comes from the module's `http_sites`, with no `auth_request`: the daemon
checks the token itself (nginx's login check is for pages). The dns feature derives its record from the
site, the edge pools the name over every node that has it, the realm's certificate bundle learns the name
at the next apply, as for every site. On a pool the API runs where identity and web already run: the
login nodes are the natural place (the estate's web trio, production's login trio), three members
behind the edge.

## Tokens

Only hashes are stored; a token is shown once; `Authorization: Bearer <token>` is the one place a
token is read -- no cookie, no `?token=`, no HTTP Basic (the sign-in itself is the one ability that
takes Basic, below; on every other a Basic header is the usual `401 not signed in`). Four kinds, all
in `identity.oauth_tokens` (migrations `identity/010` and `011`):

1. **Sign-in tokens.** `POST /api/v1/auth/login` `{email, password}` makes a session, like the sign-in
   page (the audit says `via: api`; the account page's sessions list shows it), and answers `{token,
   refresh_token, expires_in, account_id, email, roles}`. The standard form works too and is the one
   getting-started shows first: `Authorization: Basic base64(email:password)` with no body -- what
   `curl -sS -u you@example.com -X POST .../auth/login` sends after prompting for the password (no echo,
   nothing in the shell's history or in `ps`), and `curl -n` from a `~/.netrc` of mode 0600; when both are
   sent the header wins, a header that is not Basic base64(email:password) answers 400, and the throttle
   and the journal lines are the same (the password is never logged). Basic is base64, not secrecy: TLS
   protects it, as it protects the body. `token` is an access token of the built-in
   OAuth client `hearth-api` (registered by the feature on enable, like the search daemon's
   `hearth-search`), good for `features.api.token_seconds` (a day); `refresh_token` lives as long as
   the session. An unknown address and a wrong password answer the same 401; the login's throttle
   applies (ten failures in fifteen minutes from one client address, fifty for one account from every client --
   the realm's Sign-in security settings: `429` + `Retry-After` the window in seconds; a trusted device's `browser`
   token of that account goes past the account's count, never the client's),
   because the daemon counts failures through the same store functions.
   Each refusal is also one line in `hearth-api.service`'s journal, at warn level -- `sign-in failed for
   <address> from <client>`, `sign-in throttled for <address> from <client>` -- the latter only when this
   client's own failures reached the limit, else `sign-in refused for <address> from <client>: the account is
   throttled` -- and a call whose credential
   opens nothing writes `token refused from <client>` (none for a call that sent none): the badips feature's
   rules read them (`docs/badips.md`, "Where to run it"). The refused credential is also an audit row,
   `token.refused`, with the client's address and the first six characters of the credential's hash (never the
   credential), one row a minute per client, and a count on the daemon's `/metrics` ("Limits", below).
2. **Refresh with a grace window.** `POST /api/v1/auth/refresh` `{refresh_token}` spends the token
   and mints a new pair in one transaction. A refresh whose answer was lost (a dropped connection)
   may be repeated within five minutes and gets a working pair back, flagged `recovered: true`; a
   token revoked by a sign-out has no successor and stays dead. A refresh ends nothing else: the
   earlier sign-in token keeps working until its own day is up (both hang off one session). One
   sign-out ends the session, and with it every token hanging off it.
3. **Personal tokens.** `POST /api/v1/auth/tokens` `{name, scope, expires_days}` answers the token
   once; they have no session (a script or an AI client keeps working after the person signs out),
   `last_used_at` is touched at most once a minute, and the account page lists them with a Revoke
   button -- what a person sees when they wonder what still has their account. `hearth api tokens
   <email>` lists them from the terminal; `hearth api tokens revoke <email> <id>` ends one. Scope `read`
   or `write`: there is no personal token for the admin abilities (`scope: admin` answers 400 "admin
   abilities run on a one-hour admin token from /auth/admin-token, never on a personal token"; the ones made
   before `identity/011` were revoked by that migration, and the account page says so).
4. **The admin token: the step-up.** `POST /api/v1/auth/admin-token` with a **sign-in token** of an account
   holding the admin role and `{"code": "123456"}` -- the six digits the account's authenticator app shows
   (`docs/login.md`, "The second factor") -- or `{"recovery_code": "..."}` answers `{"token", "expires_in": 3600,
   "expires_at", "scope": "admin"}`: a token of kind `admin`, bound to the same session, good for the realm's
   second-factor lifetime (an hour unless an administrator changed it: `second-factor-lifetime`, the admin page's
   Settings; `expires_in` says), no refresh (step up again). It is the one token every admin ability takes; `GET /auth/introspect` says `"kind":
   "admin"` and when the hour is up. Without an enrolled app the answer is `403 {"error": "an administrator
   needs a second factor: enrol one on the account page (or POST /auth/second-factor/totp)", "how":
   "/auth/second-factor"}`; a wrong code `401 {"error": "that code is not right"}`, and after five wrong codes in
   ten minutes the account answers 429 with `Retry-After: 600` until they age out. Every step-up is audited
   (`admin.step_up`). A realm that wants no second factor of its administrators sets `features.login.
   admin_second_factor: false`: the admin token is then minted on the sign-in token alone.

   The factor itself through the API: `GET /auth/second-factor` (`required`, `enrolled`: `totp` and/or `mail`,
   `mail_to`, `pending`, `recovery_codes_left`, `recovery_email` and `recovery_email_confirmed`, `challenge` -- a
   mailed code of this session on its way: `status`, `to`, `expires_in` -- and `trusted_browsers`), `POST
   /auth/second-factor/totp` (start enrolling: `secret`, `otpauth`, ten `recovery_codes`, shown once; 409 while a
   confirmed app is enrolled), `POST /auth/second-factor/totp/confirm` `{code}` (the app's first code; the factor
   counts from then), `DELETE /auth/second-factor/totp` (the admin token, or `{code}` / `{recovery_code}`).

   **The code by mail** (`docs/login.md`, "The code by mail"): `POST /auth/second-factor/mail` turns it on -- the
   recovery address must be set (`set-account`), confirmed (`POST /auth/recovery-address/confirm` mails the link;
   `set-account` with a new address mails it at once) and outside the realm's domains -- `DELETE
   /auth/second-factor/mail` turns it off (the admin token, or a code). `POST /auth/second-factor/mail/send` (202
   `{sent, to, expires_in}`) mails a ten-digit code and an approve link to the recovery address for the token's
   session: the code is then `code` on `admin-token`, `remove-totp`, `remove-mail-factor`, `new-recovery-codes` and
   `set-account` (a recovery address changes only with a current code once a factor is on); the mail's Approve button
   approves the session's challenge instead, and `admin-token` with an empty body then mints the token. `admin-token`
   takes `send: "mail"` itself (202) for the step-up. Three mails an hour per account; five tries per mailed code.
   `POST /auth/second-factor/recovery-codes` (the admin token, or a code) answers ten fresh codes once.

   **The sign-in asks.** With a factor of either kind on the account and no trusted device named, `POST
   /auth/login` answers `403 {"error": "needs a second factor", "how": "/auth/login/second-factor", "attempt":
   "...", "methods": ["totp", "mail"], "mail_to": "a***@example.net", "expires_in": 600}` instead of a token: no
   session exists yet. `POST /auth/login/second-factor` with the `attempt` and `code` (the app's six digits or a
   mailed code's ten), `recovery_code`, or `send: "mail"` (202; then the code, or poll with the attempt alone: 202
   `{"waiting": true}` until the mail's Approve button, then the token) answers what sign-in would have -- plus,
   with `trust: true`, a `browser_token` good for 30 days: sent as `browser` in the body of the next `POST
   /auth/login` it skips the factor (the sign-in itself keeps HTTP Basic for the password). `GET /auth/browsers`
   lists the trusted devices (`id`, `name` from the user agent, `client`, since, last seen, until; `current` when
   `?browser=` names this one), `DELETE /auth/browsers/:id` and `DELETE /auth/browsers` forget them. The admin
   step-up never skips the factor. A spent, refused or stale attempt answers 410.

   **The sign-in refuses.** An account that must have a second factor (an administrator on a realm that asks its
   administrators for one -- the default -- or one an operator marked with `hearth account 2fa require`) and has none
   yet gets its token while the grace runs (`features.login.second_factor_grace_days`, 7; `docs/login.md`, "The second
   factor"), with a word beside it: `"second_factor": {"required": true, "enrolled": [], "grace_ends_at": "...",
   "days_left": 6}` -- hearth-cli prints it as a note. Once the grace has run, `POST /auth/login` answers `403 {"error":
   "set up a second factor first", "how": "https://account.<base_domain>/#security", "grace_ended_at": "..."}` and mints
   nothing: the factor is set up on the account page, in a browser (the refusal is the audit row `login.refused`, not a
   failure, so the throttle does not count it). A token minted before keeps working until it expires. `GET
   /auth/second-factor` says `required_since` and, while nothing is enrolled, `grace_ends_at`; the admin's `list-accounts`
   and `show-account` rows carry `second_factor: {required, enrolled, grace_ends_at}`, and `grant-role` answers it too
   (the admin role marks the account, with the grace running from the grant).

**Scopes.** `read` < `write` < `admin`. A sign-in token is `write`, an administrator's too -- a day on a
password alone is not what should run the fleet -- and a refresh keeps it; a personal token is `read` or
`write`; only the admin token is `admin`. An ability says what it needs; the guard answers `403 {"error":
"this token may only read"}` when a read token writes, and for an admin ability `403 {"error": "needs the
admin role"}` to a plain account, else `403 {"error": "needs the one-hour admin token: POST /auth/admin-token
with a code from your authenticator app (or a recovery code), then send that token", "how":
"/auth/admin-token"}` to any token that is not the step-up's; `401 {"error": "not signed in"}` with
`WWW-Authenticate: Bearer` when there is no, an unknown or an expired token. A suspended or archived
account loses every token at once: the account's status is read on every call.

Every write is audited through the identity audit (`via: api`, and the name of a personal token), so
the Activity pages show API actions like any other.

## The abilities

`GET /api/v1` is the live index, behind the token like the reference (the catalogue too: 401 without
one) and listing what the token's account may use: `{"version": "v1", "hearthd": "...", "abilities": [{id,
title, method, path, who, scope, summary, params}]}`. hearth-cli reads it right after signing in and caches it.
 A placeholder in a path shows in braces, `/api/v1/blocks/{address}`,
in the index as on every page, whatever the route spells it (`:name`, or `#name` for a segment that may
hold a dot). `who` is `anyone`, `signed-in` or `admin`. `params` is the list a client needs to build the call,
`[{name, in: path|query|body, required, about}]` -- what hearth-cli (below) turns into arguments and options. Lists are envelopes,
`{"items": [...], "total": N}`, with `"next"` when there is more. `DELETE` deletes, `PATCH` changes
part of a thing, `PUT` sets a whole setting; `/admin/...` paths are the administrator's, never a
`?user=` overload on a self-service route. Timestamps are ISO 8601, UTC. The address is the subject
of every answer; the numeric account id appears in admin paths only.

Phase 1 (this release) is the door and the account, served from the identity store in-process:

| Area | What |
|---|---|
| auth | sign-in, refresh, sign-out, check-token (introspection), change-password, sessions list/end/end-others, personal tokens list/create/revoke, the connected apps list/revoke (the apps allowed in through OAuth 2.1, "Apps and AI clients" below), accept-invitation, the admin step-up (admin-token) and the second factor (second-factor, enrol-totp, confirm-totp, remove-totp); the lock's public doors (lock-by-link, unlock-send-code, unlock-with-code, unlock-request: `docs/login.md` "Locking an account") |
| account | the account (address, display name, roles, status, created, recovery address, its own `<local>.<base_domain>`, limits and usage for mail and drive, `space` ("Your space" below), `drive.webdav_url`, and `app` -- the phone app's connect link for this address with the store and source links, `docs/login.md` "The phone app"; absent when the realm turned the app off), set display name and recovery address, activity, lock-account (lock it yourself; an app's token may not) |
| invites and standing | the invites (left, whether open, every one sent; `left` is always a number -- 999 for an account an administrator made unlimited, with `unlimited: true` beside it, so a client that reads only `left` keeps working -- and `custom`/`default_quota` say whether an administrator set the account's own number; since identity 018 the count is per rolling window -- at most `limit` invites in any `window_days` days, 5 in 30 by default -- with `custom_window`, `default_window_days` and, when none is left, `next_free_in_days`/`next_free_at`, all added beside the older fields), send one, withdraw one, take one (for anyone: the link's token), the account's standing and score with its changes (`docs/invites.md`) |
| addresses and blocks | the account's own domain and every masked address seen (with its blocked state), the blocks, block and unblock an address, the footer switch (the block link and the reply line in incoming mail -- the reply identity itself is the realm's setting, `features.mail.reply_identity`, with no switch per account) |
| drive | the account's files, relayed to the drive app (below): list, tree, item, find, download, upload, mkdir, rename, move, trash (list, restore, destroy, empty), shares and grants, shared with me, zip |
| notes | the account's notes, relayed to the notes app: list, create, get, update, delete, restore, versions, notebooks, export |
| calendar | the account's calendars and events, relayed to the calendar app's JSON family ("Calendar", below): calendars list/create/rename/recolour/delete, the events of a range (one row per occurrence), one event or one occurrence of a series, add, change, move, delete, guests and reminders, invitations sent (by mail, iTIP) and received (from accounts of the realm), a guest's answer, the settings, the AI's suggestions |
| contacts | the account's address book, relayed to the contacts app's JSON family ("Contacts", below): the books, the paged list with its filters, one card (as JSON or as a .vcf), add, change, trash and restore, the trash emptied and one card deleted for good (`confirm=true`), the photo's bytes and setting or taking it off, labels, favorites, an import; Merge & fix -- the pairs that may be one person in tiers, a merge, a tier merged whole, not duplicates, the AI's merged card and the consent it needs |
| search | one search over everything the realm runs, relayed to the search app; every hit carries the handle its own ability takes; `ai=1` is Ask |
| chat | the end-to-end encrypted chat's relay, relayed to the chat app (`docs/chat.md`; answers only where `features.chat.preview` is on): devices, the key package directory, conversations, commits (409 on a stale epoch), send, changes, wait (a long poll woken by NOTIFY), ack -- every body base64 ciphertext the server cannot read; `X-Hearth-Device` names the calling device; since M1 the account's settings (who may start a chat, blocks), the exact-address lookup, message requests, abuse reports, the web client's file list, and the administrator's counts and reports; **no MCP tool and no AI path** for any of them |
| mail | the mailbox as the person over IMAP and submission ("Mail", below): the folders, the messages of a folder (headers; the server's search), one message with its text and attachments, an attachment's bytes, send, move, flags, delete to the Trash, the mailbox's use; the person's identities as the webmail keeps them (list, show, add, change -- name, reply-to, Bcc, signature, the default -- remove) |
| AI approvals | every use of the realm's AI that needs the person's agreement -- search's Ask, the calendar's AI, events proposed from incoming mail, Merge & fix's AI -- with its notice and whether the person agreed; agree (by the notice's sha) and withdraw each ("AI approvals", below) |
| billing | the account's plan (subscriptions, entitlements, the prices on sale), its invoices, a Checkout link to buy (`billing-checkout`: a link the person confirms in a browser, never a charge); the administrator's Stripe customers ("Billing", below; `docs/billing.md`) |
| admin | accounts (search, show, invite, status, password or reset link, roles, limits, delete with the address typed, standing -- Limit, Ban, Reinstate -- and its history, its invite numbers (`set-invite-allowance`: `{left: N}` invites per window, 0 = unlimited, `{days: D}` its own window, or `{default: true}`) and the realm's (`invite-settings`, `set-invite-settings`: `{limit: N, days: D}`), mail out while limited (`send-limit-settings`, `set-send-limit-settings`: `{per_day: N}`; an account's own `send-limit`, `set-send-limit`: `{per_day: N}`, `{unlimited: true}`, `{default: true}`)), the fleet (overview, node, problems, features, certificates, backups, mail, the hearthd versions), the requests (list, add, cancel: every button of the admin page), activity, the mail domains ("The mail domains", below), the OAuth clients -- the registered apps, and removing one ("Apps and AI clients", below) |

**Your space.** The `account` ability's answer carries `space`, what the account page's *Your space* block shows
(`docs/login.md`), ready for a phone to draw: for `mail` and `drive` each `used_bytes`, `used_mb`, `limit_mb` (the
limit that holds: the account's own, else the realm's default -- 100 GB unless `features.<f>.quota` says otherwise; `0`
with `unlimited: true` when there is none), `own_limit`, `percent` (one decimal under 10, whole above), `over`, the
count of `messages` or `files`, and `counted_at` (the mailbox is counted every ten minutes on the mail vip's holder,
the drive's use is summed live); the top-level `counted_at` is the older of the two. A used value, `percent` and
`counted_at` are `null` until the first count; a feature the realm does not run is absent. `API: in (account)` --
no ability of its own: the account answer is what an app reads at start anyway, and hearth-cli shows it with
`hearth-cli account show`.

```
"space": {"mail":  {"used_bytes": 2362232012, "used_mb": 2253, "limit_mb": 102400, "unlimited": false, "own_limit": false,
                    "percent": 2.2, "over": false, "messages": 4210, "counted_at": "2026-12-28T10:40:00Z"},
          "drive": {"used_bytes": 1288490188, "used_mb": 1229, "limit_mb": 1048576, "unlimited": false, "own_limit": true,
                    "percent": 0.1, "over": false, "files": 312, "counted_at": "2026-12-28T10:44:00Z"},
          "counted_at": "2026-12-28T10:40:00Z"}
```

Every feature is reviewed for the API; chat is `API: in (chat-devices, chat-device-add, chat-device-remove,
chat-keypackages-upload, chat-keypackages-count, chat-keypackages-claim, chat-conversations, chat-conversation,
chat-conversation-create, chat-commit, chat-send, chat-changes, chat-wait, chat-ack)` since stage M0 of the chat plan,
and since M1 `chat-settings, chat-settings-set, chat-lookup, chat-requests, chat-request-accept, chat-request-decline,
chat-request-block, chat-report, chat-web-version` with the administrator's `admin-chat-status, admin-chat-reports,
admin-chat-report` -- none of them MCP tools (a server-side caller holds no keys: there is nothing for it to read; the
reports carry what a member forwarded). The M1 abilities are generated hearth-cli commands (`hearth-cli chat settings|
lookup|requests|report|web-version`, `hearth-cli admin chat ...`); the messages' own commands come with the chat core's
Python binding, `python3-hearth-chat` (docs/chat.md "hearth-cli chat"). The live WebSocket is `chat.<bd>/api/live`
itself, not relayed.

Phase 2 brought the person's data through the one address: mail as the person over IMAP and submission with
XOAUTH2 ("Mail", below), the drive, notes and search relayed to their daemons with the token ("The relay",
below). Phase 3 added the calendar and the contacts the same way (each app grew a JSON family beside its pages,
"Calendar" and "Contacts" below) and the administrator's mail domains. Phase 4 is OAuth 2.1 for apps and AI
clients with a consent screen, the connected apps, and the MCP server at `api.<base_domain>/mcp` ("Apps and AI
clients", below).

## Apps and AI clients: OAuth 2.1, the connected apps, MCP at `api.<base_domain>/mcp`

An app, an AI client or a script that should act as a person **without their password** gets its token the way
the big providers' apps do: **OAuth 2.1 with the realm's login as the authorization server** and its sign-in page as
the consent screen. The login's side -- the metadata documents, the self-registration (RFC 7591) and its switch,
the authorization request with PKCE, the consent page, the token endpoint, the refresh rotation, the revocation,
the schema -- is `docs/login.md`, "Apps and AI clients"; the page a developer or a Claude reads is the reference's
`https://api.<bd>/apps-and-ai-clients.md` (behind the token like every page). What the API adds:

- **The protected-resource metadata** (RFC 9728): `GET https://api.<bd>/.well-known/oauth-protected-resource`
  (and `.../oauth-protected-resource/mcp` for the MCP server) says `{"resource": "https://api.<bd>",
  "authorization_servers": ["https://login.<bd>"], "scopes_supported": ["read", "write", "offline_access"],
  "bearer_methods_supported": ["header"]}` -- what an MCP client reads first; `/.well-known/oauth-authorization-server`
  and `/.well-known/openid-configuration` serve the login's own document here too, so a client that looks at the
  API host alone finds everything. The three are public, cached five minutes, with `Access-Control-Allow-Origin: *`
  (the one place the API sends a CORS header: a .well-known document is meant to be read from anywhere).
- **An app's token is an API token.** The access token the login mints is `identity.oauth_tokens` kind `app`
  under the app's client id, bound to no session, scope `read` or `write` as the person consented -- never
  `admin`: no app gets the administrator's abilities, those run on the one-hour admin token alone, which the
  step-up mints from a sign-in token only. `api_token_resolve` takes it like the other kinds (`GET /auth/introspect`
  says `"kind": "app"`, `"name"` the app's name), so **every ability and every app of the realm accept it**, the
  relay carries it, the MCP server runs on it, and the same scope rule holds (a `read` token answers `403 this
  token may only read` on a write). **What it may not do:** the account's own doors -- every `/auth/` ability but
  `introspect` (sessions, the password, personal tokens, the second factor, the connected apps themselves) and
  `set-account` (the recovery address), and what hands a leased domain away (`domains-remove`, `domains-give`,
  `domains-request-approve`, whether or not the account has a second factor) -- answer
  `403 {"error": "an app's token may not do this: ..."}`: an AI client
  must never change a password, mint a token that outlives its consent or move the recovery address (the sign-out
  ability is among them: the person disconnects the app, or the app revokes its token at the login). A write
  through an app's token is audited with `app: <its name>` beside `via: api`, so Activity says which app did it.
  The same holds on the login site: its account page and admin page refuse an app's token outright (403).
- **Connected apps.** `GET /auth/apps` (`list-apps`): what the account allowed -- `client_id`, `name`,
  `client_uri`, `scope`, `granted_at`, `last_used_at` (moved when a token of the app opens a door, once a minute),
  `tokens` (live ones); `DELETE /auth/apps/{client_id}` (`revoke-app`): the consent and every token and code of
  that app for the account go in one transaction, audited `app.revoked`; the app asks again the next time it wants
  in. The account page's "Connected apps" block is the same list with a Disconnect button (`docs/login.md`).
  `hearth-cli apps ls|revoke`. For the administrator: `GET /admin/oauth-clients` (`oauth-clients`: every registered
  app with its redirect URIs, who registered it, how many accounts allowed it, how many tokens live) and `DELETE
  /admin/oauth-clients/{client_id}` (`delete-oauth-client`: the app is gone with every consent and token, audited
  `app.removed`; a realm client -- Roundcube's, the API's own, the search daemon's -- answers 409);
  `hearth-cli admin oauth-clients|revoke-oauth-client`.
- **The second factor's lifetime.** `GET /admin/settings/second-factor-lifetime` (`second-factor-lifetime`) answers how
  long a step-up holds, in minutes (`minutes`, `default` 60, `min` 5, `max` 1440, `custom`, `updated_at`, `updated_by`);
  `PUT` the same path (`set-second-factor-lifetime`) with `{"minutes": 120}` or `{"default": true}` changes it for the
  step-ups after it -- the admin page's and the admin token's; the ones made before keep their expiry. The admin page's
  Settings is the same setting (`docs/login.md`, "The second factor").
- **The domain purchase guard.** `GET /admin/settings/domains-buy` (`domains-buy-settings`) answers the ceiling of one
  domain purchase (`max_usd`, dollars as a string, "0.00" = off), `per_day`, `on`, `from` per number (`realm` or
  `config`), `config` (the domains nodes' config file, from their facts), `custom`, `updated_at`, `updated_by`, `stored`;
  `PUT` the same path (`set-domains-buy-settings`) with `{"max_usd": "25", "per_day": 1}` (either alone; `"default"` puts
  one back to the config file's) and **`code`: a fresh second-factor code** (the app's six digits, a recovery code, or ten
  digits mailed for the session) on top of the admin token -- `Hearth::Identity::StepUp` for the purpose
  `domains.buy-settings` (docs/login.md "A fresh code for one action"): no code 400, no factor / a wrong code / a code
  used already / an expired mailed code 403, too many wrong codes 429, each with `reason` and the words -- audited
  `settings.changed` and `step_up.confirmed`. The node that buys reads these before its config file.
  `hearth-cli admin domains buy-settings show|set` (set asks for the code at the prompt, after its own step-up); on a
  node `sudo hearth domains buy-settings [--max-usd] [--per-day]` (root's, no code).
- **The registrar accounts** (docs/domains.md "Registrar accounts: caps and who may buy"; identity 027).
  `GET /admin/registrars/types` (`registrar-types`: what adding each driver takes, `secret_lines`, and its
  `capabilities`, read from the driver), `GET /admin/registrars` (`registrars`: every account from the domains nodes'
  facts -- type, nodes, the vip holder, the settings that are no secret, whether the key file is there, capabilities --
  with its `cap` (max_usd, days, unlimited, on, from, spent_usd, left_usd), `allow`, `deny`, `default`, `verified`; never
  a key), `GET /admin/registrars/{name}` (`registrar`, with its recent purchases). `POST /admin/registrars`
  (`registrar-add`: `{name, type, <the type's fields>, key[, secret]}` -> 202; queued as `domains.registrar-add` for the
  domains vip holder with the key SEALED under the realm's login secret; not an MCP tool: a registrar key never goes
  through an AI client), `POST /admin/registrars/{name}/verify` (`registrar-verify` -> 202) and
  `GET /admin/registrars/requests/{request_id}` (`registrar-request`: the node's words). With a fresh `code`
  (`Hearth::Identity::StepUp`, purpose `registrars.settings`): `PUT /admin/registrars/default` (`set-registrar-default`
  `{name|none}`), `PUT /admin/registrars/{name}/cap` (`set-registrar-cap` `{max_usd, days}`; 0 = no limit, default =
  $100 in any 7 days), `PUT /admin/registrars/{name}/allow` and `/deny` (`set-registrar-allow|deny` `{who}`: all, none,
  default, or addresses and ids; deny wins). `hearth-cli admin domains registrars ls|types|show|add|verify|status|default|
  cap|allow|deny` (`add` asks for the key at the prompt, never an argument). The domain purchase guard above now answers
  and sets the DEFAULT registrar's cap, its fields as they were.
- **Sign-in security.** `GET /admin/settings/security` (`security-settings`) answers the realm's sign-in security
  settings flat -- `client_failures`/`client_minutes` (10/15), `account_failures`/`account_minutes` (50/15),
  `reset_revokes_tokens|apps|browsers` (true), `revoke_all_default` (false), `weak_check` (true), `min_length` (10),
  `session_ids_hashed` (read-only) -- with `from` per setting (`realm`, `config`, `default`), `defaults`, `bounds`,
  `custom`, `updated_at`, `updated_by`, `stored`. `PUT` the same path (`set-security-settings`) with any of them (a value,
  or `"default"`/null) and **`code`: a fresh second-factor code** (purpose `settings.security`, the same answers as the
  purchase guard's above); values are checked before the code (400: out of bounds, an unknown name, the account's
  number below the client's, session_ids_hashed). Audited `settings.changed` per setting. `hearth-cli admin security
  show|set`; on a node `sudo hearth account security [--set <name>=<value>] [--default <name>]` (root's, no code).
  docs/login.md "Sign-in security settings" and "What a new password ends" (change-password's additive `revoke_all`
  and `revoked`, accept-invitation's and set-password's `revoked`).
- **Mail out while limited.** An account in good standing has no limit on mail out. `GET /admin/send-limit`
  (`send-limit-settings`) answers the realm's number of recipients a day for a LIMITED account (`per_day`, `default` 20,
  `min` 0, `max` 100000, `custom`, `updated_at`, `updated_by`, `editable`); `PUT` the same path
  (`set-send-limit-settings`) with `{"per_day": 50}` or `{"default": true}` changes it (0 = a limited account sends
  nothing out). `GET|POST /admin/accounts/{id}/send-limit` (`send-limit`, `set-send-limit`: `{"per_day": N}`,
  `{"unlimited": true}` = no limit even while limited, `{"default": true}`) read and set one account's own number. The
  admin page's Limits and the account view's block are the same settings (`docs/invites.md`, "Mail out while limited");
  `hearth-cli admin send-limit show|set`, `admin accounts send-limit|set-send-limit`.

**The MCP server** (`Hearth::API::MCP`, `POST https://api.<bd>/mcp`): a Model Context Protocol server over the
**Streamable HTTP** transport, part of the API daemon (no daemon of its own, no port, no session state, so the
three API nodes behind the edge answer alike and `Mcp-Session-Id` is never issued). JSON-RPC 2.0 messages are
POSTed with `Authorization: Bearer <token>`; every answer is plain JSON (`application/json`: one response, an array
for a 2025-03-26 batch, `202` and no body for notifications alone); `GET` answers 405 (no server-initiated
stream), `DELETE` 405 (nothing to end). Protocol versions `2025-06-18` and `2025-03-26` are spoken (another asked
for in `initialize` is answered with `2025-06-18`; an `MCP-Protocol-Version` header naming one we do not speak is
400). An `Origin` header from outside the realm is refused (403). **Without a token, or with a dead one, the
answer is `401` with `WWW-Authenticate: Bearer resource_metadata="https://api.<bd>/.well-known/oauth-protected-resource"`**
-- the one thing that makes an MCP client (Claude Code, Claude Desktop, claude.ai's connectors) read the
metadata, register itself with the login, open the browser for the sign-in and the consent, and come back with an
app's token. Any API token works as well: a personal token from `hearth-cli tokens create`, or the one-hour admin
token for the administrator's tools.

- `initialize`: the version, the capabilities (tools, resources, prompts), `serverInfo` `{name: "Hearth",
  version}` and **instructions** that say whose account this is, what the token may do and how many tools there
  are, how lists and errors read, and that the account's own doors are never tools.
- `tools/list`: **one tool per ability the token may use**, named by the ability's id (`calendar-events`,
  `notes-create`, `mail-list`, `contacts-list`, `search`, `block-address`): `Hearth::API::Abilities::visible` by
  the account's roles, then by the token -- a `read` token sees the abilities of scope `read` (the GETs), a `write`
  token the writes too, the admin abilities appear with the admin token alone (an administrator's plain sign-in
  token sees none); an ability for anyone (the sign-in) is no tool; **the `auth` group is never a tool** (sessions,
  the password, personal tokens, the second factor, the connected apps: the person's own); an ability that
  carries bytes in or out (`drive-download`, `drive-upload`, `drive-zip`, `mail-attachment`, `notes-export`,
  `contacts-import`, `contacts-vcard`, `contacts-export`: `mcp => 0` on its record) is left out -- the API itself carries those.
  The tool's `title` is the ability's, its `description` the summary, the description, the HTTP call it stands
  for and the notes; its `inputSchema` is made from the record's `params` (a path or query parameter and a body
  field alike as a property; the type from the example -- a number an `integer`, a list an `array`, else a
  `string`; `required` as the record says; a record with a raw `body` example takes one `body` object);
  `annotations` carry `readOnlyHint` (a GET), `destructiveHint` (a DELETE), `idempotentHint`.
- `tools/call`: **the ability itself, run in-process as the account** -- a request is built from the arguments
  (path placeholders filled and escaped, query parameters as a query string, body fields as a JSON body) with the
  caller's `Authorization` header and client address and dispatched through the daemon's own routes, so the same
  guards, the same handler, the same audit rows and the same words apply, with no HTTP hop; a streamed answer (a
  relay's) is gathered whole. A 2xx answer comes back as `content: [{type: "text", text: <the JSON>}]` and
  `structuredContent` (the object; a bare list as `{result: [...]}`); a 4xx or 5xx as `isError: true` with
  `"<status>: <the API's sentence>"` and the error object. A tool the token may not use is `-32602 Unknown tool`
  (with a word on why when the ability exists); a missing or unknown argument `-32602 Invalid params`. Sixty
  seconds a call. **Every call is audited** (`mcp.call`: the tool, the status, the milliseconds, `via: api`, the
  app) on top of what the ability itself records.
- `resources/list` and `resources/read`: the reference as the account may use it -- `hearth://api/llms.txt`,
  `hearth://api/getting-started.md`, `hearth://api/apps-and-ai-clients.md`, `hearth://api/reference.md` (the files
  `hearth api docs` wrote: the full set for an administrator, the user set for everyone else). `prompts/list` and
  `prompts/get getting-started`: the getting-started page as a first message. `ping`, `logging/setLevel`
  (accepted), `resources/templates/list` (none); anything else `-32601`.

To connect a Claude: `claude mcp add --transport http hearth https://api.<bd>/mcp` (Claude Code); in claude.ai or
Claude Desktop, Settings, Connectors, add the URL. The first call's 401 starts the flow; the person signs in on
`login.<bd>` and sees "Allow Claude?"; from then on the tools work as them, and "Connected apps" on the account
page shows the connection and disconnects it. `hearth mcp` (`docs/mcp.md`) is the other MCP server, the
operator's, over ssh on a node: its tools are the CLI's verbs, not the account's abilities; the two do not cross.

`GET /oauth/authorize` honours `prompt=login` and `max_age=0`: an existing browser session is not used silently; the person signs in again (`docs/login.md` "Apps and AI clients") before the code is issued.

## Drive, Notes, Calendar, Contacts, Search: the relay

The drive, notes, calendar, contacts and search abilities do nothing themselves: each is **relayed** (`Hearth::API::Relay`) to the
app's own route on a node that runs the feature, through the feature's own site -- `GET /api/v1/drive/list` is
`GET https://drive.<bd>/api/list` with the caller's `Authorization` header passed through unchanged (the token is
checked at every hop: nginx's `auth_request` to the login, then the app itself), `Accept: application/json` (the
apps answer JSON to it where a browser would get a page or a redirect), the body as it came (a multipart upload
keeps its parts and files; a JSON body becomes the form the app's route takes where that is what it reads), and
the client's address in `X-Forwarded-For`. The app's answer is the API's answer: its status, its headers (a
download's `Content-Type`, `Content-Disposition` and length), its body streamed through as it comes -- nothing of
a download or an upload is kept on the API node, and ten minutes are allowed for one (60 s otherwise). The
app's own words come back as they are: `404 {"error": "no such folder"}`, `409 {"error": "stale revision", ...}`;
the relay's own are `503 {"error": "no node runs drive in this realm"}` and `502 {"error": "drive is not
reachable: <why>"}`.

**Which node.** The fleet overview a master keeps in the realm's database (`docs/fleet.md`, "The fleet screen";
the file on a master when there is no row) says which nodes run the feature and answer; the API node itself comes
first when it runs the feature (its own nginx, on the loopback), the others take turns per feature -- except for the
features whose calls belong together per client, **chat and billing** (and any `features.api.relay_sticky: [<feature>]`
adds), where the order is fixed by the client: rendezvous hashing of a digest of the caller's bearer token (else its
address) with each node's address, highest first. One device's calls then reach one node while the pool stays the
same, a node that leaves moves only its own clients, and every API node picks the same node for the same client. A
node whose connection fails before anything was answered is passed over for the next (for a sticky client: the next
in its own order). The connection goes to the node's
own address while TLS carries the site's name (what `curl --resolve` does), never through DNS or the edges; the
realm's CA (`/etc/hearth/tls/ca.crt`, else `/etc/hearth/ca/ca.crt`) and the public CAs (`/etc/ssl/certs`) are
both trusted, as the fleet client trusts them. Every relayed request is one line in `hearth-api.service`'s
journal: `relay drive -> 198.51.100.7 GET /api/list 200 in 12 ms`.

**Drive** (`Hearth::API::Drive`; the app's routes in `docs/drive.md`): `GET /drive/list?path=|id=` (the files of one
folder), `GET /drive/tree?dir=|id=` (its sub-folders), `GET /drive/item?path=|id=` (a file's facts, from the index),
`GET /drive/find?q=` (names and facts anywhere in the folder, with the index's filters), `GET /drive/file?path=`
(the bytes; `curl -OJ` saves it under the drive's name), `POST /drive/upload` (`multipart/form-data`: `dir`, one
or more `file` parts, `tree=1` for filenames that carry paths -- the API takes 64 MB in one request), `POST
/drive/mkdir {dir, name}`, `POST /drive/rename {path, name}`, `POST /drive/move {paths, to}`, `DELETE
/drive/item?path=` (to the trash), `GET /drive/trash`, `POST /drive/trash/restore {name}`, `DELETE
/drive/trash/{name}`, `POST /drive/trash/empty`, `GET /drive/shares` (links and people), `POST /drive/shares
{path, expires_days}` (a public link), `DELETE /drive/shares/{token}`, `POST /drive/grants {path, email}` (share
with a person of the realm), `DELETE /drive/grants/{grant_id}`, `GET /drive/shared` (shared with me), `POST
/drive/zip {paths, dir}` (one zip, streamed). **A file over the request cap** goes up in parts (`docs/drive.md`, "Large
files"): `POST /drive/uploads {parent_id | path, name, size, sha256?}` (drive-upload-start: 201 with `upload_id`, `part_size`
-- 32 MB unless `features.drive.upload_part_mb` says otherwise -- `parts` and `expires`, a day on), `PUT
/drive/uploads/{upload_id}/{n}` with the raw bytes of part n (drive-upload-part: `Content-Type: application/octet-stream`,
`part_size` bytes each but the last; any order, a part twice is the same part; the answer lists `received` and `missing`,
so a client that lost its connection sends the missing ones and nothing else), `POST /drive/uploads/{upload_id}/finish`
(drive-upload-finish: the parts put together into the file, the size and the sha256 checked, the file's row answered as
`drive-list` shows one plus its `sha256`; 409 naming the missing parts, or when the bytes do not match the hash), `GET
/drive/uploads/{upload_id}` (drive-upload-status: the upload as start made it -- `name`, `size`, `part_size`, `parts`,
`sha256`, `expires` -- with `received` and `missing`, for a client that stopped midway and goes on; 404 once it is gone),
`DELETE /drive/uploads/{upload_id}` (drive-upload-cancel). The parts live under the account's `tmp/uploads/<upload_id>/` on the
drive node and go with the finish, the cancel, or after a day (the daemon's hourly sweep, `hearth drive purge`); the
relay streams a part's body through as it does an upload's. The drive app answers JSON on its form routes when asked for it
(`Accept: application/json`): `mkdir` and `rename` `{ok, path, notice}`, the trash actions, `GET /trash`,
`/shares` and `/shared` as lists, and a refusal as `{error}` with its status (409 for a name taken).

**Copy and move.** `drive-move` gives items a new parent (the same ids, blobs, links and grants); `drive-copy` makes new
ones -- new ids, a new blob per file (re-encrypted under its own key where the drive encrypts), no links, grants or
locks, a file's modified time kept. Both take `paths`/`ids` and the folder as `to` (a path) or `to_id`. A copy never
overwrites: a name taken in that folder (the item's own folder always) becomes `name (2).ext`, `(3)` ...; a move refuses
it unless `on_conflict=rename`. Both answer `items`, the new or moved rows as `drive-list` spells them with `renamed`
(and `source_id` for a copy); a copy's `ids` are the copies', `source_ids` the originals. A copy is weighed before it
starts: 507 over the quota, 413 over `features.drive.max_copy_mb`/`max_copy_items` (2048 MB, 10,000 items) -- nothing
is copied. `docs/drive.md` "Copy and move".

**A name already there on upload.** `drive-upload`, `drive-upload-start` and `drive-upload-finish` (and the page's
`POST /upload`, hearth-cli `drive put --on-conflict`) take `on_conflict`: `replace` (the default, the behaviour before
it: the file of that name takes the new bytes and keeps its id), `rename` (the new file takes the next free name,
`a (2).jpg`, `(3)` ..., the numbering `drive-copy` uses) or `fail` (409 with a sentence, nothing written). An
upload's `items` say each file's final `name` with `requested_name` and `renamed`; for an upload in parts the choice
is made at the finish (its own `on_conflict`, else the one start was given, else replace) and the finish answers
`name`, `requested_name`, `renamed` and `on_conflict`; `fail` at the finish keeps the parts, so the client finishes
again with another choice.

**Ids.** Every item the drive abilities answer carries `id`, `parent_id`, `is_dir`, `kind`, `size`, `modified` and
`created` (ISO 8601, UTC): the row's own id (`docs/drive.md` "The layout on disk"), which a rename or a move never
changes. A link is one row wherever it is answered (`drive-shares`, and the `links` of `drive-share`, `drive-grant`,
`drive-unshare`, `drive-revoke-grant`): `token`, `url`, `path`, `id`, `kind`, `expires_at` (ISO 8601 UTC, null for a
link that never expires), `expires` in words, `expired`, `downloads`, `since`, `created_at` -- so a client that makes a
link sees the ones the item had already, with their expiry, in the same answer; a grant likewise (`grant_id`, `address`,
`path`, `id`, `kind`, `since`, `created_at`). `drive-list`, `drive-tree`, `drive-item`, `drive-download`, `drive-rename`,
`drive-delete`, `drive-share` and `drive-grant` take `id` beside `path` (for `drive-list` and `drive-tree` the folder's;
`drive-upload` and `drive-mkdir` take it beside `dir`), `drive-move`, `drive-copy` and `drive-zip` `ids` beside
`paths` (and `drive-move` and `drive-copy` the folder as `to_id` beside `to`), `drive-restore` and `drive-destroy` `id` beside the trash name (two items of one name may sit in the
trash; a name the trash holds twice answers 409 and asks for the id); an id that is not one of
your live items answers 404, whoever's it is. `drive-trash` rows carry `deleted_at` and `deleted_from` (the folder's
id); `drive-shares` and `drive-shared` carry the item's id and its current path; the account answer carries
`drive.webdav_url`, where a device mounts the folder (the `webdav` feature's address). The drive's own page
addresses everything by these ids too (`docs/drive.md` "Addresses": `/d/<id>`, `/f/<id>`, a link's `/s/<token>/<id>`,
a grant's `/shared/<grant_id>/<id>`), so an id from the API is an address on the page and the other way round. In
hearth-cli: `drive ls --id 12`, `drive tree --id 12`, `drive show --id 57`, `drive get --id 57`, `drive rename --id 57
b.jpg`, `drive mv --ids 57 --ids 42 Albums`, `drive cp --ids 57 Albums`, `drive mv a.jpg Albums --on-conflict rename`, `drive zip --ids 57`, `drive share --id 12`, `drive grant --id 12 ann@example.com`,
`drive rm --id 57`, `drive restore --id 57`, `drive destroy - --id 57`, `drive put --id 12 a.jpg`, `drive mkdir --id 12 2027`;
`drive ls` prints the id first. `drive put` sends a file over 60 MB in parts by itself (`--chunked` makes every file go
that way), the progress on standard error; the upload-in-parts abilities are no commands of their own. An upload that
stopped midway (a part refused, the connection gone, Ctrl-C) goes on with `drive put --resume <upload_id> <file>`: the
id is on standard error when the upload starts and in the error when it stops, and the resume asks drive-upload-status,
checks the local file against the size and SHA-256 the upload was started with, sends only the missing parts and finishes.

**Notes** (`Hearth::API::Notes`; `docs/notes.md`): `GET /notes[?q=&notebook=&folder=&pinned=1&trash=1]`, `POST
/notes {title, body, format, notebook, folder, pinned}` (201), `GET /notes/export` (every note as one JSON
download), `GET /notes/{id}`, `PUT /notes/{id} {title, body, revision, ...}` (409 with the current note when the
revision is stale), `DELETE /notes/{id}` (to the trash), `POST /notes/{id}/restore`, `GET /notes/{id}/versions`,
`GET /notebooks` -- the app's `/api/notes` family as it is, the JSON bodies passed through. The stamps (`created_at`,
`updated_at`, a trashed note's `deleted_at`, a version's `saved_at`) are ISO 8601 UTC (`2026-12-20T10:00:00Z`), as every
other family's.

**Calendar** (`Hearth::API::Calendar`; the app's JSON family in `docs/calendar.md`, "The JSON routes"): the calendar
app does everything over CalDAV as the account, exactly as its pages do, so a phone, the page and a call never
disagree. `GET /calendar/calendars` (slug, name, colour; `timezone`), `POST /calendar/calendars {name}` (201), `GET
/calendar/events?from=&to=&calendar=` (every occurrence that touches the days from..to, both included -- today and
thirty days on by default, 400 days at most -- one row each: a series is expanded, every occurrence but its first
carries `recurrence_id`, the key the next three take to name that one occurrence; `changed` marks one a client changed
on its own), `POST /calendar/events {calendar, title, start, end, all_day, location, description, repeat}` (201; the
first calendar when none is named; an end left out is an hour or a day after the start; `repeat` daily, weekly,
monthly, yearly), `GET /calendar/events/{calendar}/{file}[?recurrence_id=]` (the event with every field, `repeat`
none|daily|weekly|monthly|yearly|custom and the raw `rrule`, the etag), `PATCH ...` (a key given is set, the rest
stays; a start alone moves the end with it; with `recurrence_id` the one occurrence changes -- a RECURRENCE-ID override
in the same file -- else the series; `etag` in the body refuses the change over someone else's with 409 and the stored
event in `current`), `DELETE ...[?recurrence_id=&etag=]` (the file, or an EXDATE on the master; `deleted` event,
series or occurrence), `GET/PUT /calendar/settings` (the realm's zone and week start -- the calendar keeps none per
account -- and the account's mail-links switches; the PUT sets `mail_links`; automatic proposals are agreed to on the
page), `GET /calendar/suggestions[?message_id=|?uid=&mailbox=]` (one message's suggestions alone when filtered),
`POST /calendar/suggestions/{token}/save|dismiss` (save takes `calendar`, a slug, for another calendar than the first; the AI's proposals from
incoming mail, for an account that turned them on; 404 on a realm whose calendar AI is off; each item carries the mail it
came from: `message_id` from the app (the Message-ID the mail-links milter recorded, null when none), and `mailbox` and
`uid` added by the API, which searches the person's INBOX, else the Archive folder, for that Message-ID over the same
IMAP session the mail abilities use -- null when the mail is in neither any more or the mailbox would not open: the list
never fails for it; save takes an optional body of `title`, `start`, `end`, `location`, `all_day`, `description` -- the
fields an app's "Edit calendar entry" changed, read as calendar-add reads them, a start alone moving the end -- and an
undated proposal needs `start`; any other key is refused with a sentence; saved either way, it leaves the pending list). **Calendars changed**:
`PATCH /calendar/calendars/{calendar} {name, color}` (calendar-change: what a phone's "Edit calendar" sets; the slug stays),
`DELETE /calendar/calendars/{calendar}?confirm=true` (calendar-remove: the calendar and every event in it, for good -- the
server keeps no trash -- never the account's only one, 409; the guests of its own invitations in it get a cancellation);
`POST /calendar/calendars` takes `color` too. **Moving an event**: `to_calendar` in the PATCH (the whole series; one occurrence
cannot move, 400). **Reminders and guests** (`docs/calendar.md`, "Guests and invitations"): every event row and answer carries
`alarms` (`[{minutes_before, action: display|email}]`, a VALARM each; one a client set at a fixed time or before the end comes as
`{minutes_before: null, trigger, related}` and goes back as it came), `organizer` (`{email, name}` or null), `attendees`
(`[{email, name, role: required|optional, rsvp_status: needs-action|accepted|declined|tentative}]`), `is_organizer`, and
`occurrence_key` (every occurrence of a series has it, the first one too: what `recurrence_id` takes to change or delete that one
occurrence, so an app need not make a key of its own). POST and PATCH take `alarms` (a list of minutes before the start, strings
like `"15 email"` or `"1d"`, or objects; `[]` removes them) and `attendees` (the whole list: addresses, `"Ann <ann@example.org>"`,
or objects; any valid address, inside the realm or out, 100 at most; an answer a guest gave is kept by address), and `notify`
(false: mail nobody). Saving an event with guests **mails the invitation** -- an iTIP REQUEST (RFC 5546) as iMIP (RFC 6047): plain
words, the calendar object inline (text/calendar; method=REQUEST) and as invite.ics -- from the account's own address through the
realm's submission port as the account, counted against its mail-out limit like any mail; a guest added later gets it then; a
change a guest would see (not a reminder, not an answer recorded) mails the others an update with the SEQUENCE raised; a guest taken
off the list and every guest of a deleted event (`DELETE ...?notify=false` sends nothing) get a CANCEL. The answer carries
`invitations: {sent, updated, cancelled, error}`; the event is saved whether or not the mail server took the mail. `POST
/calendar/events/{calendar}/{file}/invite {to?}` (calendar-invite-resend: again, to every guest or to the ones named), `POST
/calendar/events/{calendar}/{file}/attendee-status {email, status}` (calendar-set-attendee-status: the organizer records any guest's
answer, nobody mailed; a guest -- the event's organizer someone else, `email` an address of their own -- answers for themselves, and
the organizer is told: at once on their event when they are an account here, else by mail, an iTIP REPLY from that address;
`organizer_told` says which). **Invitations received** from accounts of the realm: `GET /calendar/invitations[?all=true]`
(calendar-invitations: `state` new | accepted | tentative | declined | cancelled, the event as sent, where it went in the account's
calendars) and `POST /calendar/invitations/{invitation_id}/answer {answer, calendar?}` (calendar-invitation-answer: yes or maybe
puts the event in a calendar of the account's with the answer on it and the organizer's reminders -- an account with no calendar
yet, a phone that never opened the calendar, gets its first one, "Calendar", made for the answer and named in `calendar_made` --
no takes it out; the organizer's event shows the answer at once). An answer that comes back **by mail** (Accept in Gmail, Outlook, Apple Mail) to an organizer of this realm is set on the
event within a minute or two by the reply runner (`hearth calendar invite-replies`). <!-- BEGIN calendar import -->
**Importing a calendar file** (`docs/calendar.md`, "Importing a calendar"): `POST /calendar/imports` (calendar-import: a
multipart part `file` -- an .ics, .ical or a .zip of them, Google's export -- with the fields `calendar` (a slug; left out, new
calendars named as in the file) and `replace` (true: an event there already, by UID, is replaced; off: skipped and counted), or
the file itself as the body with `?name=&calendar=&replace=`; a file of a few hundred components or fewer is imported now and
answers 200 with the counts, a bigger one 202 with its row queued for a calendar node's worker, within the minute; `mcp => 0`,
it carries bytes), `GET /calendar/imports[?limit=]` (calendar-imports: the account's own, newest first), `GET
/calendar/imports/{import_id}` (calendar-import-status: `state` queued | running with `progress {done, total}` | done with
`added`, `replaced`, `skipped`, `failed`, `events`, `calendars`, `errors` | failed with `error`). The same file twice adds nothing.
<!-- END calendar import --> **Times** are ISO 8601
with the offset of the realm's calendar zone (`2026-01-20T16:00:00+01:00`) and are taken the same way (an offset or
`Z` honoured, none meaning that zone); a whole-day event has dates with the end exclusive, as iCalendar has it (one
day on the 15th: start `2026-01-15`, end `2026-01-16`). An event is named by its calendar's slug and its file (how
CalDAV stores it), never by the uid alone.

**Contacts** (`Hearth::API::Contacts`; the app's JSON family in `docs/contacts.md`, "The JSON routes"): over CardDAV as
the account, as the page. `GET /contacts/books` (and the trash book), `GET /contacts?q=&label=&starred=1&limit=&offset=`
(the list the page shows, searched and filtered the same way, a hundred at a time, `next` the next offset; each row a
summary with the first email and phone on their own), `POST /contacts {given, family, prefix, additional, suffix | name,
nickname, org, title, birthday, note, emails, tels, urls, addresses, labels, starred}` (201; emails, tels and urls
are lists of plain values or of `{value, type, pref}`), `GET /contacts/{uid}` (every field the page knows; the photo's
type and size, not its bytes; `Accept: text/vcard` answers the card itself), `PATCH /contacts/{uid}` (a key given is
set, a list given replaces its list, the rest -- a phone's own fields too -- stays; `etag` in the body refuses the change
over a phone's with 409 and the stored card in `current`), `DELETE /contacts/{uid}` (to the Trash book), `GET
/contacts/trash`, `POST /contacts/{uid}/restore`, `GET /contacts/labels` (in use, with counts), `POST
/contacts/{uid}/labels {labels}`, `DELETE /contacts/{uid}/labels/{label}`, `POST|DELETE /contacts/{uid}/star` (the
Favorites: the category Starred, a group on a phone), `GET /contacts/{uid}/vcard` (text/vcard, a download), `POST
/contacts/import` (a .vcf or a Google CSV: `{text, book, name}` as JSON, the file as the body with its type and
`?name=&book=`, or a multipart `file`; a card there already is left alone). **The import answers two ways -- an app must
take both** (`docs/contacts.md`, "Importing"): a file of 200 cards or fewer that can be written in about ten seconds is
imported in the request, **200** with the answer it always had (`ok, cards, added, existed, failed, book`) and, added beside
it, `import_id`, `state` "done", `cards_found`, `status_path`; a bigger one is queued and answered at once, **202** with the
import's row: `ok, cards, import_id, state` ("queued"), `file, size, kind` (vcard | csv), `cards_found, with_email,
with_phone`, `book` ({slug, name} once known, else null), `progress {done, total}`, `added, skipped, updated` (always 0),
`failed`, `errors` ([{card, name, why}], the first 20), `error`, `asked_at, started_at, ended_at`, `status_path`,
`failed_cards_path` (null until a card failed), `summary`. Follow it with `GET /contacts/imports/{import_id}`
(contacts-import-status, the same row; `state` queued | running | done | failed | cancelled); `GET
/contacts/imports[?limit=]` (contacts-imports: the account's own, newest first, kept 30 days), `POST
/contacts/imports/{import_id}/cancel` (contacts-import-cancel: the row, cancelled; 409 with `state` once it ended), `GET
/contacts/imports/{import_id}/failed` (contacts-import-failed: the cards that failed as a .vcf; no MCP tool). **Export**
(`docs/contacts.md`, "Exporting"): `GET /contacts/export?format=vcf|csv|md&book=&label=&q=&starred=1&bom=1`
(contacts-export, read: the contacts as one file, streamed -- vCard by default, Google-shaped CSV with every cell
guarded against a formula and a `UID` column so contacts-import reads it back as the same cards, or a Markdown table;
`Content-Disposition` names it `contacts[-<what>]-<date>.<format>`, `X-Hearth-Contacts` the count; 400 for another
format, 404 for a book that is not yours; no MCP tool -- bytes, and contacts-list pages the same cards as JSON;
hearth-cli `contacts export [--format csv] [-o <file>]`, to standard output without `-o`). **Merge & fix** (`docs/contacts.md`, "Merge & fix"): `GET
/contacts/duplicates?tier=sure|likely|ai|all` (the pairs of cards that may be one person, each with the card to keep,
the other, the tier, a confidence and why in sentences; sure and likely when `tier` is left out; `ai` sends the
name, nickname, emails, phones, company and birthday of every card to the realm's AI and answers its pairs plus a
verdict on the rules' pairs -- 409 `{"error": "consent needed ...", "consent_required": true, "notice", "sha"}` before
the account agreed, 503 on a realm without an AI, 502 when the AI did not answer), `POST /contacts/merge {keep, drop}`
(the kept card absorbs the other, which goes to the trash), `POST /contacts/merge/all {tier}` (every pair of the sure
tier -- or the likely tier, by name -- merged in order with the counts and the reasons for what was skipped; never
the AI's; a few pairs at once with 200 as always, many in the background: 202 with the run's `merge_id`/`job_id`,
`state` and `status_path`), `GET /contacts/merges` and `GET /contacts/merges/{merge_id}` (contacts-merges,
contacts-merge-status: a background run, its progress, then every pair's result), `POST /contacts/merges/{merge_id}/cancel`
(contacts-merge-cancel), `POST /contacts/not-duplicates {a, b}` (both cards remember), `POST /contacts/merge/suggest {a, b}` (the
AI's merged card, shown and never applied), `GET /contacts/ai-consent` (the notice, its sha, whether the account
agreed), `POST /contacts/ai-consent {sha}` (agree to the words read), `DELETE /contacts/ai-consent` (withdraw).
`/contacts/books`, `trash`, `labels`, `import`, `duplicates`, `merge`, `not-duplicates` and `ai-consent` are routed
before `/contacts/{uid}`, so a card whose uid is one of those words is reached through the page only.
**For good, and the photo** (`docs/contacts.md`, "The photo"): `POST /contacts/trash/empty {confirm: true}`
(contacts-empty-trash: every card in the trash deleted from the server; `{ok, deleted, failed}`), `DELETE
/contacts/trash/{uid}?confirm=true` (contacts-destroy: one card of the trash, for good; a live card answers 404 --
contacts-delete moves it to the trash first); without `confirm` both answer 400 and nothing happens. `GET
/contacts/{uid}/photo` (contacts-photo: the image's bytes with its own Content-Type -- JPEG, PNG, GIF or WebP; 404 when
the card has none, or `uri` when its photo is a link), `PUT /contacts/{uid}/photo` (contacts-set-photo: the image as
the body with its type, a multipart part `file`, or JSON `{"data": "<base64 or a data: URI>"}`; 2 MB at most, told by
its first bytes; `{uid, photo: {mime, bytes}, etag}`), `DELETE /contacts/{uid}/photo` (contacts-remove-photo).
contacts-create and contacts-update take `photo` too (base64 or a data: URI; `null` takes it off, no `photo` keeps it).
hearth-cli: `contacts empty-trash --confirm`, `contacts destroy <uid> --confirm`, `contacts photo <uid> -o ann.jpg`,
`contacts set-photo <uid> ann.jpg`, `contacts rm-photo <uid>`. `API: in (contacts-empty-trash, contacts-destroy,
contacts-photo, contacts-set-photo, contacts-remove-photo)`; the photo's two byte abilities are no MCP tools.

**Search** (`Hearth::API::Search`; `docs/search.md`): `GET /search?q=&in=&from=&to=&ai=` -- the app's `/api/search`:
the sources the node has, the range, and per source the total, the hits and an error line when one could not be
asked. Every hit carries the handle its own ability takes, so an app opens it without reading the link: a note's
`id` (notes-get), a file's or folder's `id` (drive-item), a message's `uid` and `mailbox` (mail-read), a contact's
`id` = `uid` (contacts-get) and `book_id`, an event's `calendar_id` and `file` (calendar-event) with its `uid` (`id`
is the uid too). **`ai=1` is Ask** (`docs/search.md`, "Ask over the API"): the question goes to the realm's AI with
what the search finds, and `answer` -- `{state, answer, cited, queries, sources}` -- comes beside the results; before
the account agreed to the search's AI notice it answers 409 `{"error": "Ask needs your agreement to the search's AI
notice first: ...", "consent_required": true, "use": "search", "notice", "sha"}` (ai-consent-agree takes the sha),
503 when Ask is off in the realm (`features.search.ai.enabled`) or there is no AI service. hearth-cli: `search
--ai <words>`.

**AI approvals** (`Hearth::API::Account`, `Hearth::AI::Consents`; `docs/ai.md`, "Your AI approvals"), served
in-process from the realm's database, for an app's Settings screen: `GET /ai/consents` (ai-consents: one item per use --
`search`, `calendar`, `calendar-auto`, `contacts` -- with `name` and `what` in plain words, the full `notice`, its
`sha`, `agreed`, `agreed_at`, `stale` (agreed to words that changed since: asked again) and `available`; `ai` says
whether the realm has an AI service at all), `POST /ai/consents/{use} {sha}` (ai-consent-agree: the sha of the notice
read; any other answers 400 -- a stale copy never agrees to words it did not show; agreeing to `calendar-auto` turns
the calendar's mail links on too, as its settings page does), `DELETE /ai/consents/{use}` (ai-consent-withdraw:
nothing more is sent for that use; what was sent is not recalled). Each agreement is kept where its feature always
kept it (search.ai_consent, calendar.ai_consent, calendar.account_settings, contacts.ai_consent), so the search page,
the calendar's settings, Merge & fix and this list agree; the older contacts-ai-consent | agree | withdraw keep working.
Every change is audited (`ai.agreed`, `ai.withdrawn`). hearth-cli: `ai consents`, and the built-in `ai consent <use>
[--agree|--withdraw]`, which prints the notice and asks before agreeing. The account page has the same switches
(`docs/login.md`, "AI approvals"). `API: in (ai-consents, ai-consent-agree, ai-consent-withdraw)`.

**Blocked addresses** for a Settings screen: blocked-list's items carry `why` -- the block in words ("blocked
2026-12-10 09:30 from a message's link", "... through the API", "... on the account page", "... by an
administrator") beside `blocked_at` and `blocked_via` -- and `?q=` filters by part of the address; block-address
adds one, unblock-address lets one through again.

**In code**: the records -- id, title, method, path, who, scope, summary, description, params, body,
response, status, notes -- live in **`Hearth::API::Abilities`**, the contract, with no code attached, so
the login daemon can read them for the account page with no API running (`visible(@roles)` is what an
account may use: everything for the admin role, the user abilities for everyone else). At the API
daemon's startup `Hearth::API::Auth`, `::Account`, `::Mail`, `::Drive`, `::Notes`, `::Calendar`, `::Contacts`, `::Search` and `::Admin` register them, in that order, with
`$app->ability(%record, handler => ...)` (`lib/Hearth/API/App.pm`: the one way a route is added;
`ability()` prepends `/api/v1`, derives the guard from `who`, keeps the record), each binding the handler
named after the id in its own module: `block-address` runs `Hearth::API::Account::block_address`, and a
record without its sub fails the startup. The tests hold the old reference rule: a route without a
record, or a record whose `who` disagrees with its `scope`, fails the build; no example may carry an
address outside `example.com` or anything that looks like a token. A record whose generated examples would
mislead -- the multipart upload, a download of bytes -- carries its own `curl` and `perl` text, and `body_type`
names a body that is not JSON.

## Mail

The `mail` abilities are not a relay to another daemon: the API opens the mail servers themselves **as the
person**, the way Roundcube and the search daemon do -- IMAP over TLS on 993 for the folders, the messages,
the flags and the moves; submission on 587 for a message out. For each call it mints a token of its own:
a two-minute access token of the OAuth client `hearth-api` in `identity.oauth_tokens`, bound to no session
(so it can never pass as an API token: the resolver wants a session for an access token), which Dovecot and
Postfix check by asking the login service (`/oauth/introspect`, the XOAUTH2 path `docs/mail.md` describes)
and which is deleted when the call is answered, whatever happened. No password is anywhere in this, and
nothing of the mail is kept on the API node. The certificate of the mail server is verified against the
Hearth CA with the system store beside it (as Roundcube's connection) under the names `features.api.mail_name`
(IMAP; `imap.<base_domain>` by default for an address) and `smtp_name` (`smtp.<base_domain>`). The code is
`Hearth::Mail::Client` (`lib/Hearth/Mail/Client.pm`), shared with the search daemon's mail source, and the
handlers `Hearth::API::Mail`.

What a client sees:

- `GET /mail/mailboxes` -- the folders with their counts and a `role` (inbox, drafts, sent, archive, junk,
  trash) read from the server's special-use flags, so a client finds the Trash whatever it is called.
- `GET /mail/messages?mailbox=INBOX&limit=50&before=<uid>&q=<words>` -- the headers of a folder, newest
  first by UID, fifty at a time (`next` is the UID to pass as `before` for the older page); `q` runs the
  server's own search (every word in the headers or the text, through Dovecot's full-text index when the mail
  feature has it); `unseen=1` lists only the unread ones (IMAP `UNSEEN`; `total` is then their number, paging as
  usual; hearth-cli `mail ls --unseen`). Never a body. `has_attachments` says the message is `multipart/mixed`.
- `GET /mail/changes?since=<cursor>&mailboxes=INBOX,Archive` -- **one call for a poll** (the phone app asks every few
  minutes): every subscribed mailbox (or the ones named) with `total`, `unseen`, `uidvalidity` and `uidnext` from STATUS
  (nothing listed, nothing opened), and -- with `since`, the `cursor` of an earlier answer -- in `changed` the messages
  that arrived meanwhile: a UID from the cursor's `uidnext` up, oldest first, 200 at a time (`more`; the new cursor then
  stands after the last one reported), each with `uid`, `seen`, `flags`, `date`, `from`, `subject`, `size`,
  `has_attachments`, never a body. The cursor is the API's own (per mailbox `uidvalidity:uidnext`, compact JSON,
  base64url; `Hearth::API::Mail::cursor_encode`): a client keeps it and sends it back, reading nothing into it. A mailbox
  the server rebuilt (another `uidvalidity`) is reported whole again. A message read, flagged or deleted is no change
  here -- the counts move. The first call, without `since`, establishes the cursor and reports no messages. One IMAP
  session per call, as the person. hearth-cli: `mail changes [--since <cursor>] [--mailboxes a,b]`.
- `GET /mail/messages/{uid}?mailbox=` -- one message: the headers, `text` (the text/plain part, else the
  text/html one with its tags stripped and its links kept as `label (url)`, mailto: included; `text_from` says which),
  `html` (string or null: the first text/html part decoded to UTF-8 as it came -- never another part, nothing cleaned
  beyond that, so an app shows it sandboxed: no scripts, no remote loads until the person asks; past 1 MiB of characters
  cut there, a tag left half open dropped, and `html_truncated` (boolean) true), and the attachments listed with an index,
  name, type and size, plus `content_id` (string or null: the Content-ID without its angle brackets, what a `cid:` in the
  HTML names) and `inline` (boolean: a part marked inline, one inside multipart/related with a Content-ID, or one the HTML references by `cid:` even when marked attachment -- an image the HTML shows).
  mail-attachment serves an inline part by its index like any other, so an app swaps `cid:<content_id>` for the bytes of
  that index. Every field earlier releases answered is there with its type unchanged. Reading does not mark the message read unless `seen=1` says so (one call instead of a read and
  a `mail-flag`; a write token, since marking is a write). For a reply's From menu: `reply_from`, the masked address a
  reply goes out from by default (the reply identity's record of the address the message came to -- first on To, else
  Cc, else the envelope, so a Bcc to an alias counts -- while it is still the account's and not blocked; null: the own
  address), and `delivered_to` / `original_to`, the addresses of the Delivered-To / X-Original-To lines as one line like `to` (`a@x, b@y`), null when there are none.
- `GET /mail/messages/{uid}/attachments/{n}?mailbox=` -- **the bytes**, not JSON: the attachment's own
  `Content-Type` and a `Content-Disposition` naming it (`curl -OJ`, or `hearth-cli mail attachment -o`), with
  `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; sandbox` beside them.
- **The whole message** (2026-12-29: everything a mail program can do with a message, an app can do through the API).
  mail-read answers three more fields (additions: every earlier field keeps its name and JSON type; `parts=0` leaves
  the three out): `headers` (string: the header section as received -- folded lines kept, LF line ends, each line
  UTF-8 when its bytes are, else Latin-1, encoded words as written: a "show the headers" view), `headers_list` (the
  same as `[{name, value}]` in order, each value unfolded and its encoded words decoded), and `parts` -- every MIME
  part, the multipart containers too, each `{id, parent, type, charset, encoding, size, disposition, filename,
  content_id, inline, role, attachment, alternative}`: `id` is the part's IMAP section number (`1`, `1.2`, `1.2.1`; a
  message that is not multipart is part `1`; the top multipart itself is not listed, the Content-Type header names it),
  `parent` the containing part's id (null at the top), `size` the decoded bytes (null for a container), `role`
  `text` (where `text` comes from), `html` (where `html` comes from), `attachment` (in `attachments`; `attachment` is
  its index there) or `multipart`, `alternative` true for one version of a multipart/alternative. An attached message
  (message/rfc822) is one part: its bytes are that message.
  - `GET /mail/messages/{uid}/raw?mailbox=` (mail-raw) -- **the message exactly as stored**, byte for byte:
    `Content-Type: message/rfc822`, `Content-Disposition: attachment; filename="<subject>.eml"` (ASCII, the real name in
    `filename*`; `message-<uid>.eml` without a subject), `X-Hearth-Sha256` (the bytes' SHA-256), nosniff and the
    sandbox CSP; a `Range` header gets 206 and the slice (`Accept-Ranges: bytes`). Read with `BODY.PEEK[]`: never
    marked read. `format=b64` answers JSON for a client that cannot take bytes: `{uid, mailbox, size, content_type,
    filename, sha256, encoding: "base64", data}`. The cap is `features.api.mail_raw_max_mb` (64): the size the server
    keeps (RFC822.SIZE) is asked first, so a bigger message is a 413 with the sizes in a sentence and never read. The
    MCP tool `mail-raw` always answers `format=b64`, under `features.api.mail_raw_mcp_max_kb` (512) -- the MCP server
    marks the request it dispatches (`X-Hearth-MCP: 1`; a client sending the header itself only gets the smaller cap).
    hearth-cli: `mail raw <uid> [--mailbox] [-o file.eml]` (`-o -` to standard output; `--format b64` prints the JSON).
  - `GET /mail/messages/{uid}/parts/{id}?mailbox=&charset=utf-8&download=1` (mail-part) -- **one part's decoded
    bytes** (the transfer encoding undone) with its own Content-Type (`; charset=` for text as the part says it;
    `charset=utf-8` converts a text part and says so). Safe by rule, whatever the part claims: nosniff and
    `Content-Security-Policy: default-src 'none'; sandbox` on every answer, and `Content-Disposition: inline` only for
    images (png, jpeg, gif, webp, bmp, avif, heic), audio, video, PDF and text/plain -- HTML, SVG, XML and every other
    type always go as `attachment`, so nothing of a message runs on the API's address; `download=1` makes any part an
    attachment. Range as above; the same cap as mail-raw (the message is read whole, with `BODY.PEEK[]`). An id the
    message lacks is 404, a container's id 400 naming its parts. Not an MCP tool (bytes). hearth-cli: `mail part <uid>
    <id> [-o file]`.
  - `GET /mail/messages/{uid}/headers?mailbox=` (mail-headers) -- `{uid, mailbox, headers, headers_list}` from
    `BODY.PEEK[HEADER]` alone: the headers of a big message without its body, as mail-read spells them. hearth-cli:
    `mail headers <uid> [--mailbox]` prints the header section (`-j`: the answer).

  What an app builds on it: "view source" (mail-raw, or `headers` for the header block), "save as .eml" and "share"
  (mail-raw's bytes and name), "forward as attachment" (mail-raw's bytes as a `file` part of mail-send, named
  `<subject>.eml`, type message/rfc822), an import into another mail program (the .eml), and any part the parsed
  fields leave out -- the second HTML of an alternative, a calendar invitation, an attached message -- by its id.
  `API: in (mail-raw, mail-part, mail-headers; mail-read headers, headers_list, parts, ?parts=0)`.
- `GET /mail/identities` (mail-identities, a read token) -- **the addresses the account may write from**, for a
  client's From menu, read from the realm's accounts (no mail server asked): `{default, own_domain, items, total, rule}`,
  each item `{address, kind, name, default, note, identity}`. The kinds: `own` (the account's address, `default: true`),
  `own-domain-pattern` (`*@<local>.<domain>`: every address at its own domain -- the masked addresses -- may be typed
  as `from`; `identity` null), `alias` (an exact alias row that delivers to it: not paused, not a forward, not at its own
  domain), `catch-all-domain` (`*@<domain>` for a catch-all of its: any address there may be `from`; `identity` suggests
  `<local>@<domain>`, null when that address is someone else's). `identity` is the one address to put in a menu for
  the item (null for an alias at a domain whose catch-all is the account's: the domain's item stands for it);
  `own_domain` repeats the pattern (null when the account's address is under no mail domain); `rule` says it
  all in a sentence. A paused alias or catch-all is left out (a blocked address may still be written from). The same
  list fills the webmail's identities (`docs/webmail.md`, "Identities filled in by Hearth"); the code is
  `Hearth::Identity::Account::from_addresses`, and `identity.from_addresses` the same in SQL. hearth-cli: `mail
  identities`.
- **The person's identities** (`Hearth::API::Identities` over `Hearth::Webmail::Identities`; `docs/webmail.md`, "Your
  identities, over the API and on the account page") -- the From lines the webmail offers, each with its name,
  organization, reply-to, Bcc and signature, as Roundcube keeps them, read and written in its own `identities` table,
  the same rows the webmail's Settings > Identities and the account page's "Your identities" show:
  `GET /mail/identities/list?q=&limit=&offset=` (mail-identity-list: the default first, 100 at a time, `q` by address
  or name -- an account with a thousand aliases has a thousand; the list is filled in first as a sign-in to the webmail
  fills it, so an app sees every address before the webmail was ever opened: an account with no Roundcube user yet gets one made
  under the realm's mail server -- `features.webmail.mail_host`, else the webmail's mail vip, else the server the webmail's users
  signed in to last, else the one the API opens -- and only a realm that knows none of these answers 409 naming it), `GET /mail/identities/{id}`
  (mail-identity), `POST /mail/identities {email, name, organization, reply_to, bcc, signature, html_signature,
  default}` (mail-identity-create, 201: the address must be one mail-identities allows -- 400 naming what is -- and not
  one with an identity already, 409), `PATCH /mail/identities/{id}` (mail-identity-update: a key given is set, `""`
  clears; `default: true` makes it the default), `DELETE /mail/identities/{id}` (mail-identity-delete: removed the way
  the webmail removes, and never made again by the realm; the default answers 409). A row: `{id, email, name,
  organization, reply_to, bcc, signature, html_signature, default, made_by: hearth|you, changed}` -- `made_by` is `hearth` for
  the rows nobody typed (the sync's, and the account's own address, which the webmail makes at the first sign-in), `you` for the
  rest. A realm without the
  webmail answers 404; a node whose role was not granted Roundcube's tables 503 naming the fix (`sudo hearth apply`
  on a webmail node). Every write is audited (`identity.created`, `identity.changed`, `identity.removed`). hearth-cli:
  `identities ls|show|new|edit|rm`. `API: in (mail-identity-list, mail-identity, mail-identity-create,
  mail-identity-update, mail-identity-delete)`.
  ```
  {"default": "ann@example.com", "own_domain": "*@ann.example.com", "total": 4,
   "items": [{"address": "ann@example.com", "kind": "own", "name": "Ann", "default": true, "note": "your address", "identity": "ann@example.com"},
             {"address": "*@ann.example.com", "kind": "own-domain-pattern", "name": "Ann", "default": false, "note": "any address at ann.example.com: every one reaches your mailbox (your masked addresses)", "identity": null},
             {"address": "sales@example.net", "kind": "alias", "name": "Ann", "default": false, "note": "an alias of yours", "identity": "sales@example.net"},
             {"address": "*@example.org", "kind": "catch-all-domain", "name": "Ann", "default": false, "note": "any address at example.org: its catch-all is yours", "identity": "ann@example.org"}],
   "rule": "you may send from ann@example.com, any address at ann.example.com, sales@example.net or any address at example.org"}
  ```
- `POST /mail/send` `{to[], cc[], bcc[], subject, text, from?, in_reply_to?, attachments?: [{drive_id}]}` -- plain
  text out through the realm's submission port as the person, the Date and Message-ID set here, a copy appended
  to the Sent folder; `202` with the Message-ID, the server's "queued as" line, what was attached and the
  message's size. **The addresses it may send as** are the account's own, by the rule Postfix enforces at the door
  (`smtpd_sender_login_maps`, `docs/mail.md`, "Sending"): the account's address, anything at its own domain
  (`<local>.<domain>`), an alias or any address at a domain whose catch-all is its -- what `mail-identities` lists; a
  blocked address of its own may still be written from; anything else is `400` with a sentence naming what is allowed
  ("'x@example.info' is not one of your addresses: you may send only from ann@example.com, any address at
  ann.example.com, sales@example.net or any address at example.org (mail-identities lists them)"). The submission server
  takes the From because it is one the login owns (`smtpd_sender_login_maps` maps each to the account), and DKIM signs
  it with its mail domain's key (an own domain's mail with its parent's); Reply-To and Sender are not set -- the reply
  goes to the From. `from` left out is the account's address; the display name
  on the From line is the account's. A reply (`in_reply_to`) to mail that came to a masked address leaves from
  that address by the reply identity when the realm has it on -- **unless the From was chosen**: `from_chosen`
  (true/false) says so, and a request that names `from` is chosen unless it says `from_chosen: false`. A chosen
  reply From the account's own address goes to submission with `X-Hearth-From-Chosen: yes`, which the milter honours
  and strips (`docs/mail.md`, "A From the person chose"); the answer carries `from_chosen`. An app that only defaulted
  its From menu sends `from_chosen: false` (or no `from`); mail-read's `reply_from` is the default to show.
  **Attachments** come two ways, together or apart:
  the body as `multipart/form-data` (what `drive-upload` takes) with the same text fields and one or more parts
  named `file` -- each part's filename and content type are the attachment's -- and files already in the drive
  by their id (`drive-list` says them): `attachments`, a list of `{"drive_id": <id>}`, or `drive_id` repeated (a
  form field or a JSON list). A drive file is read through the relay as the person (`GET drive.<bd>/i/<id>` with
  the caller's token, `Hearth::API::Relay::fetch`), so the API node needs no drive of its own; an id that is not
  a file of the account's is `404`. With attachments the message is `multipart/mixed`, the text first, each file
  base64 with its name (RFC 2231 `filename*=` beside an ASCII `filename=` for a name outside ASCII, as
  `mail-attachment` serves one). The caps: 36 MB of files in one message (the mail feature's Postfix takes 50 MB
  once they are encoded; a 413 with a sentence names the file that did not fit), 50 files, and the request itself
  64 MB (the site's `client_max_body_size`). The record lists `file` as a body parameter of type `file` and
  `drive_id` as repeatable -- a client that reads the index (the phone app) learns from that alone that attaching
  is possible; the MCP tool carries no `file` (a tool sends no bytes) but takes `drive_id`. hearth-cli:
  `mail send --to ann@example.com --subject Menu --text @body.txt --attach menu.pdf --drive-id 57` (`--attach`
  repeats; with it the call goes up as multipart). Audited as `mail.sent` (from, how many recipients, how many
  attachments, the Message-ID -- never the text). **A saved draft** goes with `{"draft_uid": <uid>}` alone (any other
  field beside it is `400`: one or the other; `from_chosen` may go with it, else the draft's own marker counts): the stored message is read from the Drafts folder and sent as it is -- its
  To, Cc and text, its own MIME parts (a draft webmail saved with files goes with them), the Bcc line moved into the
  envelope and out of the headers -- with a new Date and Message-ID and the From line set as above (the draft's sender,
  checked as the account's); then the draft is deleted, and the answer carries `draft_uid` and `draft_deleted`. A draft
  with no recipient is `400`, a uid that is no draft `404`; a send that fails leaves the draft where it was.
  hearth-cli: `mail send --draft <uid>`.
- **Drafts**, as webmail keeps them, in the Drafts folder (the one flagged `\Drafts`, else one named Drafts, made and
  subscribed when there is none): `GET /mail/drafts?limit=&before=` (mail-drafts: `uid`, `subject`, `to`, `cc`,
  `bcc`, `date`, `size`, `has_attachments`, newest first, never the text -- mail-read with `mailbox=Drafts` reads
  one), `POST /mail/drafts` `{uid?, to?, cc?, bcc?, subject?, text?, from?, in_reply_to?}` (mail-draft-save: the
  fields of a send, every one optional; the draft is stored as the message it would be, with a Bcc line, flagged
  `\Draft` and `\Seen`; `{uid, mailbox, replaced, message_id, size}`), `DELETE /mail/drafts/{uid}` (mail-draft-delete:
  gone for good, not to the Trash). IMAP changes no message in place, so a save with `uid` APPENDs the new draft and
  then deletes the old one -- the answer's `uid` is the new one's (from APPENDUID, else found by its Message-ID), the one
  to save over or send next. Attachments are not in this version: a draft holds text only (a `file` part, `drive_id` or
  `attachments` is `400` with a sentence; attach when sending). hearth-cli: `mail drafts`, `mail draft-save [--uid <n>]
  --to ... --subject ... --text @body.txt`, `mail draft-rm <uid>`.
- `POST /mail/messages/{uid}/move` `{mailbox, to}`, `POST /mail/messages/{uid}/flags` `{seen, flagged,
  answered}`, `DELETE /mail/messages/{uid}?mailbox=` (to the Trash, made when missing; from the Trash itself the
  message is gone for good, audited as `mail.deleted`). Moving and flagging are mailbox housekeeping, as a mail
  client does them, and are not audited.
- `GET /mail/usage` -- the quota live from the mail server (bytes, the limit, the percentage), the message
  counts summed over the folders, and the realm's own `limits` and `usage` as `/account` says them.
  INBOX is in the default set always: a fresh account's server has subscribed only the folders it made (Sent, Junk),
  and the one mailbox a poll is for must not depend on that. `search` answers its flags (`more`, `truncated`,
  `indexed`, `needs_index`, a hit's `snippet_html`) as JSON booleans, and a mail hit carries `uid` and `folder`
  beside its webmail link, so a client opens the message without parsing the link.

Folder names are given and taken as a mail client shows them (the API translates the wire's modified UTF-7).
A read token is enough for the GETs; the rest take a write token.

**Where the server comes from.** Nothing has to be set: on a real realm the API runs on the login nodes, which
run neither mail nor search, and finds the mail pool from the fleet overview the masters keep. The order is
`features.api.mail_host` (set by hand: an address or a host name), else `features.search.mail_host`, else
`features.webmail.mail_host` (a webmail node knows the mail server), else the mail feature on the node itself
(its vip, else the loopback), else the fleet overview (`Hearth::API::Relay->overview`, the same read that
picks the nodes for drive, notes and search: the row in the realm's database, else a master's file) -- the
mail vip a reachable mail node reports holding (on a pool only the holder serves IMAP and submission, and the
vip stays the pool's address through a failover), else a mail vip any mail node reports, else the first mail
node's own address; the overview's answer is kept for a minute. For an address the certificate names stay
`imap.<base_domain>` and `smtp.<base_domain>` (the `suite` bundle carries them); a host name is its own name.
`hearth api status` says `mail via <host>`. Without a mail server known to the node (the overview names no
mail node and nothing is set) every mail ability answers `503`, and `hearth doctor`
notes it; a mailbox that cannot be opened answers `502` with the reason ("could not open your mailbox: the mail
server's certificate is not trusted (it must carry the name imap.example.com)"). The node needs
`libmail-imapclient-perl`, `libio-socket-ssl-perl` and `libemail-mime-perl` (the feature's packages, installed by
`hearth apply`) and a way to 993 and 587 on the mail server -- on a pool, the mail nodes' firewall opens them
to the nodes the API runs on as it does for the web pool's Roundcube.

### Names and addresses

The mail abilities take recipients the way people and mail clients write them, and answer them already parsed, so an
app never parses a header itself. The reader is one module, `Hearth::Mail::Addresses` (`lib/Hearth/Mail/Addresses.pm`),
used for both directions.

**What mail-send, mail-draft-save (and `from`) take.** `to`, `cc` and `bcc` are a list or one string; each string may
hold several recipients, in any of the shapes mail clients produce -- `ann@example.com`, `<ann@example.com>`,
`Ann Example <ann@example.com>`, `"Example, Ann" <ann@example.com>` (quoted names with commas, semicolons, escaped
quotes), **Outlook's** `Example, Ann <ann@example.com>; Bob <bob@example.org>` (the name's comma unquoted: a piece
without an address is the start of the next one's name when that one is `Name <address>`), `ann@example.com (Ann)`
(an old comment as the name), encoded-word names (`=?UTF-8?B?...?=`, decoded), group syntax (`undisclosed-recipients:;`:
the group's name dropped, its members kept), `mailto:` links (the prefix and a `?query` dropped) -- separated by `,`,
`;`, line ends (and the full-width comma/semicolon and the ideographic comma), whitespace around them (non-breaking
spaces too) and trailing separators ignored. A list element may also be an object `{"name": ..., "address": ...}`
(what `to_list` answers). Duplicates go once, without regard to case, keeping the first one with the first name
given. The address itself is checked hard: `something@domain.tld` with no spaces, quotes, angle brackets, control
characters or `, ; ( ) [ ] \ :`, at most 254 characters (64 before the @); a domain in letters outside ASCII goes out
in its ASCII form (`xn--`, IDNA, via the punycode of Mojolicious), letters outside ASCII before the @ are refused (they
need SMTPUTF8). A name holding a control character -- a CR or LF that would smuggle a header in, written plainly or
inside an encoded word -- is refused. The first piece that will not do answers `400` naming it:
`to: 'xyz' is not an address`, `cc: 'bob@y' is not an address`, `to: the name given with 'j@x.com' holds control
characters`. `from` takes one address or one `Name <address>` (the name then goes on the From line instead of the
account's display name); the address must be the account's, as before.

**What goes out.** The To, Cc (and a draft's Bcc) lines are a proper RFC 5322 mailbox list written by Hearth: a name
as it is when it is plain words, quoted (`"Gardner, Jeff" <jeff@x.com>`) when it holds a comma, a dot or other
specials, RFC 2047 (`=?UTF-8?Q?...?=`) when it holds letters outside ASCII; long lines folded. The SMTP envelope gets
the bare addresses only, every one once; a message sent never carries a Bcc line (as before). The copy in Sent is the
message as sent, names included. mail-send's answer keeps `to`, `cc` and `bcc` as lists of the bare addresses (as
always) and adds `to_list`, `cc_list`, `bcc_list` (`[{name, address}]`; `name` null when none was given), for the
draft send too.

**What the read side answers** (additions; every earlier field keeps its name and type -- `from`, `to`, `cc`,
`reply_to` stay the decoded header strings):

- mail-read: `from_parsed` (`{name, address}`, null when the message has no From), `to_list`, `cc_list`,
  `reply_to_list` (`[{name, address}]`, empty lists when there is no such header);
- mail-list: `from_parsed`, `to_list`, `cc_list` on every item; mail-changes: `from_parsed` on every changed message;
  mail-drafts: `to_list`, `cc_list`, `bcc_list` on every draft.

They come from the header as stored, read leniently (Outlook's unquoted commas, encoded words with commas in them,
8-bit bytes as UTF-8 else Latin-1; control characters in a name become spaces; an address is anything shaped like
`name@domain`). `name` is null when the header gave none, or gave the address itself as the name.

```json
"from": "Gardner, Jeff <jeff@x.com>",
"from_parsed": {"name": "Gardner, Jeff", "address": "jeff@x.com"},
"to_list": [{"name": "Ann Example", "address": "ann@example.com"}, {"name": "Doe, John", "address": "john@example.com"}],
"cc_list": [], "reply_to_list": [{"name": null, "address": "list@lists.example"}]
```

**For client authors.** Send either plain addresses or full mailboxes -- `"ann@example.com"`, `"Ann <ann@example.com>"`,
`{"name": "Ann", "address": "ann@example.com"}` -- one per list element is best; the server accepts both and anything
a person pastes. Show names from `from_parsed` / `to_list` / `cc_list` and reply to `address`; never split a header
string on commas yourself. hearth-cli passes `--to`/`--cc`/`--bcc` through as written (`--to 'Gardner, Jeff
<jeff@x.com>; bob@y.com'`). `API: in (mail-send, mail-draft-save: mailboxes accepted; mail-read, mail-list,
mail-changes, mail-drafts: the parsed fields)`.

### Recipient suggestions

`GET /mail/recipients?q=<what was typed>&limit=8&kinds=contacts,recent` (the ability `mail-recipients`, a read
token; hearth-cli `mail recipients --q ann`) answers the people a compose box offers under a To, Cc or Bcc field:

```json
{"items": [{"name": "Ann Other", "address": "ann@example.com", "source": "contact", "last_used": "2026-12-28T16:02:11Z",
            "contact_id": "8d2e1f", "label": "work", "favorite": true},
           {"name": "Annabel Lee", "address": "annabel@example.org", "source": "recent", "last_used": "2026-12-20T09:15:00Z",
            "contact_id": null, "label": null, "favorite": false}],
 "total": 2, "q": "ann", "unavailable": {}}
```

Two sources, merged by address. **contacts** -- the account's address book, read through the contacts app's own
JSON with the caller's token (the relay, above), one row for every email address of a card: `contact_id` is the
card's uid (contacts-get), `label` the address's type (work, home; null when none), `favorite` a starred card.
**recent** -- the addresses the account wrote to: the To, Cc and Bcc lines of the newest 300 messages of its Sent
folder, read over IMAP as the person like `mail-list`, each message counting half as much for every 30 days of its
age (frequency x recency); `last_used` the newest. The account's own addresses never come from Sent: its address,
anything at its own domain (the masked addresses), its aliases -- blocked ones too -- and any address at a domain
whose catch-all is its. A contact it also wrote to is one row, `source` contact, with the card's name and the last use.

Matching ignores case and accents (`zoe` finds Zoë, `elo` Élodie): the name, the address or the company from its
start, or every word typed starts one of their words (`ann ot` finds Ann Other). The order: an exact match (the
whole address or name), then a prefix, then a word prefix; within each the favorites, then frequency x recency,
then the last use, then the name. An empty `q` answers the top rows by the same order. `limit` is 8 by default and
25 at most; `total` counts every match. `unavailable` names a source that could not answer, with its reason
(`{"contacts": "no node runs contacts in this realm"}`) -- the other's rows still come; when no source answers,
the first one's reason is the error (503 or 502). A `q` over 100 characters, or a `kinds` that is not contacts
and/or recent, is 400.

**Privacy.** The words typed are never written down: the relay's journal line names the contacts path and its
paging, the daemon logs no query, and the api site's nginx location for this path (`location =
/api/v1/mail/recipients`) writes no access log (the web feature's `log: off`, `docs/web.md` "Rate limits"). Every
answer says `Cache-Control: no-store`. The API node keeps each source a minute per account (the contacts' rows and
the Sent rows, keyed by the account; never an answer, never one account's for another), so a card added shows
within a minute. **Rate:** ten calls a second per account, kept by the daemon (429 with `Retry-After: 1`), and ten a
second with a burst of 30 per client address at nginx; a client asks after a short pause in typing (150-250 ms), not
on every key.

**For an app.** Ask once with an empty `q` when the compose screen opens and keep the answer (it is the list to show
before anything is typed); then ask as the person types, dropping an answer that comes back for an older `q`. Rows
the app keeps itself -- the phone's own address book (the Android and iOS contacts the person allowed), addresses
typed on this device not yet sent -- stay on the device: merge them in the app, never send them to the server. Merge
by the address lower-cased; a server row's `contact_id` and `favorite` win, a name the server has wins over a
device's empty one; rank the server's rows as answered and put the device's matches after them unless they are an
exact match. An address the person removes from a suggestion list is the app's to remember, not the server's.

## The mail domains

The administrator's `GET /admin/domains` and `GET /admin/domains/{domain}` (`Hearth::API::Admin`, on the admin token
like every admin ability) say what the admin page's Mail card knows and a little more, per mail domain -- the base
domain and every domain of `features.mail.domains`: how many accounts have their address there, how many alias rows
sit at the domain and at the own domains under it (`<local>.<domain>`: an account's masked addresses, aliases,
forwards, catch-alls) and how many of those are blocked (counted in the realm's database by `Hearth::Identity::Store`'s
`domain_counts`), the DKIM selectors the mail nodes report in their facts (`fleet.facts`, written every minute:
which selector signs, which is next or retiring, which nodes hold the key, `key_everywhere`), the mail host and the
DMARC policy the mail feature is set to. The facts now carry each selector's public key as well, so the API node can
ask DNS whether the record out there is the one the nodes sign with: `show-domain` always does (the first nameserver
of `/etc/resolv.conf`, two seconds a question, `Hearth::DNS::Probe`), `list-domains` only with `check=1` (a realm with
many domains would otherwise wait on a lookup per record); `dns` then holds the MX records (`points_here` when one
names the mail host), the SPF TXT, the DMARC TXT with its policy, and on each selector row `published` (true, false, or
null when the nodes' facts carry no key -- hearthd before this version on the mail nodes) and `record_present`. Nothing
is changed through these two: the catch-all and the DKIM rotation stay with `hearth account alias` and `hearth mail
dkim rotate` for now.

## The realm's domains

`GET /admin/managed-domains` (domains-list) and `GET /admin/managed-domains/{domain}` (domain-status) read the realm's
domains table (`identity.domains`, docs/domains.md): every domain the realm serves or is bringing in, its owner (an
account, or no user), its registrar account, its state (added, glue-pending, active, removing), the delegation as the
public resolvers 8.8.8.8 and 1.1.1.1 saw it at the last check (`glue`, per resolver, against `expected`: the realm's
nameservers at their public addresses) and the registration as the registrar last said (`registration`: good
standing, status, expiry and days left, transfer lock, auto-renew, WHOIS privacy, its nameservers), with `level`,
`headline` and `words` saying it for a person. `fresh=1` on domain-status asks the two resolvers from the API node at
once, records the answer (a pending domain whose delegation arrived becomes active) and queues the fleet request
`domains.check` for the registrar's half: the API holds no registrar key, a node with the domains feature and the
registrar account takes it within a minute (`request_id`; list-requests shows the result). A signed-in account's
`GET /account/domains` (my-domains) lists the domains it owns, the same rows. Every item carries `uuid` (identity 025;
null before it): the domain's id, which the changes that cannot be taken back carry beside the name (below).

domains-list takes optional query parameters that add up (Hearth::Domains::Query, the admin page's list too): `q` (part
of the name, any case), `state`, `owner` (an address, an id, `none`), `registrar` (an account, `none`), `level` (ok, note,
waiting, problem, unknown, removed), `expires_within_days`, `glue` (`ok` | `bad`), `sort` (domain, owner, registrar,
state, expires, checked; a leading `-` reverses), `limit` (1-10000) and `offset`, and `format=csv` (text/csv, RFC 4180:
domain, owner, registrar, state, state_since, expires, days_left, glue_<resolver> per resolver, auto_renew, locked,
whois_privacy, level, headline, uuid; a cell starting with = + - @ gets a `'` in front; `q` also finds a domain by the
first eight or more characters of its uuid). With none of them the answer is the
one it always was. `total` counts every match before `limit`/`offset`, `counts` the matches per state; `limit` and
`offset` come back when given. Paging and the CSV are what they are for; an ad-hoc question stays a jq over `-j`:
`hearth-cli admin domains ls --registrar pb --sort=-expires --limit 50`, `hearth-cli admin domains ls --format csv >
domains.csv` (a text answer goes to standard output), `hearth-cli -j admin domains ls | jq ...`.

The changes (docs/domains.md "Adding a domain" and after), each on the admin token and audited:

- `POST /admin/managed-domains` (domain-add) `{domain, registrar?, owner?, dry_run?}` -- 201 with the row (`item`), the
  steps and `request_id`: the realm serves the zone and takes the mail within a minute, and the one registrar write (the
  nameservers to the realm) is the fleet request `domains.set-glue` for the node that holds the registrar account, made
  once the realm's nameservers answer for the zone. `registrar: "none"` makes no registrar call, ever: a test domain,
  shown as TEST (no registrar). A domain goes into a certificate bundle only once it is active. A removed domain may be
  added again (it comes back new). `dry_run: true` answers the steps (200) and writes nothing. Never a purchase (domains-buy is).
- `PUT /admin/managed-domains/{domain}/owner` (domain-assign) `{owner: address | id | "none"}` -- the owner and the
  catch-all `@<domain>` in one step; with no user, mail to the domain is refused at RCPT ("Nobody receives mail at
  <domain> here: the domain has no owner in this realm").
- `PUT /admin/managed-domains/{domain}/nameservers` (domain-set-glue) `{to: "suite" | "registrar", confirm: <domain>, id: <uuid>}`
  (`uuid` is taken for `id`; both must be the domain's, 400 otherwise -- the refusal never names the id)
  -- 202: setCustom or setDefault, queued as `domains.set-glue`; the row's `pending` shows it until it is made (or
  refused, with `pending.error`). The realm's own domain's glue stays with `hearth registrar glue`.
- `DELETE /admin/managed-domains/{domain}` (domain-remove) `{confirm: <domain>, id: <uuid>, force?, restore_registrar_dns?}` -- 202,
  state `removing`, a tombstone (identity 023): refused while an account has its own address at the domain (named);
  a domain a node's config names is removed all the same (the tombstone overrules the config, and the import does not
  bring it back). The addresses at it go, mail is refused ("<domain> was removed from this realm"), the zone is dropped
  once the public resolvers no longer send the domain here (`force`: at the next check; state `removed`), it leaves its
  certificate bundle at the next renewal; `restore_until` says until when it can be restored. No registrar call unless
  `restore_registrar_dns` -- refused for a TEST domain and for a registration not in good standing (expired: nothing
  to hand back). Mailboxes stay. A domain only a config names has no row and no id yet: `sudo hearth domains import`
  records it first.
- `POST /admin/managed-domains/{domain}/restore` (domain-restore) -- the removal undone within its time
  (features.domains.keep_days, 14): the state it had, the mail, the zone, the DKIM keys, the addresses at it.
- `POST /admin/managed-domains/{domain}/buy` (domains-buy) `{registrar?, years?, confirm?, cost?, quote_id?}` -- 202:
  queued as `domains.buy` for the domains vip holder with the registrar account (the API holds no key). A dry run unless
  `confirm` (the domain), `cost` (the registrar's price in dollars, as the dry run said it) and `quote_id` (the dry run's
  quote: a uuid good for 15 minutes and one order of that domain at that account at that price, identity 025) are all
  given; `GET /admin/managed-domains/{domain}/buy/{request_id}` (domains-buy-status) answers the request's `state`,
  `result` (its words), `ready`, `price` and `quote_id` once the holder has answered. The holder makes the
  order only behind every guard of docs/domains.md "Buying a domain" (a ceiling, `features.domains.buy.max_usd`, 0 = off;
  the registrar's own price; not premium; the TLD registrable by API; one at a time; the Idempotency-Key in the
  database first, so asking again never orders twice). The answer: `dry_run`, `request_id`, `price` and `order_id` from
  the purchases recorded for the domain (null before any), `purchases`; the result in words is in list-requests.

hearth-cli: `admin domains add <domain> [--registrar] [--owner] [--dry-run]`, `admin domains assign <domain> <owner>`,
`admin domains set-glue <domain> <to> --confirm <domain> --id <uuid>`, `admin domains remove <domain> --confirm <domain>
--id <uuid> [--force] [--restore-registrar-dns]`, `admin domains restore <domain>`, `admin domains buy <domain>
[--registrar] [--confirm --cost --quote-id]`, `admin domains buy-status <domain> <request_id>` (MCP: the tools
`domains-buy`, `domains-buy-status`, an admin token); the mail domains' counts and DKIM keys are `admin domains
mail`. `admin domain <d>` (show-domain) is one domain whatever the realm knows of it: its status from the table
(`managed`) and, for a mail domain, the counts, DKIM and DNS block; a domain of the table that takes no mail answers
with `mail_domain` false and the reason, never "no such mail domain".

## Billing

`API: in (billing, invoices, billing-checkout, billing-customers)` -- the realm's paid add-ons through Stripe
(`docs/billing.md`), on a realm whose API nodes run the `billing` feature. `GET /billing` (billing) is what the account has
and may buy: `subscriptions` as Stripe last said (mirrored from its webhooks and the nightly reconcile), each with its
lines (`product`, `lookup_key`, `quantity` = 100 GB blocks); `entitlements` (`kind`, `quantity`, `state`: active, grace,
paused, ended); `prices` on sale, the yearly one first, with `words` ("$20/year") and `ready` (in Stripe); `applied` is
false in this release -- the purchases are recorded, no limit changes yet. A realm without billing answers the same
fields empty with `enabled: false`. `GET /billing/invoices` (invoices) lists the account's invoices (drafts left out):
number, status, totals in cents, the period, Stripe's page (`hosted_url`) and PDF (`pdf_url`), the lines.

`POST /billing/checkout` (billing-checkout) `{product, blocks, monthly}` answers 201 with a **link** to Stripe's checkout
page (`url`, `session_id`, `expires_at`, the price in cents and in words). **The money guard:** no ability, app token,
script or AI client (MCP) can spend money -- the person opens the link in a browser and confirms there; what was bought
is recorded only when Stripe's webhook says it is paid, never on the redirect back. A read token cannot ask for a link
(403); an app's write token can (the row records which app asked). 400 for an unknown product, a price of that interval
not on sale or blocks out of 1..50; 409 for a price not in Stripe yet; 503 where billing is off or has no key.

`GET /admin/billing/customers` (billing-customers, the admin token) lists the realm's Stripe customers in its mode:
account, customer id, live subscriptions, invoices, what they paid, a link to the customer in Stripe's dashboard.

Stripe's webhook is no ability: `POST /billing/stripe/webhook` on the same address, no token, the `Stripe-Signature`
header checked on the raw body (docs/billing.md "The webhook"); refusals count in `hearth_billing_webhook_refused_total`.

**An API node without billing** hands every billing call -- the abilities and the webhook, the raw body and
`Stripe-Signature` as they came -- to the API of a node that runs **both billing and api** (the relay above, through
`api.<bd>` on that node's own address, sticky per client), marked `X-Hearth-Relayed: 1` so it is never handed on twice.
The answer is that node's. With no such node in the fleet overview the answers are as before (`enabled: false`, 503,
the webhook 404). So billing may run on a pool of its own (`hearth enable api billing` on each member) while the
realm's other API nodes keep answering for it. `features.api.balance: hash` keeps one client on one API node at the edges.

## Devices and notifications

`API: in (devices, device-register, device, device-rename, device-remove, notifications-check, notification-get,
notification-ack, admin-devices, admin-notifications-send)` -- the whole contract is `docs/notifications.md`. A client
names itself at the sign-in: `device` `{uuid, name, kind}` in the body of sign-in and sign-in-second-factor (on the
step that mints the token), or `device_uuid`, `device_name`, `device_kind` beside the code at the login's OAuth token
endpoint; the session (and every token of it), or the app's tokens and their refreshes, belong to that device, and the
answer adds `device` (or `device_error` when it could not be made: the sign-in goes on). `GET /devices` lists the
account's devices (`current` marks the caller's), `POST /devices` makes this one (and ties the calling token to it: a
personal token, or a sign-in from before devices), `PATCH /devices/<uuid>` renames, `DELETE /devices/<uuid>` removes:
its sessions end and its tokens are deleted at once (not for an app's token). A device's uuid is a label the device
made, never a credential.

`GET /notifications?device=&after=&wait=&limit=` (notifications-check) answers what came for the device after the
cursor, one line each (`uuid`, `kind`, `seq`, `summary`, `needs_ack`, the stamps), with the new `cursor` to send back
as `after`; an empty answer carries an ETag, and `If-None-Match` with it answers 304 while nothing came; `wait=1..50`
holds the call until something comes (the long poll; 503 + Retry-After: 5 past 500 waiting calls on one daemon).
`GET /notifications/<uuid>` has the payload, `POST /notifications/<uuid>/ack` acknowledges it (idempotent; another
device's is 404). The device is `device` (its uuid) or, left out, the calling token's. The administrator's:
`GET /admin/accounts/<id>/devices` and `POST /admin/accounts/<id>/notifications {kind, payload, device}`. hearth-cli:
`devices ls|show|rename|rm|register`, `notifications check [<device>] [--after] [--wait]`, `notifications get <uuid>`,
`notifications ack [<device>] <uuid>` -- `login` names the profile's own device by itself (a uuid derived from a seed
of the box's and the realm's base domain), and check/ack default to it.

## App passwords

`API: in (app-passwords, app-password-create, app-password-rename, app-password-revoke, app-passwords-require,
admin-app-passwords, admin-app-password-revoke)` -- the contract is `docs/login.md` "App passwords". `GET /app-passwords`
lists the account's (id, name, `scopes` of mail/calendar/contacts/files, `device` {uuid, name} or null, made, last used
with the address and the service, revoked; `all=1` the revoked ones too) and `policy`: `state` off|grace|on (off for every account by default: nothing is required unless the owner opted in or the
realm set `app_passwords_enforce`), `required`,
`why` (opted_in, second_factor, realm), `since`, `main_password_until`, `opted_in`, `words` (the sentence the account
page shows). `POST /app-passwords {name, scopes, device}` answers 201 with the password ONCE in `password`
(`xxxx-xxxx-xxxx-xxxx`) and `Cache-Control: no-store`; nothing else ever carries it, and no answer carries its hash.
`PATCH /app-passwords/<id> {name}` renames, `DELETE /app-passwords/<id>` revokes, `PUT /app-passwords/required
{required: true|false}` is the account's own requirement (the main password refused on those programs at once). With
a second factor enrolled, create and required take a fresh code in `code` (`Hearth::Identity::StepUp`, purpose
`app_passwords`: 400 without, 403 wrong, 429 too many). An app's token (OAuth) may not create, rename or revoke one nor
change the requirement (listing is fine); create and required are no MCP tools. The administrator's: `GET
/admin/accounts/<id>/app-passwords` and `DELETE /admin/accounts/<id>/app-passwords/<pid>` (never a secret). hearth-cli:
`app-passwords ls`, `app-passwords create <name> [--scopes mail]... [--device <uuid>] [--code]`, `app-passwords rename
<id> <name>`, `app-passwords revoke <id>`, `app-passwords require true|false [--code]`, `admin accounts app-passwords
<id>`, `admin accounts app-password-revoke <id> <pid>`. An app password never signs in to the API: `sign-in` with one
is a wrong password.

## The Vault

`API: in (vault-status, vault-list, vault-grant, vault-revoke)` -- the contract is `docs/vault.md`. Whether an account *may*
turn a Vault on, not whether it did. `GET /vault` (any signed-in account) answers `{available, available_until, enrolled}`: the
same three fields the account answer carries as `vault` -- `available` and `enrolled` are booleans, `available_until` an ISO
8601 time or `null` (`null` with `available: true` = no end); `enrolled` is always `false` until enrolment exists. The
account answer (`GET /account`) also carries `realm_name` (a string: `realm_name`, else `theme.product`, else the base
domain) and, in `app`, `entry_code` `{default_timeout_minutes, max_timeout_minutes}` (whole numbers, 15 and 40320 by
default; the phone app's Entry Code reads them). The administrator's (second factor, the admin token): `GET /admin/vault`
lists the grants newest first, paged (`limit`, `offset`, `active=1`; `total`, `realm_default`), with `account=<address or
id>` only that account's and its `status` (availability now and `enrolled` yes/no: nothing else of an enrolment is
visible); `POST /admin/accounts/<id>/vault {for, note}` answers 201 with the `grant`, the new availability and `said`
(`for` is minutes or units `y mo w d h m`, `0` = no end; 400 with the reason for anything else); `DELETE
/admin/accounts/<id>/vault` ends every running grant (`revoked`: how many). Audited (`vault.granted`, `vault.revoked`).
A realm without `identity/034` answers 503 to the admin abilities. hearth-cli: `vault status`, `admin vault ls [--account
<a>]`, `admin vault grant <account> --for 30d [--note ...]`, `admin vault revoke <account>`; operator: `sudo hearth
account vault grant|revoke|list|status`.

## The reference

The records are the documentation, and the reference is **per login, behind the token**: every page
answers only to a call that carries `Authorization: Bearer <token>` (any scope -- a read token is
enough; without one, `401 {"error": "not signed in"}` like any ability) or, for a browser, the realm's
session cookie (the login sets it for every site of the base domain), and what it lists is what the
account may use. An account holding the admin role gets everything; everyone else gets the user
abilities, and an admin ability's page does not exist for them (404). Nothing of it is public; what
answers without a token is `/healthz`, the `.well-known` OAuth documents and the abilities for anyone
(sign-in, refresh, accept-invitation).

**The files.** `hearth api docs` -- and every `hearth apply` -- writes both sets from the records into
`/var/lib/hearth/api/docs` (the full one at the top, the user one under `user/`); the daemon picks the set
by the account and serves the file as it is:

```
https://api.<bd>/getting-started.md   the three ways in (curl with HTTP Basic, hearth-cli, an app or a Claude over OAuth/MCP), the Bearer
                                      header and the one-token-everywhere rule, 401 -> refresh, the scopes and the admin token, the limits,
                                      the statuses
https://api.<bd>/llms.txt             one line per ability -- title, method, path, who, its hearth-cli words, its MCP tool, a link to its
                                      page -- what an AI client reads first
https://api.<bd>/<id>.md              one page per ability: who may call it (role, scope, the admin token), every parameter with its type,
                                      whether it is required and an example, the request body and the example answer, the errors it
                                      answers, the notes, and four worked examples written from the record -- cURL, hearth-cli, Perl
                                      (Mojo::UserAgent) and the MCP tools/call (or why the ability is no tool)
https://api.<bd>/reference.md         every ability on one page;  /reference.json  every record as data, with its examples, its
                                      hearth-cli command, its MCP tool and the errors
https://api.<bd>/apps-and-ai-clients.md   OAuth 2.1 for an app or a Claude, and the MCP server (below)
https://api.<bd>/skill/SKILL.md       a Claude Code skill: look every call up here before writing it, the families, when to use MCP
                                      instead (allowed-tools: Bash(curl:*), Bash(hearth-cli:*) -- WebFetch cannot send the header)
```

The examples name `you@example.com`, `$TOKEN` and, on an admin ability, `$ADMIN_TOKEN` (the one-hour admin
token), never a real address or token; a body that carries a password (sign-in, the password change, the
administrator setting one) is read from a file of mode 0600 in the cURL and the Perl, never written on the
command line. The hearth-cli line is the exact command for the ability -- `hearth-cli blocks add
deals@you.example.com`, `hearth-cli drive ls Photos --viewable 1 --all 1`, `hearth-cli admin fleet show` -- made
by `Hearth::API::CLI`, hearth-cli's own mapping (`cli/hearth_cli/abilities.py`: NAMES and ARGUMENTS) in Perl,
word for word; `t/63-api-reference.t` runs the Python module over the same records and fails when the two
differ, so a renamed command reaches the pages or breaks the build. An ability hearth-cli covers with a built-in
says so (`hearth-cli login`, `hearth-cli 2fa status`; the refresh and the admin step-up happen by themselves).
The MCP section names the tool (the ability's id) and a `tools/call` body filled from the examples, or why there
is none: an ability for anyone, the auth group (the account's own doors), bytes in or out. A page whose ability
is gone is removed at the next apply, in either set. `GET /api/v1`, the live index, is behind the token as well
(the catalogue too: 401 without one, the account's abilities with one, like `llms.txt`), and is what hearth-cli
builds its tree from.

**The pages, in a browser.** The daemon renders the same records as HTML, in the realm's look (`docs/theme.md`:
the shared skin, the header with the launcher and the account menu), for a browser that carries the session
cookie or a bearer -- `Accept: text/html` tells a browser from curl; a browser without a session is sent to the
login and back. `https://api.<bd>/` (and `/reference`) is the reference as one page: a side nav with a search box
over ids, titles and paths (plain script, inline; nothing is fetched from outside the realm; on a phone the nav
is a drawer behind an Abilities button, with the search box in the bar beside it) and a table of
contents by family, every ability a section that opens on its parameters, answer, errors and notes with the
four examples in tabs (cURL, hearth-cli, Perl, MCP) and a Copy button; `/reference/<id>` (and `/<id>`) one
ability on its own; `/getting-started` and `/apps-and-ai-clients` the prose pages rendered from their Markdown.
The role filter is the one the files have -- an administrator sees the `admin` family marked *needs the one-hour
admin token*, a plain account does not -- and the HTML is rendered live from the records, never from the `.md`
files and never written to disk, so the two cannot drift: Markdown stays the source. `Cache-Control: private,
no-store`, `Vary: Accept`.

**`developer.<bd>`.** The address the reference had before Hearth is a second site of the api feature: every
path answers `301 https://api.<bd>/` -- the front page, not the same path (an old page's name means nothing
here) -- so an old link lands on the reference. One more site record (`http_sites`), so the dns feature gives
it an A record and the certificate bundle learns the name at the next apply, as for every site; it yields to a
site of the config on the same name. The web feature's redirect sites take `keep_path => 0` for this (the
default keeps the path, as `mail.<bd>` -> webmail does).

**The account page's API section** (`docs/login.md`, "The API"): `account.<bd>/api`, behind the session
like the rest of the account page, renders the same records for the signed-in person -- the abilities
they may use, grouped as `llms.txt` groups them, each opening on its page (parameters, the four examples), the
admin group marked *needs the one-hour admin token* for an administrator -- with the way in: `sudo apt
install hearth-cli` from the realm's apt source (`features.api.apt_source`, above; when unset, the line
the node itself installed hearthd from, read from `/etc/apt`: the entry whose package list carries
hearthd, else the first that is not the distribution's), the key the line names (`apt_key_url` when
set, else named for the administrator to hand over), `hearth-cli login <email>` (`--ca` on a realm that
signs with its own authority), a token from a shell, the Claude Code skill fetched with the token, and
links to the reference in a browser (*the API reference, as you*) and the apps page. Getting started
carries the same install block. The login daemon loads `Hearth::API::Abilities` and `Hearth::API::Reference`
for it and asks the API daemon nothing.

## hearth-cli

The command-line client, its own package `hearth-cli` built from `cli/` in the repo with hearthd (one
`dpkg-buildpackage` makes both; the release publishes both `.deb`s). Python 3, on purpose the one part of
Hearth that is: a Linux user can read it, change it or take it apart for a tool of their own, and it calls
the same API anyone may. Install it from the realm's apt source (the one hearthd comes from):

```sh
sudo apt install hearth-cli
hearth-cli login you@example.com                  # the password is asked for; the profile example.com is made
hearth-cli whoami
hearth-cli account show
hearth-cli blocks add deals@you.example.com
hearth-cli -j sessions list | jq -r '.items[].client'
hearth-cli drive put --dir Photos a.jpg b.jpg       # streamed up; a folder goes up whole
hearth-cli drive get Photos/a.jpg -o a.jpg          # a file answer is saved; -o - for a pipe
hearth-cli mail send --to ann@example.com --subject "The plan" --text @plan.txt
```

**The tree is the index.** `hearth-cli` reads `GET /api/v1` -- with the account's token, right after `login`
(and on `hearth-cli update`, and by itself when the cached copy is a day old or another hearth-cli version fetched it --
a newly installed hearth-cli shows the new commands at once): the index, like the rest of the
reference, answers a bearer token alone and lists the abilities that account may use, so an administrator's tree
has the `admin` group and a plain account's has not, and before a sign-in only `login`, `profile` and `--help`
are there (the help says `sign in first: hearth-cli login <email>`) -- and turns every ability into a subcommand,
grouped by what it is about: `account show|set|activity`, `addresses list`, `blocks list|add|remove`, `footer show|set`,
`sessions list|end|end-others`, `tokens list|create|revoke`, `password change`, `invitation accept`; the apps
through the API, `drive ls|tree|show|find|get|put|mkdir|mv|rename|rm|trash|restore|destroy|empty-trash|shares|share|
unshare|grant|revoke-grant|shared|zip`, `notes ls|new|show|edit|rm|restore|versions|notebooks|export`, `search <words>
[--in <source>]`, `mail boxes|ls|read|attachment|send|mv|flag|rm|usage`, `cal ls|mkcal|setcal|rmcal|events|show|new|edit|rm|invite|rsvp|invitations|answer|settings|set|suggestions|save-suggestion|dismiss-suggestion|import|imports|import-status`
(`cal new "Dentist" --start 2026-01-20T16:00 --calendar family`; `cal events --from 2026-01-01 --to 2026-01-31`; `cal rm family 7f3a9c.ics
--recurrence-id 20260121T090000` takes one occurrence out; `cal new Lunch --start 2027-02-10T12:00 --attendees ann@example.org --attendees bob@example.net --alarms 15`
mails the two the invitation; `cal edit family 7f3a9c.ics --to-calendar work` moves it; `cal rsvp family 7f3a9c.ics accepted` answers an
invitation in your calendar; `cal invitations` and `cal answer 7 accepted` for the ones from this realm; `cal setcal family --color '#2E8B57'`,
`cal rmcal old --confirm true`; <!-- BEGIN calendar import -->`cal import export.zip --wait` streams a
calendar file up and, when the server queued it for the background, polls `cal import-status` every two seconds until the counts
are in; `cal import family.ics --calendar family --replace`; `cal imports` is the table of the account's imports<!-- END calendar import -->), `contacts books|ls|show|new|edit|rm|trash|restore|labels|label|unlabel|star|unstar|vcard|import|imports|import-status|import-cancel|import-failed|export`
(`contacts new --given Ann --family Other --emails ann@example.com --labels Friends`; `contacts label <uid> Work Friends`; `contacts import contacts.vcf --wait` (the file streamed as a multipart part; a big one is followed with
`contacts import-status` every two seconds; `@contacts.vcf` still works); `contacts imports`, `contacts import-cancel <id>`,
`contacts import-failed <id> -o failed.vcf`; `contacts export --format csv -o contacts.csv` (vcf by default, csv, md; to standard output without -o);
`contacts vcard <uid> -o ann.vcf`), Merge & fix as `contacts dups [--tier sure|likely|ai|all]` (a table: keep, drop, tier, why), `contacts merge <keep> <drop>`,
`contacts merge-all [--tier sure|likely] [--yes] [--wait]` (a built-in: shows the pairs and asks first; `--wait` follows a background run), `contacts merges`, `contacts merge-status <id>`, `contacts merge-cancel <id>`, `contacts not-dups <a> <b>`, `contacts merge-suggest <a> <b>`,
`contacts ai-consent [--agree|--withdraw]` (a built-in: prints the notice and asks before agreeing); and for an administrator `admin accounts
list|show|invite|status|password|grant-role|revoke-role|limits|delete`, `admin fleet
show|node|problems|features|certificates|backups|mail|upgrades`, `admin requests list|add|cancel`, `admin activity`, `admin domains ls [--state <s>] [--owner <address|none>]`, `admin domains status <domain> [--fresh]`, `admin domains mail [--check 1]` (the mail domains' counts and DKIM; it was `admin domains` before the realm's domains came), `admin domain <domain>`, `admin 2fa-lifetime show|set [<minutes>] [--default]`; `account domains` lists the domains an account owns; `billing show|invoices|buy <product> [--blocks N] [--monthly]` (buy prints a link to Stripe's page, never a charge) and for an administrator `admin billing customers [--q <text>]`.
A placeholder in the path (`{address}`) is an argument, a required body field is one too (`blocks add <address>`),
the other fields and the query parameters are `--name value` options (`admin accounts list --q ann`), a password
is asked for at the prompt, `--body '{...}'` sends a raw body and `--body-file <path>` reads one from a file. Two
small tables in `cli/hearth_cli/abilities.py` name the ids that would read badly as commands and the few whose
arguments the rule would spell badly (`search <words>`, `drive mv [<paths>...] <to>`, `mail send --to a@b --to c@d`);
an id they do not know is placed by its path, so an ability a newer hearthd adds is a command without a new
hearth-cli. The index is cached per profile
(`~/.cache/hearth-cli/<bd>.json`); `cli/abilities.json` is the copy of the server's full registry the package
ships, from which the man page is generated at build time and from which a record an older hearthd (0.92 and
before) lists without `params` takes them -- never the tree itself, so nobody sees a command their account has
not; `t/64-cli-abilities.t` keeps it equal to the server's (`UPDATE_CLI_ABILITIES=1 prove -l t/64-cli-abilities.t`
rewrites it after a change to the abilities -- the test fails until it is).

**Profiles.** One per realm, named after its base domain, in `~/.config/hearth-cli/config.yml` (mode 0600: the
API's address, the email, a CA file for a realm with its own CA -- `hearth-cli login --api https://api.example.com
--ca /etc/hearth/ca/ca.crt you@example.com`); `hearth-cli profile list|use|remove`, `-p <bd>` for one command,
`HEARTH_CLI_PROFILE` in the environment. Nothing is guessed: with no profile in use a command says so.

**Tokens.** `login` sends the password as HTTP Basic to `/auth/login` (never on the command line; with no terminal
it is read from standard input, one line, so a script feeds it from a file of mode 0600) and keeps the pair in
`~/.config/hearth-cli/tokens/<bd>.json`, mode 0600, never printed (`-j login` answers `{ok, email, profile, api,
roles}`). A 401 is refreshed once through `/auth/refresh` and the call sent again; a dead refresh token ends with
`signed out: hearth-cli login`. `logout` ends the session and drops the file; `whoami` is the introspection.

**The admin step-up.** An ability of `who: admin` runs on the one-hour admin token. When none is held, or it is past
its hour, the command asks `authenticator code:` (a recovery code works too), posts `/auth/admin-token` with the
sign-in token, keeps the admin token beside the others (`admin_token`, `admin_expires_at`) and runs; the next admin
commands use it until it runs out; `hearth-cli admin status` says how long it has left. An administrator without a
second factor is told to enrol one: `hearth-cli 2fa enrol` prints the key, the otpauth URI, a QR code in the
terminal when `python3-qrcode` is installed, and the ten recovery codes, shown once; `2fa confirm <code>` turns it
on; `2fa status`, `2fa disable`. Against a server whose index has no `/auth/admin-token` (a hearthd before the second
factor) no code is asked for: an admin command is sent with the sign-in token and the server's answer is relayed as
it is (`needs an admin token`).

<!-- BEGIN calendar import -->**Switches and options of its own.** Two more small tables beside NAMES and ARGUMENTS: `FLAGS`
names a body field that is a switch on the command line (`cal import --replace`: no value, true when given, nothing sent
otherwise) and `EXTRA_OPTIONS` an option of hearth-cli's own that is no field of the record (`cal import --wait`); `ONE_FILE`
names a multipart command that takes one local file as the part `file` (`cal import`, against `drive put`'s many files and
folders). `Hearth::API::CLI` mirrors all three, so the reference's usage lines show `[--replace] [--wait]` as the help does.<!-- END calendar import -->

**Files and prose.** A body parameter the record types `file` (the send's attachments) is `--attach <path>`, repeatable,
on a command that is not an upload: the call then goes up as `multipart/form-data`, the other fields as form fields (a list
repeated) and every file as a part named after the parameter (`mail send --to ann@example.com --subject Menu --text @body.txt
--attach menu.pdf`). An ability whose answer is a file -- `drive get` (the bytes of `/drive/file`), `drive zip`,
`mail attachment`, `notes export`; anything the server answers with a `Content-Type` that is not JSON or a
`Content-Disposition: attachment` -- is streamed to a file, never held in memory: `-o <path>` says where, else the
name the server gives in `Content-Disposition` goes in the current directory (never over a file that is there),
and `-o -` writes the bytes to standard output for a pipe; one line says `saved <name> (<size>)` (`-j`: `{saved,
bytes, content_type}`). `drive put [--dir <folder>] <file or folder>...` streams local files up as multipart with
the length told up front (`dir`, `file`..., and for a folder `tree=1` with every file under its path and `folder=`
for an empty one, as the drive's page sends a dropped folder), in requests of at most 48 MB of files -- the API
takes bodies of 64 MB -- and adds the answers up: `uploaded 3 files (2.1 MB) to Photos, 1 folder made`; a skipped
file is named and the exit status is 1. A file over 60 MB (every file with `--chunked`) goes up in parts after the
batches: `drive-upload-start` with the folder, the name, the size and the file's SHA-256, one raw `PUT` per part of
`part_size` bytes (a part the connection dropped is sent once more), `drive-upload-finish`; the progress goes to
standard error (`big.bin: part 2/4 sent (64.0 MB of 100.0 MB)`), the summary says `; 1 in parts`, and `-j` lists the
finished rows under `chunked`. The first progress line names the upload id and the line that resumes it; a part the
server refuses (or a Ctrl-C) names the part and prints `hearth-cli drive put --resume <upload_id> <file>`, and the
server keeps the parts a day: the resume asks `drive-upload-status`, refuses a local file of another size or SHA-256, sends
only the missing parts and finishes (`resumed: 2 parts sent now`). Against a realm whose API has no upload in parts the file goes whole in one request (`--chunked` is
refused in words). A field of prose (`mail send --text`, `notes new|edit --body`) takes
`@file` for a file's contents or `-` for standard input in place of the words; a field that takes several values
is repeated (`--to a@example.com --to b@example.com`) or listed as arguments (`drive mv [<paths>...] <to>`; the paths may be
left out where `--ids` names the items). On the
notes commands `--body` is the note's body, so the raw JSON body is `--body-file` alone there.

**Output and errors.** A table by default (a list's items as rows, the envelope's `total` underneath -- a list of
messages shows uid, date, from and subject, a list of files name, size and kind, `-j` has every field; an envelope
whose list goes by another name, the notes' `{notes: [...]}`, reads the same way, and a search answer is one table
per source); a single thing as its facts, nested ones as `limits.mail.limit_mb`, a text of several lines (a note's
body, a message's text) last as a block; yes/no, `-` for null, a size as `1.2 MB`), `-j` the server's JSON as it
came. An error is one line on stderr in the server's words (`-j`: `{"error": ...}`); exit 1 on an error, 2 on a
command line that could not be understood, 130 when interrupted.

**Completion and the man page.** `/usr/share/bash-completion/completions/hearth-cli` registers argcomplete, so
profiles, groups, commands and options complete from the live tree (the cached index; nothing is fetched on a tab).
`man hearth-cli` has the synopsis, the profiles, the tokens, the step-up, every group with its commands and their
parameters (generated at build time from `cli/abilities.json` by `cli/mkman.py`), the files, the environment, the
exit codes and examples. Tests: `cd cli && python3 -m pytest -q` runs against a fake API in-process (the sign-in,
the refresh, the step-up, the generated commands, the rendering, the completion, the man page, and the drive, notes,
search and mail abilities with a multipart parser for the uploads and attachments for the downloads); the Debian
build runs them too.

## Limits

- Bodies up to 64 MB (`client_max_body_size`, for the uploads the relay carries to the drive).
- **A request limit per client address, kept by nginx** (`docs/web.md`, "Rate limits"): 20 requests a second
  with a burst of 60 on the whole site, and on `POST /api/v1/auth/login` 5 a second with a burst of 10 on top --
  guessing a password is the one thing worth hammering. `GET /api/v1/mail/recipients` has 10 a second with a burst of 30
  on top, and its location writes no access log (the words typed; "Recipient suggestions", above). A client over its rate is answered **`429`** with the JSON
  body `{"error": "too many requests"}` by nginx itself, before the daemon sees the call; the site's error log
  names the client (`limiting requests, excess: ... by zone "hearth_api"`). Behind the edges the address is the
  client's own (the PROXY protocol). The count is each node's own: behind the edges a trio of API nodes lets a client
  through at three times the rate before any one of them answers 429 -- the limit guards a node, the sign-in
  throttle (per account and per client, in the database) guards the accounts. The zones live in `/etc/nginx/conf.d/hearth-limits.conf`, written by the web
  feature on apply.
- The sign-in throttle, above: ten failures in fifteen minutes from a client, fifty for one account from every client
  (the realm's Sign-in security settings, docs/login.md "Brute force"), and the next attempts are refused (`429`,
  `Retry-After` the window) until they age out.
- **Refused tokens are counted and recorded.** A credential that opens nothing (no such token, expired, its
  session ended) is one journal line, one step on the daemon's counter `hearth_api_refused_total`, and an
  `identity.audit` row `token.refused` -- the client's address and the first six characters of the credential's
  SHA-256 (a prefix of the id `hearth api tokens` lists a personal token by), never the credential -- written at most
  **once a minute per client address**, so a scan that sends thousands leaves a line a minute, not a table
  (`sudo hearth account audit` shows them). The throttle's refusals step `hearth_api_signin_throttled_total`. The
  shipped alert rules read both: `ApiTokenRefusals` (more than 60 refusals in ten minutes on one node) and
  `ApiSignInThrottles` (more than 20 throttled sign-ins in ten minutes), `docs/metrics.md`.
- One Mojolicious daemon process, like every Hearth daemon; 48 MB declared.

## The verbs

```
hearth api status | url
hearth api tokens <email> [--json]       the account's personal tokens: id, name, scope, created, last used, expires (never the token)
hearth api tokens revoke <email> <id>    a personal token stops working now
hearth api docs [--to <dir>]             write the reference from the abilities -- the full set and, under user/, the one without the
                                         admin abilities (what every apply does; --to writes a copy elsewhere)
```

`hearth doctor` names what is missing: identity or web not enabled here, the OAuth client `hearth-api`
not registered (an apply makes it once the identity schema has the OAuth tables), a reference not yet
written, a `token_seconds` that is not a number, an `apt_source` that is not an apt line or an
`apt_key_url` that is not a URL; a note when no apt source for hearth-cli can be told (none in the config,
none readable on the node), and a note when the node has no login secret (the second factor's keys are
sealed under it: `hearth export | import` brings it).

## Metrics it exposes

The daemon's own counters (requests by method and status, latency buckets, in flight) at `/metrics`,
read by the metrics node through the web feature as `/_hearth/metrics/api/` on the node's default
server; on the site itself `/metrics` answers 404 (`docs/metrics-exposed.md`). Beside them two of the
API's own: `hearth_api_refused_total` (credentials that opened nothing) and
`hearth_api_signin_throttled_total` (sign-ins the throttle refused), both `{app="api"}`, and, for the billing feature,
`hearth_billing_webhook_refused_total` (Stripe webhook requests refused: a bad or stale signature, no event, the other mode); the alerts
`ApiTokenRefusals` and `ApiSignInThrottles` in the shipped rules read them ("Limits", above).
