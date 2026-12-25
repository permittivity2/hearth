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
token in a file of its own, mode 0600. The administrator's abilities take one token only, the **one-hour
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
                                    # the suite's apt line hearth-cli installs from (the account page, getting-started);
                                    # unset: the line this node installed hearthd from, read from its apt sources
    apt_key_url: https://<where>/apt/<name>.asc   # where the key that line names is published: the install block downloads it
```

## Placement

The site `api.<base_domain>` comes from the module's `http_sites`, with no `auth_request`: the daemon
checks the token itself (nginx's login check is for pages). The dns feature derives its record from the
site, the edge pools the name over every node that has it, the suite's certificate bundle learns the name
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
   applies (ten failures in fifteen minutes per address or account: `429` + `Retry-After: 900`),
   because the daemon counts failures through the same store functions.
   Each refusal is also one line in `hearth-api.service`'s journal, at warn level -- `sign-in failed for
   <address> from <client>`, `sign-in throttled for <address> from <client>` -- the latter only when this
   client's own failures reached the limit, else `sign-in refused for <address> from <client>: the account is
   throttled` -- and a call whose credential
   opens nothing writes `token refused from <client>` (none for a call that sent none): the badips feature's
   rules read them (`docs/badips.md`, "Where to run it").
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
   "expires_at", "scope": "admin"}`: a token of kind `admin`, bound to the same session, good for an hour, no
   refresh (step up again). It is the one token every admin ability takes; `GET /auth/introspect` says `"kind":
   "admin"` and when the hour is up. Without an enrolled app the answer is `403 {"error": "an administrator
   needs a second factor: enrol one on the account page (or POST /auth/second-factor/totp)", "how":
   "/auth/second-factor"}`; a wrong code `401 {"error": "that code is not right"}`, and after five wrong codes in
   ten minutes the account answers 429 with `Retry-After: 600` until they age out. Every step-up is audited
   (`admin.step_up`). A suite that wants no second factor of its administrators sets `features.login.
   admin_second_factor: false`: the admin token is then minted on the sign-in token alone.

   The factor itself through the API: `GET /auth/second-factor` (`required`, `enrolled`, `pending`,
   `recovery_codes_left`), `POST /auth/second-factor/totp` (start enrolling: `secret`, `otpauth`, ten
   `recovery_codes`, shown once; 409 while a confirmed app is enrolled), `POST /auth/second-factor/totp/confirm`
   `{code}` (the app's first code; the factor counts from then), `DELETE /auth/second-factor/totp` (the admin
   token, or `{code}` / `{recovery_code}`).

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
title, method, path, who, scope, summary}]}`. hearth-cli reads it right after signing in and caches it.
 A placeholder in a path shows in braces, `/api/v1/blocks/{address}`,
in the index as on every page, whatever the route spells it (`:name`, or `#name` for a segment that may
hold a dot). `who` is `anyone`, `signed-in` or `admin`. Lists are envelopes,
`{"items": [...], "total": N}`, with `"next"` when there is more. `DELETE` deletes, `PATCH` changes
part of a thing, `PUT` sets a whole setting; `/admin/...` paths are the administrator's, never a
`?user=` overload on a self-service route. Timestamps are ISO 8601, UTC. The address is the subject
of every answer; the numeric account id appears in admin paths only.

Phase 1 (this release) is the door and the account, served from the identity store in-process:

| Area | What |
|---|---|
| auth | sign-in, refresh, sign-out, check-token (introspection), change-password, sessions list/end/end-others, personal tokens list/create/revoke, accept-invitation, the admin step-up (admin-token) and the second factor (second-factor, enrol-totp, confirm-totp, remove-totp) |
| account | the account (address, display name, roles, status, created, recovery address, its own `<local>.<base_domain>`, limits and usage for mail and drive), set display name and recovery address, activity |
| addresses and blocks | the account's own domain and every masked address seen (with its blocked state), the blocks, block and unblock an address, the footer switch (the block link and the reply line in incoming mail -- the reply identity itself is the suite's setting, `features.mail.reply_identity`, with no switch per account) |
| admin | accounts (search, show, invite, status, password or reset link, roles, limits, delete with the address typed), the fleet (overview, node, problems, features, certificates, backups, mail, the hearthd versions), the requests (list, add, cancel: every button of the admin page), activity |

Later phases bring the person's data through the one address -- mail as the person over IMAP/SMTP with
XOAUTH2, the drive, notes and search relayed to their daemons with the account's session, then calendar
and contacts, the admin's mail domains, OAuth 2.1 for apps and AI clients with a consent screen, and
MCP at `api.<base_domain>/mcp`.

**In code**: the records -- id, title, method, path, who, scope, summary, description, params, body,
response, status, notes -- live in **`Hearth::API::Abilities`**, the contract, with no code attached, so
the login daemon can read them for the account page with no API running (`visible(@roles)` is what an
account may use: everything for the admin role, the user abilities for everyone else). At the API
daemon's startup `Hearth::API::Auth`, `::Account` and `::Admin` register them, in that order, with
`$app->ability(%record, handler => ...)` (`lib/Hearth/API/App.pm`: the one way a route is added;
`ability()` prepends `/api/v1`, derives the guard from `who`, keeps the record), each binding the handler
named after the id in its own module: `block-address` runs `Hearth::API::Account::block_address`, and a
record without its sub fails the startup. The tests hold the old reference rule: a route without a
record, or a record whose `who` disagrees with its `scope`, fails the build; no example may carry an
address outside `example.com` or anything that looks like a token.

## The reference

The records are the documentation, and the reference is **per login, behind the token**: every page
answers only to a call that carries `Authorization: Bearer <token>` (any scope -- a read token is
enough; without one, `401 {"error": "not signed in"}` like any ability), and what it lists is what the
token's account may use. An account holding the admin role gets everything; everyone else gets the user
abilities, and an admin ability's page does not exist for them (404). `hearth api docs` -- and every
`hearth apply` -- writes both sets from the records into `/var/lib/hearth/api/docs`: the full one at the
top, the user one under `user/`; the daemon picks the set by the token's account and serves the file as
it is:

```
https://api.<bd>/                    getting-started.md: the token, the Bearer header, 401 -> refresh, the admin token, hearth-cli, the statuses
https://api.<bd>/llms.txt            one line per ability -- title, method, path, who, a link -- what an AI client reads first
https://api.<bd>/<id>.md             one page per ability: who, parameters, example body and answer, notes, a cURL and a Perl example
https://api.<bd>/reference.md        every ability on one page;  /reference.json  the records as data
https://api.<bd>/skill/SKILL.md      a Claude Code skill: ask the person for a token, keep it in a curl config file, look every call up here
                                     before writing it (allowed-tools: Bash(curl:*) -- WebFetch cannot send the header)
```

The files carry `Cache-Control: private` and no CORS header any more (nothing is public). The examples
name `you@example.com`, `$TOKEN` and, on an admin ability, `$ADMIN_TOKEN` (the one-hour admin token),
never a real address or token. A page whose ability is gone is removed at the next apply, in either set.
`GET /api/v1`, the live index, is behind the token as well -- the catalogue too: 401 without one, the
account's abilities with one, like `llms.txt`. What answers without a token is `/healthz` and the
abilities for anyone: sign-in, refresh, accept-invitation.

**The account page's API section** (`docs/login.md`, "The API"): `account.<bd>/api`, behind the session
like the rest of the account page, renders the same records for the signed-in person -- the abilities
they may use, grouped as `llms.txt` groups them, each opening on its page (parameters, examples), the
admin group marked *needs the one-hour admin token* for an administrator -- with the way in: `sudo apt
install hearth-cli` from the suite's apt source (`features.api.apt_source`, above; when unset, the line
the node itself installed hearthd from, read from `/etc/apt`: the entry whose package list carries
hearthd, else the first that is not the distribution's), the key the line names (`apt_key_url` when
set, else named for the administrator to hand over), `hearth-cli login <email>` (`--ca` on a suite that
signs with its own authority), a token from a shell, and the Claude Code skill fetched with the token.
Getting started carries the same install block. The login daemon loads `Hearth::API::Abilities` and
`Hearth::API::Reference` for it and asks the API daemon nothing.

Getting started opens by saying whose accounts this `api.<bd>` serves (addresses under `<bd>` and its mail
domains; an account of another suite signs in at that suite's own api host), and never puts a password or a
token on a command line -- a command line is visible to every process and kept by the shell's history: the
sign-in is `curl -sS -u you@example.com` first (Basic; curl asks for the password), then for a script the
body form, the password read silently into a body file of mode 0600 and sent with `-d @login.json`, the
file removed after; the token goes into a curl config file named with `-K` (the `-H "Authorization:
Bearer $TOKEN"` shape is shown too, as the template the ability pages use). An ability page whose body
carries a password (sign-in, the password change, the administrator setting one) has its cURL and Perl
examples read the body from such a file as well.

## Limits

- Bodies up to 64 MB (`client_max_body_size`, for the uploads a later phase relays to the drive).
- The sign-in throttle, above. A request limit per client address (`limit_req`) wants a
  `limit_req_zone` in nginx's http context, which the web feature has no hook for yet: **a follow-up**
  -- the web feature grows an http-context hook, and the API site gets a zone of 20 requests a second
  with a burst of 60.
- One Mojolicious prefork with the stock worker count, like every Hearth daemon; 48 MB declared.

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
server; on the site itself `/metrics` answers 404 (`docs/metrics-exposed.md`).
