# api -- the public API at api.<base_domain>

`hearth enable api` (needs `identity` and `web` enabled on the node) runs Hearth's public API,
`hearth-api.service`, a small Mojolicious daemon (user `hearth-api`, group `hearth`, `127.0.0.1:8087`)
fronted by the web feature at `api.<base_domain>`. It is **the one address anything that is not a
browser page talks to**: a script, a phone app, a laptop's or a phone's Claude, another system. It signs
in and holds a token; reads and changes the account's own things; and, for an administrator, the
accounts, the roles, the limits, the fleet's state and the buttons of the admin page. Everything is
versioned under `/api/v1`, every answer is JSON, every error is `{"error": "plain words"}` with the
status that says what went wrong (the unknown path too: `404 {"error": "no such ability"}`), and
every ability is documented **on the same address** with a ready-to-run example.

Browser apps never carry a token (they ride the login's cookie as before); everything else holds a
token in a file of its own, mode 0600. The daemon reads and writes the identity store in-process --
accounts, sessions, tokens, aliases, blocks, audit: the same `Hearth::Identity::Store` the login and
the account page use -- so it needs `identity` here but not `login`: sessions and tokens live in the
database, and any node with identity can answer.

```
features:
  api:
    enabled: true
    listen: http://127.0.0.1:8087   # where the daemon listens (loopback; nginx proxies to it)
    token_seconds: 86400            # how long a sign-in token lives (a day); the refresh token lives as long as the session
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
token is read -- no cookie, no `?token=`, no HTTP Basic. Three kinds, all in `identity.oauth_tokens`
(migration `identity/010`):

1. **Sign-in tokens.** `POST /api/v1/auth/login` `{email, password}` makes a session, like the sign-in
   page (the audit says `via: api`; the account page's sessions list shows it), and answers `{token,
   refresh_token, expires_in, account_id, email, roles}`. `token` is an access token of the built-in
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
   token revoked by a sign-out has no successor and stays dead. One sign-out ends the session, and
   with it every token hanging off it.
3. **Personal tokens.** `POST /api/v1/auth/tokens` `{name, scope, expires_days}` answers the token
   once; they have no session (a script or an AI client keeps working after the person signs out),
   `last_used_at` is touched at most once a minute, and the account page lists them with a Revoke
   button -- what a person sees when they wonder what still has their account. `hearth api tokens
   <email>` lists them from the terminal; `hearth api tokens revoke <email> <id>` ends one.

**Scopes.** `read` < `write` < `admin`. A sign-in token carries the account's full power -- the person
just typed the password: `admin` when the account holds the admin role at sign-in, `write` otherwise, and a
refresh keeps it; a personal token takes the scope it was made with (`admin` only for an administrator, asked
for with an admin token), the one kind narrowed by choice. An ability says what it needs; the guard
answers `403 {"error": "this token may only read"}` or `403 {"error": "needs an admin token"}` when
the token falls short, `401 {"error": "not signed in"}` with `WWW-Authenticate: Bearer` when there is
no, an unknown or an expired token. Admin abilities need the `admin` role **and** an `admin`-scoped
token: a leaked `write` token of an administrator cannot run the fleet. A suspended or archived account
loses every token at once: the account's status is read on every call.

Every write is audited through the identity audit (`via: api`, and the name of a personal token), so
the Activity pages show API actions like any other.

## The abilities

`GET /api/v1` is the live index: `{"version": "v1", "hearthd": "...", "abilities": [{id, title,
method, path, who, scope, summary}]}`. `who` is `anyone`, `signed-in` or `admin`. Lists are envelopes,
`{"items": [...], "total": N}`, with `"next"` when there is more. `DELETE` deletes, `PATCH` changes
part of a thing, `PUT` sets a whole setting; `/admin/...` paths are the administrator's, never a
`?user=` overload on a self-service route. Timestamps are ISO 8601, UTC. The address is the subject
of every answer; the numeric account id appears in admin paths only.

Phase 1 (this release) is the door and the account, served from the identity store in-process:

| Area | What |
|---|---|
| auth | sign-in, refresh, sign-out, check-token (introspection), change-password, sessions list/end/end-others, personal tokens list/create/revoke, accept-invitation |
| account | the account (address, display name, roles, status, created, recovery address, its own `<local>.<base_domain>`, limits and usage for mail and drive), set display name and recovery address, activity |
| addresses and blocks | the account's own domain and every masked address seen (with its blocked state), the blocks, block and unblock an address, the footer switch (the block link and the reply line in incoming mail -- the reply identity itself is the suite's setting, `features.mail.reply_identity`, with no switch per account) |
| admin | accounts (search, show, invite, status, password or reset link, roles, limits, delete with the address typed), the fleet (overview, node, problems, features, certificates, backups, mail, the hearthd versions), the requests (list, add, cancel: every button of the admin page), activity |

Later phases bring the person's data through the one address -- mail as the person over IMAP/SMTP with
XOAUTH2, the drive, notes and search relayed to their daemons with the account's session, then calendar
and contacts, the admin's mail domains, OAuth 2.1 for apps and AI clients with a consent screen, and
MCP at `api.<base_domain>/mcp`.

**In code** (`lib/Hearth/API/App.pm`): an ability is registered with `$app->ability(id, title,
method, path, who, scope, summary, description, params, body, response, status, notes, handler)`, the
one way a route is added; `ability()` prepends `/api/v1`, derives the guard from `who`, and keeps the
record. `Hearth::API::Auth`, `::Account` and `::Admin` register theirs at startup, in that order. The
tests hold the old reference rule: a route without a record, or a record whose `who` disagrees with
its `scope`, fails the build; no example may carry an address outside `example.com` or anything that
looks like a token.

## The reference

The records are the documentation. `hearth api docs` -- and every `hearth apply` -- writes from them
into `/var/lib/hearth/api/docs`, which the daemon serves as it is:

```
https://api.<bd>/                    getting-started.md: the token, the Bearer header, 401 -> refresh, the statuses, the throttle
https://api.<bd>/llms.txt            one line per ability -- title, method, path, who, a link -- what an AI client reads first
https://api.<bd>/<id>.md             one page per ability: who, parameters, example body and answer, notes, a cURL and a Perl example
https://api.<bd>/reference.md        every ability on one page;  /reference.json  the records as data
https://api.<bd>/skill/SKILL.md      a Claude Code skill: look every call up here before writing it (allowed-tools: WebFetch(domain:api.<bd>))
```

The text files (`.md`, `.json`, `.txt`) carry `Access-Control-Allow-Origin: *`; the API itself sends
no CORS header. The examples name `you@example.com` and `$TOKEN`, never a real address or token. A
page whose ability is gone is removed at the next apply. Pages with the shared theme come later;
Markdown is what a client, and a person in a terminal, wants first.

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
hearth api docs [--to <dir>]             write the reference from the abilities (what every apply does; --to writes a copy elsewhere)
```

`hearth doctor` names what is missing: identity or web not enabled here, the OAuth client `hearth-api`
not registered (an apply makes it once the identity schema has the OAuth tables), a reference not yet
written, a `token_seconds` that is not a number.

## Metrics it exposes

The daemon's own counters (requests by method and status, latency buckets, in flight) at `/metrics`,
read by the metrics node through the web feature as `/_hearth/metrics/api/` on the node's default
server; on the site itself `/metrics` answers 404 (`docs/metrics-exposed.md`).
