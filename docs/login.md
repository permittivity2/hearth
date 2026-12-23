# login -- sign in with a suite account

`hearth enable login` (needs `identity` and `web` enabled) runs Hearth's login service,
`hearth-login.service`, a small Mojolicious daemon listening on `127.0.0.1:8081` and fronted by the
web feature at `login.<base_domain>`. Signing in with an account from `hearth account` sets one
session cookie (`hearth_session`, HttpOnly, SameSite=Lax, Domain=`<base_domain>`) that every site
under `base_domain` can see; sessions live in `identity.sessions`.

```
GET  /login            the form (?next=/where/to/go -- only relative paths or hosts under base_domain)
POST /login            email + password -> 302 with the session cookie; 401 and the form otherwise
GET  /whoami           {"account_id":1,"email":"...","display_name":"...","roles":["admin"],"expires_at":"..."}
                       from the cookie or `Authorization: Bearer <session id>`; 401 when not signed in
GET  /auth             for nginx's auth_request on a site with `auth: basic` (docs/web.md): the cookie, a
                       bearer token, or HTTP Basic (email + password, what a phone's calendar client sends);
                       200 with X-Hearth-* and X-Remote-User, else 401 with WWW-Authenticate. The sign-in
                       throttle applies; a checked password is remembered 10 minutes (the account's status
                       is read every time); a check is audited as `login.basic`, a wrong password as `login.failed`
GET|POST /logout       ends the session
GET  /healthz          {"ok":true,"hearthd":"0.6.0","db":"ok"}
```

Other services check a visitor by calling `/whoami` with the cookie, or let nginx do it: a web site
with `auth: true` uses `auth_request` against `/whoami` and forwards `X-Hearth-Account`,
`X-Hearth-Email` and `X-Hearth-Roles` to the app (`docs/web.md`). Every sign-in, failure and sign-out
is an `identity.audit` event.

## The account page: `account.<base_domain>`
The login feature brings a second site, **`account.<base_domain>`**, on the same daemon: `/` there is the
account page (nginx answers it with a redirect to `/account`; the sign-in form, `/logout` and the page's
POSTs are the same daemon and the same cookie, which is for every host under `base_domain`). The
launcher's Account tile and the account menu's "Manage your account" go there. The name joins the node
certificate like any site's, and an edge routes it like any other host of the node.
`login.<base_domain>/account` is the same page and keeps working; `/` on `login.<base_domain>` lands there
once signed in. Self-service for the account, in **blocks** -- each a `<details>` with its count in the title,
open when it holds a few rows (eight or fewer), closed with *Show all N* past that, no script behind it; the two
lists carry a **filter box** that hides rows as you type (a small script; the list is complete without it). An
account with 1,600 masked addresses gets a page that is plain HTML with 1,600 rows and one form per list, not
1,600 forms:

- **Your addresses** -- the account's **own domain** explained (`ann@example.com` owns `ann.example.com`: every
  address at it is hers and lands in her mailbox, nothing to set up; `docs/mail.md`, "Every account's own
  domain"), and its **masked addresses** mail has come to (recorded by the click-to-block link's milter, so
  listed while that link is on for the account), newest first, each with *Block*. An administrator's aliases and
  forwards for the account (`hearth account alias`) are listed here too and can be blocked the same way. An
  account whose address is not under one of the mail domains (`base_domain`, `features.mail.domains`) has no
  domain of its own, and the block says so.
- **Blocked addresses** -- the block list, the same partial the click-to-block link's page shows: every blocked
  address with *Unblock*, newest block first, each saying when and where it was blocked from ("blocked 2026-12-23
  14:05 from a message's link", "... on the account page", "... by an administrator"; a row blocked before
  identity 008 or brought over by an import says nothing of that). Blocking writes a paused exact row in
  `identity.aliases` -- Postfix refuses the address at RCPT, the sender sees it -- and every other address at the
  domain keeps working; unblocking resumes the row and clears where it came from.
- **Your domains** -- the domains whose mail reaches the account as a whole: its own domain, and every catch-all
  an administrator pointed at it (a paused one says so and sits in the block list too).
- **Block an address** -- a box for one of yours that is not listed yet (`shop@ann.example.com`). Nobody makes
  aliases here: there is no form for one, by design.
- **The footer link in your mail** -- the per-account switch for the footer the mail feature puts into inbound
  mail: the click-to-block link and the "Reply from the alias" line (below, "The footer link, per account"). Other
  per-account mail switches belong here as they come.
- **Password** -- change it (the current one is required); every *other* session is signed out.
- **Sessions** -- where you are signed in, and "sign out everywhere else".
- The suite's apps are in the header's launcher, as on every page (`docs/theme.md`); an account with the
  admin role also finds the admin page there, and the metrics site when the metrics feature runs somewhere.

```
GET  /                         on account.<base_domain>: 302 to /account (nginx); on login.<base_domain>: /account when signed in, else /login
GET  /account                  the page (sends you to /login?next=/account when signed out)
POST /account/password         current, password, password2
POST /account/block            address (one of yours: at your own domain, an alias, an address your catch-all takes)
POST /account/unblock          address (a blocked one of yours)
POST /account/blocklink        on=1|0 (the footer in your incoming mail)
POST /account/sessions/clear
```
The POSTs are accepted only from a page under `base_domain` (`Origin`, or `Referer`, header), on top of
the SameSite=Lax cookie; anything else gets 403. Every block and unblock is an `identity.audit` event
(`alias.blocked` with `via: page` and the kind of address, `alias.unblocked`).

## The click-to-block link: `login.<base_domain>/block/<token>`
With `features.mail.block_link` on, the mail feature puts a link into every inbound message addressed to an
address at an account's own domain, an alias or a catch-all of an account (`docs/mail.md`, "The click-to-block
link"). The page behind it is the login's, **Manage blocked addresses**, laid out like the old fleet's:
`GET /block/<token>` sends a visitor who is not signed in to `/login` and back **before the token is looked up** (a
stranger holding a forwarded link learns nothing); signed in, it shows

1. the visitor's own addresses among the message's recipients that are not blocked yet, ticked ("This message was
   sent to the addresses below. Untick any you do NOT want to block."), and *Add to block list* -- an alias is paused,
   an address at their own domain or one their catch-all took gets an exact row of its own, paused; their main
   address is named as one that cannot be blocked ("that would stop all of your mail"); an already blocked one is
   not offered (it is in the list below); when every address the message came to is blocked already, the page says
   so instead;
2. **Your block list**: the account's whole block list, the same partial as the account page's *Blocked addresses*
   -- a filter box, *Unblock* per row, and on the rows this link made the line "blocked `<when>` from this message's
   link" (another link's: "from a message's link"; the page's: "on the account page"). So a **second click on the
   same link** shows the address sitting in the list with its Unblock button: the page is the same, the state is
   visible. Unblocking a row brings the address back into the top section, to be blocked again;
3. a *Manage account* button, to the account page.

Signed in as an account the message was not sent to ("guest"), the page says the link is for another account and
offers nothing -- not even the visitor's own block list. Opening the page never changes anything (link
prescanners fetch every URL in a message). `POST /block/<token>` (same origin, signed in, valid link, every chosen
address the visitor's) blocks the addresses and comes back to the page with a notice; `POST /block/<token>/unblock`
(address) resumes a paused row of theirs the same way. The row remembers where the block came from
(`identity.aliases.blocked_at`, `blocked_via` block_link | page | cli, `blocked_link` the token; identity 008) --
the audit log has it too (`alias.blocked` with `via: block_link` and the link's first characters). A link that is
unknown or older than 90 days gets "not valid any more" (404). The page reads `mail.block_links` straight through
the login's database handle, so the mail feature may run on another node; where mail never ran anywhere, every link
is simply not valid.

## Forgot your password? Invitations.
The sign-in form links to `/forgot`: give the address of the account and a one-time link to set a new
password is mailed to it (the answer is the same whether or not the address has an account, and a client
gets five asks per 15 minutes). The link, `login.<base_domain>/reset/<token>`, works once, for
`reset_hours` (2); setting the password through it ends every session of the account. Only the SHA-256 of
a token is stored (`identity.tokens`); expired and spent ones go with `hearth account sessions purge`.

Invitations are the same link with a longer life (`invite_days`, 7): an account made without a password
-- `hearth account invite <email>`, or the admin page's "Invite someone" -- gets a link to set one. Both
the admin page and the CLI can also **mail** a reset link to an existing account, or **show** it for the
admin to hand over by any other channel (`hearth account reset-link <email> [--mail]`).

Mails go out over SMTP to the suite's own Postfix: `127.0.0.1:25` on a node that runs the mail feature,
else `mail.<base_domain>:25` (the mail feature's `hostname`); `features.login.smtp` overrides, `mail_from`
sets the sender (`noreply@<base_domain>`). Not sendmail(1): the daemon runs with NoNewPrivileges, where
Postfix's setgid sendmail cannot queue. A mail that cannot go out is an `identity.audit` event
(`mail.failed`); the page still answers the same, the admin page shows the link instead.

```
GET  /forgot                  the form
POST /forgot                  email -> "if that address has an account, a link is on its way"
GET  /reset/<token>           set a new password (404 for a spent, old or unknown link)
POST /reset/<token>           password, password2 -> set, link spent, sessions ended, back to /login
POST /admin/accounts/link     email, how=mail|show   a reset link (an invitation when the account has no password yet)
POST /admin/accounts/invite   email, name, admin, how=mailPOST /admin/accounts/limit    email, feature=mail|drive, size   the account's mailbox or drive limit: a size, 0, or default
|show
```

## OAuth2 for the suite's own apps: `/oauth/authorize`, `/oauth/token`, `/oauth/userinfo`, `/oauth/introspect`

An app that cannot ride the session cookie (Roundcube: it must sign in to IMAP itself) is an OAuth2
client of the login service. The authorization-code flow and nothing more: a registered client
(`identity.oauth_clients`: id, the SHA-256 of its secret, the one redirect URI it may use) sends the
browser to `/oauth/authorize?response_type=code&client_id=...&redirect_uri=...&state=...`; a signed-in
visitor gets a code at once (5 minutes, usable once), a stranger signs in first (the same session as every
site) and then gets the code. `POST /oauth/token` (`grant_type=authorization_code` or `refresh_token`, the
client's id and secret in the body or as HTTP Basic) answers an access token (`features.login.
oauth_access_seconds`, default 3600) and a refresh token; `GET /oauth/userinfo` with the access token
answers `sub`, `email`, `name`; `/oauth/introspect` (bearer, or `token=` as in RFC 7662) answers
`{"active": true, "username": ..., "email": ...}` -- Dovecot asks this for XOAUTH2 sign-ins. Tokens are
bound to the session that issued them and go with it: one logout, everywhere. Only hashes are stored.

Clients are registered by the feature that needs one (webmail registers `roundcube` at apply); there is
no verb for third parties yet.

## Config

```yaml
features:
  login:
    enabled: true
    listen: http://127.0.0.1:8081   # where the daemon listens; nginx proxies login.<base_domain> to it
    session_days: 30
    smtp: 127.0.0.1:25              # where reset and invitation mails go out (default: see above)
    mail_from: noreply@example.com
    reset_hours: 2                  # a reset link's life; an invitation's is invite_days
    invite_days: 7
```

## How it runs

- Before the unit starts, hearth creates the system group `hearth` and the user `hearth-login`
  (in that group), and makes `/etc/hearth/secrets` 0750 root:hearth and the database password 0640
  root:hearth, so daemons read secrets without being root. The unit is hardened (NoNewPrivileges,
  ProtectSystem=strict, PrivateTmp, ...), restarts on failure, and runs with `MOJO_REVERSE_PROXY=1`.
- **Several login nodes share one secret.** The suite's sessions live in the database, so any login node
  answers any cookie; what is signed per daemon is Mojolicious' own session cookie (the sign-in form's CSRF
  token, flash notices). That key is `/etc/hearth/secrets/login.secret`, made on the first `hearth apply`
  (64 random characters, 0640 root:hearth) and carried by `hearth export | hearth import` with the other
  secrets, so a form rendered by one node behind the edge is accepted by another; an import that replaces it
  on a node whose daemon runs restarts the daemon. Without the file (a daemon started by hand) the daemon
  signs with a random secret of its own and says so in its log; `hearth doctor` notes a missing one.
- After an upgrade of hearthd, `hearth apply` restarts a daemon that still runs the old version
  (`/healthz` reports it) -- and one whose configuration changed since it started: the daemon reads the
  config once, so a new `theme.sites`, a feature enabled on the node (a launcher tile), a changed
  `features.login` block is seen at the next `hearth apply`, which says `restarted hearth-login (its
  configuration changed: theme)` (`docs/modules.md`, "Daemons"; the same for every daemon of Hearth's own).
- Plain HTTP for now: the cookie gets the `Secure` flag as soon as requests arrive over TLS
  (`X-Forwarded-Proto: https`).
- Expired sessions are deleted daily by `hearth-identity-purge.timer` (the identity feature).

## Verbs

```
sudo hearth login status     is the daemon answering, which version, database ok
hearth login url             http://login.<base_domain>/
```

## Brute force
Ten failed sign-ins in 15 minutes for an address, or from one client address, and the login service
refuses further attempts for that address or client with `429 Too Many Requests` (`Retry-After: 900`),
right password or not, until the failures age out. Every refusal is an `identity.audit` event
(`login.throttled`). `features.login.max_failures` sets the number. The count comes from the audit log,
so it holds across restarts and nodes sharing a database.

## The admin page: `login.<base_domain>/admin`
For accounts with the `admin` role (the account page links to it, and so do the Admin tile of the launcher
and the Admin entries of the account menu on every page, which a plain user never sees). Its first section is
**the fleet**: every node this one asks and every feature on it, ok/problem/down, compact, with a link to the
full screen at **`/admin/fleet`** (the Fleet tile; `docs/fleet.md`, "The fleet screen") -- read from the
overview the masters' timer keeps in the suite's database (else the file here, when this node is a master too),
never asked of a node inside a request; the grid says whose it is and how old ("from node-a, 40 s ago"), and
without one the section says so plainly and what makes a master. `/admin/fleet.json` serves the same
structure. Then every account with status, roles and
creation date; add an account (email, name, password, admin role) or invite someone (no password: they set
one through a mailed link, or a link shown to you); disable or enable one (its sessions end); set someone's
password (their sessions end) or mail them a reset link; grant or revoke the admin role. You cannot disable
your own account or take your own admin role from there, and removing an account for good stays a
command (`hearth account deprovision`). The POSTs need an Origin under `base_domain`, like the account
page's. Plain users get 403; signed-out visitors go to the sign-in form and back.

### Limits
Every account's row also shows what its **mailbox** and its **drive folder** hold against their limits -- "mailbox 2.2 GB
of 1 TB", "drive 312 MB of 1 TB" -- with a small form each: type a size (`500M`, `2G`, `1.5T`; `0` or `unlimited` for
none) or `default` and press set. An account over a limit is marked in words and colour (its address in the skin's
error colour, "-- OVER" after the use), since over its mailbox limit it can neither receive nor move mail. Above the
list, read-only, the suite's defaults: `features.mail.quota` and `features.drive.quota` are the mail and drive nodes'
config, so those nodes record their effective default in the database at every `hearth apply` and the page shows
it from there ("not recorded yet" until one has). The login node runs neither feature: it reads `mail.quotas`,
`mail.usage`, `mail.settings`, `drive.quotas`, `drive.usage` and `drive.settings` straight through its own database
handle (`Hearth::Quotas`, the suite's role owns the tables) and writes the quota rows the same way -- Dovecot reads
`mail.quotas` at the next sign-in or delivery, the drive daemon reads `drive.quotas` on every request. A feature whose
tables are not in the database (a suite without mail) shows nothing for it and says "No mail feature in this suite".
The mailbox use is what the mail nodes last recorded (`hearth mail usage`, every ten minutes; `docs/mail.md` "Quotas"),
the drive's the running total the drive daemon keeps (`docs/drive.md`).

## The footer link, per account

When the mail feature's click-to-block link is on anywhere in the suite, the account page offers the block "The
footer link in your mail": one button turns the footer off for that account's incoming mail (audit `blocklink.off`),
another turns it back on (`blocklink.on`). The footer is the click-to-block link and the line "Reply from the alias:
a reply to this message goes out from `<alias>`." (`docs/mail.md`, "The click-to-block link"): the switch covers both,
since an opted-out account's addresses are left out of the message's recipients. Off, the page's list of masked
addresses stops growing too (the link's records are where it comes from); an address can still be blocked by typing
it. Without the mail feature's table in the database the block does not appear.

## Metrics it exposes
The **`hearth`** job (`docs/metrics-exposed.md`): the daemon answers `/metrics` -- requests by method and status
class, a latency histogram, requests in flight, `hearth_build_info` with the hearthd it runs -- and nginx serves it
to `fleet.metrics` alone as `/_hearth/metrics/login/` on the node's default server (by address, any Host), no login.
