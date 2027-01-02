# login -- sign in with a realm account

`hearth enable login` (needs `identity` and `web` enabled) runs Hearth's login service,
`hearth-login.service`, a small Mojolicious daemon listening on `127.0.0.1:8081` and fronted by the
web feature at `login.<base_domain>`. Signing in with an account from `hearth account` sets one
session cookie (`hearth_session`, HttpOnly, SameSite=Lax, Domain=`<base_domain>`) that every site
under `base_domain` can see; sessions live in `identity.sessions`.

```
GET  /login            the form (?next=/where/to/go -- only relative paths or hosts under base_domain)
POST /login            email + password -> 302 with the session cookie; 401 and the form otherwise
GET  /whoami           {"account_id":1,"email":"...","display_name":"...","roles":["admin"],"expires_at":"..."}
                       from the cookie or `Authorization: Bearer <...>` -- a session id, or a token of the realm's
                       API (docs/api.md, "One token everywhere": a sign-in, personal or admin token opens every
                       site as the account; a personal token needs no session); 401 when not signed in
GET  /auth             for nginx's auth_request on a site with `auth: basic` (docs/web.md): the cookie, a
                       bearer (a session id or an API token), or HTTP Basic (email + password, what a phone's calendar client sends);
                       200 with X-Hearth-* and X-Remote-User, else 401 with WWW-Authenticate. The sign-in
                       throttle applies; a checked password is remembered 10 minutes (the account's status
                       and its stored hash are read every time: a password changed anywhere ends it at once); a check is audited as `login.basic`, a wrong password as `login.failed`
GET|POST /logout       ends the session
GET  /healthz          {"ok":true,"hearthd":"0.6.0","db":"ok"}
```

Other services check a visitor by calling `/whoami` with the cookie, or let nginx do it: a web site
with `auth: true` uses `auth_request` against `/whoami` and forwards `X-Hearth-Account`,
`X-Hearth-Email` and `X-Hearth-Roles` to the app (`docs/web.md`). Since the subrequest carries the request's
`Authorization` header, an API token opens such a site too; the app behind it resolves the token again itself
(`Hearth::App::current`), and refuses a `read` token on anything but a GET or HEAD. Every sign-in, failure and sign-out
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
1,600 forms. A **bar at the left** (the admin page's menu, the notes pane's pattern: a column beside the page on
a desktop, a drawer behind a Menu button on a phone) has one item per block with its count; choosing one opens
that block and marks the item, and the address bar's `#blocked` does the same on arrival. The blocks:

- **Your space** (first, `#space`) -- what the account's **mailbox** and **drive** hold and may hold, one row each:
  "2.2 GB of 100 GB used in 4,210 messages (2.2 %)", the skin's progress bar, and under it whether the limit is
  *your own limit* (set by an administrator, or kept from before the default changed -- `docs/mail.md`, "Quotas") or
  *the realm's default limit*, and when the use was counted ("counted 4 minutes ago": the mailbox every ten minutes on
  the mail vip's holder, the drive live from its rows). No limit reads "no limit" with no bar; a mailbox never counted
  yet reads "not counted yet; the limit is 100 GB"; over a limit the row turns the error colour and says what that
  means (no new mail / no uploads until room is made). The bar's item carries the fuller percentage ("2%", or "over").
  A feature the realm does not run is left out; a realm with neither has no block. Read from the realm's database
  (`Hearth::Quotas::space`, the same tables as the admin page's Limits); the API's `account` answer says the same in
  `space` (`docs/api.md`, "Your space").
- **Standing** and **Invites** (`docs/invites.md`) -- the account's score with every change to it and what each band of
  score unlocks; the invites sent with their state, *Withdraw* for one that is out, and how many are left. The box to
  invite someone is at the top of every page.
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
- **Block/Unblock an address** -- one box for an address of yours and two buttons. After two characters the
  page suggests your own addresses (the delivering and the blocked ones, the blocked marked; `GET
  /account/suggest?q=` answers `[{ address, blocked }]`, ten at most); *Block* refuses mail to it from then on,
  *Unblock* lets it through again. Blocking an address that is blocked, or unblocking one that is not, is a plain
  notice, not an error. Nobody makes aliases here: there is no form for one, by design.
- **The footer link in your mail** -- the per-account switch for the footer the mail feature puts into inbound
  mail: the click-to-block link and the "Reply from the alias" line (below, "The footer link, per account"). Other
  per-account mail switches belong here as they come.
- **Password** -- change it (the current one is required); every *other* session is signed out.
- **Security** -- the second factor (below, "The second factor"): set up an authenticator app (a QR to scan, the key
  in letters, one code to confirm), the ten recovery codes shown once, turn it off with a current code, and the last
  step-ups (when, through the API or on the admin page, from where).
- **Recovery address** -- another address of yours that a forgot-password link may be mailed to (identity 010):
  without one it goes to the mailbox here, which is what you may be locked out of when you need the link. An empty
  box clears it; the API's `/account` sets it too. A new address asks for your **current password** (or, with a second
  factor, a current code): a reset link goes there, so a stolen session or token must not be able to point it
  elsewhere (security review 2026-12-30, finding 1).
- **Password** -- the current one, the new one twice, and "Also disconnect apps, revoke personal API tokens and forget
  trusted browsers" ("What a new password ends", below).
- **Sessions** -- where you are signed in (a session the API made says so, with the client's user agent), and
  "sign out everywhere else".
- **Tokens** -- the personal tokens the API minted for your account (`docs/api.md`): name, what each may do (read;
  read and write; administer), when it was made, last used and until; *Revoke* ends one at once. Tokens are made
  through the API itself, signed in with your password, never here.
- **Connected apps** -- the apps and AI clients allowed in through OAuth 2.1 ("Apps and AI clients", below), each
  with *Disconnect*.
- **Get the app** -- the phone app's **connect link** for this account as text with a *Copy* button, the same link as
  a **QR** to scan with the app, one sentence on what the app does (mail, files, notes) and that the password is
  typed on this realm's sign-in page, never in the app, and the store and source links ("The phone app: the connect
  link and the QR", below). Shown while `features.login.app.enabled` is true (the default).
- **API** (`/account/api`, its own page; the item shows when the realm runs the api feature -- here, or on a node
  of the fleet overview) -- the API as this account may use it, from the same records the API daemon registers
  (`Hearth::API::Abilities`; nothing is asked of the daemon): two sentences on what it is, then *Getting started*
  -- `sudo apt install hearth-cli` with the realm's apt line and its key (`features.api.apt_source`,
  `apt_key_url`; `docs/api.md`), `hearth-cli login <your address>` (`--ca` on a realm that signs with its own
  authority, with where the certificate comes from), a token from a shell with curl (sign in as you, the token in a
  curl config file), and the Claude Code skill fetched with the token -- links to the reference in a browser at
  `https://api.<bd>/` (*the API reference, as you*: the same records as pages in this look, with a search box;
  `docs/api.md` "The reference") and to its Apps and AI clients page -- and the abilities grouped as `llms.txt`
  groups them (auth, account, addresses, blocks, settings; **admin** for an administrator only, marked *needs the
  one-hour admin token* with how to get one), each a row that opens on its page: the parameters table, the example
  body and answer, the notes, a cURL and a Perl example, rendered from the reference's Markdown
  (`Hearth::API::Reference`, `Hearth::Markdown`). The page's bar marks *API*; its other items lead back to the
  account page's blocks.
- **Your identities** (`/account/identities`, its own page; the item shows when the realm runs the webmail -- here, or
  on a node of the fleet overview) -- the From lines the webmail offers, each with its name, organization, reply-to,
  Bcc and signature, as Roundcube keeps them (`docs/webmail.md`, "Your identities, over the API and on the account
  page"; the same code and rows as the API's mail-identity-*): the default first, a search box over address and name,
  fifty to a page (an account with 1,600 aliases has 1,600 identities), an *Add* form (an address the account may write
  from -- the page says the rule in one sentence, the aliases counted, not listed), and each row's edit page with
  *Save*, *Make it the default* and *Remove this identity* (not on the default; a removed one is not made again).
- **AI approvals** (`/account/ai`, its own page) -- every use of the realm's AI that needs the person's agreement --
  Ask in the search, the calendar's AI, events proposed from incoming mail, Merge & fix's AI -- each a panel with
  what it sends in a sentence, the full notice behind *Read the notice*, and *I have read the notice: agree* (it
  posts the notice's sha) or *Withdraw*; on a realm without an AI service the page says so and offers no Agree
  (`docs/ai.md`, "Your AI approvals"; the same records as the API's ai-consents and each feature's own page).
- The realm's apps are in the header's launcher, as on every page (`docs/theme.md`); an account with the
  admin role also finds the admin page there, and the metrics site when the metrics feature runs somewhere.

```
GET  /                         on account.<base_domain>: 302 to /account (nginx); on login.<base_domain>: /account when signed in, else /login
GET  /account                  the page (sends you to /login?next=/account when signed out)
GET  /account/suggest          ?q= (two characters or more): your own addresses that contain it, [{ address, blocked }], ten at most
POST /account/password         current, password, password2
POST /account/block            address (one of yours: at your own domain, an alias, an address your catch-all takes)
POST /account/unblock          address (a blocked one of yours)
POST /account/blocklink        on=1|0 (the footer in your incoming mail)
POST /account/sessions/clear
POST /account/recovery         recovery_email (another address of yours; empty clears it)
POST /account/tokens/revoke    id (a personal API token's handle, as the list carries it)
POST /account/second-factor/totp      start enrolling an authenticator app: the page shows the QR, the key and the recovery codes once
POST /account/second-factor/confirm   code (the app's first code): the factor counts from then on
POST /account/second-factor/off       code (the app's, or a recovery code): the app and its codes go
GET  /account/api              the API section: the abilities this account may use, hearth-cli, a token, the skill (signed in)
GET  /account/identities       ?q=&offset=: your identities (the webmail's From lines), fifty to a page
GET  /account/identities/<id>  one identity's form
POST /account/identities/add   email, name (an address you may write from)
POST /account/identities/<id>  email, name, organization, reply_to, bcc, signature, html_signature, default
POST /account/identities/<id>/remove
GET  /account/ai               AI approvals: each use of the AI, its notice, agreed or not
POST /account/ai/agree         use, sha (the notice's, as the page carried it)
POST /account/ai/withdraw      use
GET  /app/connect              ?u=<email>: the phone app's connect page, for anyone (below, "The phone app")
GET  /app/qr                   ?u=<email>: the QR of the connect link, a PNG
GET  /.well-known/assetlinks.json   Android App Links: the app's package and signing fingerprints, or []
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
password is mailed to it -- or to the account's **recovery address** when one is set, **confirmed**, and confirmed
7 days ago or more (or the account has a second factor, which the change of address itself needed) (the account
page's "Recovery address"; the mail then says why it came there), since the mailbox here is what the person may be
locked out of. An address someone else pointed the account at with a stolen session or token is not where the link
goes: until it is confirmed and has stood a week the link goes to the mailbox here, and the owner has been told of the
change at once (the review of 2026-12-31, S1). Setting a new recovery address needs the current password on an account
without a second factor (the page's box; `current_password` over the API; hearth-cli asks at a prompt), a fresh code on
one with a factor; clearing it needs nothing. The answer is the same whether or not the address has an account, and a
client gets five asks per 15 minutes. The link, `login.<base_domain>/reset/<token>`, works once, for
`reset_hours` (2); setting the password through it ends every session of the account. A link still out is spent by
every revocation (`revoke_access`: a reset, an administrator's password, "also disconnect", a lock), and a link never
sets the password of a locked, suspended or archived account (the page and accept-invitation refuse with the words). Only the SHA-256 of
a token is stored (`identity.tokens`); expired and spent ones go with `hearth account sessions purge`.

Invitations are the same link with a longer life (`invite_days`, 7): an account made without a password
-- `hearth account invite <email>`, or the admin page's "Invite someone" -- gets a link to set one. Both
the admin page and the CLI can also **mail** a reset link to an existing account, or **show** it for the
admin to hand over by any other channel (`hearth account reset-link <email> [--mail]`). The invitation is
the realm's **welcome mail**: besides the link to set the password it carries the phone app's connect link
and, as an inline attachment (`hearth-connect.png`, with a `Content-ID`), its QR ("The phone app: the connect
link and the QR", below) -- unless `features.login.app.enabled` is false. A reset link carries neither.

Mails go out over SMTP to the realm's own Postfix: `127.0.0.1:25` on a node that runs the mail feature,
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

## Invites and standing

`docs/invites.md` has the whole of it. The login's part:

```
POST /invites/send            address [, back]: the header's invite box, from any site of the realm (CORS with the cookie for the
                              realm's origins; JSON for the box's script, a small page with a link back without it)
GET  /invite/<token>          the invite's page: a name at base_domain, a display name, a password
POST /invite/<token>          the account is made (invited_by the sender, the invited address its confirmed recovery address),
                              signed in, sent to the account page; the link is spent
POST /account/invites/revoke  invite_id: withdraw an invite that is out
GET  /standing                a limited or banned account's page: why, since when, what it means, a box to write to the
                              administrators; a banned account signs in to this page and every other page sends it here
POST /standing/write          text: to whathappened@<base_domain>, three a day, answered at the recovery address
POST /admin/accounts/standing email, standing=limited|banned|good, reason, abuse: Limit, Ban, Reinstate (the admin page)
```

A banned account: `/whoami` and `/auth` answer 401 (`this account is banned`), OAuth gives it no code, its tokens open
nothing (Roundcube's and Dovecot's XOAUTH2 included), the sign-in form sends a signed-in one to `/standing`.

## OAuth2 for the realm's own apps: `/oauth/authorize`, `/oauth/token`, `/oauth/userinfo`, `/oauth/introspect`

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

Clients are registered by the feature that needs one (webmail registers `roundcube` at apply). An app that is
not the realm's own registers itself: the next section.

## Apps and AI clients: OAuth 2.1, the consent page, the connected apps

An app, an AI client or a script that should act as a person **without their password** -- a phone's or a
laptop's Claude talking to `api.<base_domain>/mcp`, a tool someone wrote -- goes through the login service as
the realm's **OAuth 2.1 authorization server** (`Hearth::Login::OAuth`; the client's side of the story is the
reference page `https://api.<bd>/apps-and-ai-clients.md` and `docs/api.md` "Apps and AI clients"):

- **The metadata documents.** `GET /.well-known/oauth-authorization-server` (RFC 8414) and
  `/.well-known/openid-configuration` (the name clients try second) say who the issuer is
  (`https://login.<bd>`), where the endpoints are, that PKCE is S256, the scopes (`read`, `write`,
  `offline_access`), the client auth methods (`none` for public clients, `client_secret_post`/`_basic` for the
  realm's own). The API serves the same document, and its own `/.well-known/oauth-protected-resource` says the
  login is its authorization server. Public, cached five minutes, `Access-Control-Allow-Origin: *`.
- **Self-registration** (RFC 7591). `POST /oauth/register` with a JSON document -- `redirect_uris` (https
  anywhere; plain http on `localhost` / `127.0.0.1` / `[::1]` for a client that listens on the person's own
  machine, as Claude Code does; or a **private-use scheme** of the reverse-domain kind, RFC 8252 7.1 --
  `com.example.app:/oauth2redirect`, what a phone app registers with its system: a scheme of two or more
  dot-separated words, compared case-insensitively and kept in lower case, with or without an authority; plain
  http anywhere else, `javascript:`, `file:`, `data:` and every dotless scheme are refused -- the stock Android
  app registers `com.<its applicationId>:/oauth2redirect`, a fork its own), `client_name`, `client_uri`,
  `logo_uri`, `token_endpoint_auth_method: none`
  (**only public clients register themselves**: a confidential client is an operator's doing), `scope` -- answers
  `201` with a `client_id` (`app_` and 24 random characters). The row is `identity.oauth_clients` of kind `app`,
  with the document kept (`metadata`) and the client address that registered it (`registered_by`). **Ten
  registrations an hour per client address** (`features.login.oauth.registrations_per_hour`), 429 above that;
  **`features.login.oauth.registration: false` turns it off** (403, and the metadata names no registration
  endpoint; `hearth doctor` notes it). A client name is one line of at most 64 characters, shown on the consent
  page as it was given.
- **The authorization request.** `GET /oauth/authorize?response_type=code&client_id=...&redirect_uri=...&scope=...
  &state=...&code_challenge=...&code_challenge_method=S256[&resource=https://api.<bd>/mcp][&prompt=consent]`. The
  redirect URI must be **exactly one of the registered ones** (the scheme case-insensitively, the rest to the
  letter; checked before anything else; a request that fails this is answered with a plain 400 and never
  redirected). A private-use scheme is redirected to like any other: the phone's system hands the code to the app. **PKCE is required** (S256; `plain` is
  refused). The scope is any of the three; none asked for means all three, so a client that asks for nothing --
  many do -- gets a refresh token and may write, and the consent page says so. `resource` (RFC 8707), when
  given, must be the API's address or a path under it. A stranger is sent to `/login?next=` and comes back; an
  API token in place of a browser session is refused (consent is given in a browser, signed in as oneself).
  `login_hint=<address>` (what a phone sends once a connect link named the account) prefills the address on the
  sign-in page when the person is not signed in yet; anything that is not an address is ignored.
- **The consent page.** "Allow <App>?": *<App> asks to act as you@example.com. It would:* one line per scope --
  see your mail, files, notes, calendar and contacts; change them; stay connected -- with what the client said
  of itself (its https address) and its id, **Allow** and **Deny**. Deny sends `error=access_denied` back. Allow
  records the consent (`identity.oauth_consents`: the account, the client, the scopes as a union with any earlier
  consent, when; audited `app.connected`) and sends a **code** (ten minutes, once, bound to the browser session,
  carrying the challenge, the scope and the resource) with `state` and `iss` (RFC 9207). An account that allowed
  this client these scopes before skips the page -- unless the client sends `prompt=consent`. The page is a
  POST from a page of ours (the Origin check every form of the login has), in the realm's look.
- **`prompt=login` and `max_age=0`** (OpenID Connect Core 3.1.2.1; the phone app sends it from its "Forgot it?" path). An
  existing session is **not** used silently: the browser is sent to the sign-in page (the password, and the second factor
  when the account has one and the browser is not trusted: the page's own steps), and only after that a code is issued; the
  consent page still applies as above. The sign-in page sends the person back to the same request with `prompt=login` and
  `max_age` taken out (other prompt words stay) and `reauth=<unix time>` put in: a request with `reauth` is answered only
  from a session made **after** that time (and the time must be under 15 minutes old), so going back to the address with the
  old session asks again instead of skipping or looping. It is not in the RFC 8414 metadata (`prompt_values_supported` is
  OpenID's, not 8414's). An API token cannot do it (403).
- **The tokens.** `POST /oauth/token`, `grant_type=authorization_code` with `code`, `redirect_uri` (as it was),
  `client_id` and `code_verifier`: the code is spent on the first try whatever happens, the verifier must hash to
  the code's challenge, the client and the URI must match; the answer is `{access_token, token_type: Bearer,
  expires_in, refresh_token, scope}`. The access token is an **API token of kind `app`** in
  `identity.oauth_tokens` under the app's client id, **bound to no session** (the person signing out of a
  browser must not disconnect their phone's Claude), with the scope `read` or `write` as consented, good for
  `features.login.oauth.access_seconds` (3600; the realm clients' `oauth_access_seconds` is the fallback).
  `offline_access` in the consent adds a **refresh token** of `features.login.oauth.refresh_days` (90);
  `grant_type=refresh_token` rotates it exactly as the API's own refresh does -- a new pair, the old one spent,
  a lost answer honoured within five minutes (`Hearth::Identity::Store::app_refresh`) -- and each new refresh
  token lives ninety days from then: an app in use never falls off, one left alone does. A consent that is gone
  ends the refresh too. A public client authenticates with its id alone (`token_endpoint_auth_method: none`);
  the realm's own clients still need their secret, and their flow -- no PKCE, no consent page, tokens bound to
  the session -- is unchanged. `POST /oauth/revoke` (RFC 7009) with `token` and the client ends one token (200
  whatever the token was).
- **What the token opens.** `api.<bd>/api/v1` as the account, its MCP server `api.<bd>/mcp`, and every app of
  the realm through nginx's `auth_request` (`Hearth::Identity::Store::api_token_resolve` takes kind `app` from
  any registered client; `GET /auth/introspect` says `"kind": "app"`) -- within its scope, and never the
  account's own doors: every `/auth/` ability but `introspect`, and the recovery address, answer 403 to an
  app's token. On this site too: the account page (`/account`, `account.<bd>`) and the admin page answer an
  app's token `403 {"error": "an app's token may not use the account page or the admin page: ..."}` (the security
  review of 2026-12-30: a write token of an app could post to them, set its own recovery address and reset the password).
  Never the administrator's abilities: those run on the one-hour admin token alone, which no app
  can get. The consent's `last_used_at` moves when a token of the app opens a door (once a minute).
- **Connected apps.** The account page lists what the account allowed -- the app's name, what it may do, since
  when, when last used, how many live tokens, its id -- with a **Disconnect** button (`POST
  /account/apps/revoke`): the consent and every token and code of that app for the account go in one
  transaction (audited `app.revoked`), and the app asks again the next time it wants in. The same over the API:
  `GET /api/v1/auth/apps`, `DELETE /api/v1/auth/apps/{client_id}`, `hearth-cli apps ls|revoke`. An
  administrator sees every registered app with how many accounts allowed it (`GET /api/v1/admin/oauth-clients`,
  `hearth-cli admin oauth-clients`) and removes one that should not be there (`DELETE
  /api/v1/admin/oauth-clients/{client_id}`, `hearth-cli admin revoke-oauth-client`: every consent and token of
  its go; audited `app.removed`; a realm client answers 409).
- **Limits.** The login site limits two paths and nothing else: `/oauth/token` at the API's sign-in rate (5 a
  second with a burst of 10 per client address, the zone `hearth_api_login` the api site uses too) and
  `/oauth/register` at one a second with a burst of 5 (`docs/web.md`, "Rate limits"); nginx answers 429 as JSON.
  The account site limits the phone app's `/app/connect` and `/app/qr` (a PNG drawn per request, for anyone) in
  the same `hearth_api_login` zone.
  Only hashes of codes and tokens are stored; a secret-less client is a public one by design, which is why PKCE
  is never optional here.

The schema is `identity/012_oauth_apps.sql`: the app columns on `oauth_clients` (`kind`, `public`,
`redirect_uris`, `client_uri`, `logo_uri`, `scope`, `registered_by`, `metadata`, `last_used_at`; `secret_hash`
nullable), `oauth_consents`, PKCE and the scope on `oauth_codes`, the kind `app` on `oauth_tokens`. A login
node reading a database not yet migrated answers the registration with 503 and says so; the realm clients'
flow reads nothing new.

## The phone app: the connect link and the QR

A Hearth realm's phone app (the stock one is Hearth for Android, `features.login.app.github_url`; a fork is its
own build) is a client of the realm's API that signs in through the login service like any app ("Apps and AI
clients", above): the password is typed on this realm's own sign-in page in the phone's browser, never in the
app, and the second factor, the trusted browsers and the consent page are the login's. So all the app needs to
know first is **which realm and which address** -- and that is what the **connect link** carries:

```
https://account.<base_domain>/app/connect?u=<email>
```

- **Where it is shown.** The account page's *Get the app* block (the link as text with *Copy*, and as a QR to
  scan with the app), and the **welcome mail** (the invitation: the link in the text, the QR attached inline as
  `hearth-connect.png`; `hearth account invite --mail` and the admin page's invite alike). Nothing of the person
  is in it but the address they were sent.
- **What the link does.** With the app installed and the realm's `assetlinks.json` naming it (below), Android
  opens the link **in the app** (an App Link), which pre-fills the realm and the address and sends the person to
  the sign-in page. Without the app -- or scanned from a desktop screen -- it lands on the login daemon's page
  on `account.<base_domain>`: *Hearth for Android* / *This is the sign-in link for you@example.com on
  example.com* / a button **Open in the Hearth app** whose address is the scheme link
  `hearth://connect?bd=<base_domain>&u=<email>` (what the app registers for, and what its own scanner reads
  from a QR), a second link for Chrome on Android (`intent://connect?...#Intent;scheme=hearth[;package=...]
  [;S.browser_fallback_url=<the store>];end`), *Get it on Google Play* and *Source on GitHub* when the realm
  names them, the QR of this very link for a desktop, and one line for the curious: a Hearth realm's app signs in
  through this realm's own login; nothing of yours is in this link but the address. The page is **for anyone,
  with no session**, and **the same for every address**: the address is checked for the shape of one (anything
  else is 400 and the page for the realm alone) and HTML-escaped, never looked up, so the page tells nobody whether
  an account exists. `features.login.app.enabled: false` turns the page, the QR, the block, the mail's paragraph
  and the API's block off (404 on the two routes).
- **The QR.** `GET /app/qr?u=<email>` answers a PNG (`Imager::QRCode`, `libimager-qrcode-perl`, a dependency
  of hearthd) of the https connect link, about 320 px square with a quiet zone of four modules, cached a day
  (`Cache-Control: public, max-age=86400`). The account page and the connect page load it from there; the welcome
  mail attaches the same bytes. nginx limits `/app/connect` and `/app/qr` per client address in the
  `hearth_api_login` zone (5 a second, a burst of 10).
- **App Links.** `GET /.well-known/assetlinks.json` on the account site (the login site answers it too) lists the
  app's package with the signing certificate's SHA-256 fingerprints from `features.login.app` -- `[{"relation":
  ["delegate_permission/common.handle_all_urls"], "target": {"namespace": "android_app", "package_name": "...",
  "sha256_cert_fingerprints": ["AA:BB:..."]}}]` -- and `[]` until both are set (then the https link opens a
  browser and the `hearth://` link the app; `hearth doctor` notes a package without a fingerprint).
- **The API.** `GET /api/v1/account` carries `app: { connect_url, android_url, github_url }` (`docs/api.md`),
  the same link, so a client that has the account knows where its phone app comes from.
- **Config** (`features.login.app`, every key optional): `enabled` (true), `package` -- the app's Android
  application id, named in `assetlinks.json` and the intent link ('' = none), `android_url` -- the store listing
  ('' = no store link), `github_url` -- the source (the stock app's repository by default; '' = no link),
  `sha256_fingerprints` -- the signing certificate's fingerprints (`AA:BB:...`, 32 pairs). `hearth doctor` names a
  value that is not what it should be. The API daemon reads the same keys from its own node's config: set them
  where the login and the api features run.

## The second factor

An **authenticator app** (TOTP, RFC 6238: Google Authenticator, Aegis, 1Password, Apple Passwords and the like --
six digits every thirty seconds, nothing travels but the code) is the realm's second factor, enrolled from the account
page's **Security** block: *Set up an authenticator app* shows a QR to scan (and the key in letters, with an
`otpauth://` link for an app on the same device), the **ten recovery codes** -- each works once in place of the app,
shown this once, to keep where passwords are kept -- and a box for the app's first code; nothing counts until that code
confirms the app has the key. *Turn the authenticator app off* takes a current code (or a recovery code) and voids the
codes. The app's key is kept **sealed under the realm's login secret** (`/etc/hearth/secrets/login.secret`, which every
login and api node holds; `hearth export | import` carries it), so a copy of the database alone yields no keys; the
recovery codes are hashed. A code is accepted once (the time step of the last accepted code is kept), with one step of
drift either way for a phone's clock. Wrong codes are audit rows (`second_factor.failed`): **five in ten minutes** and
the account's next try answers 429 until they age out -- on the page and through the API alike.

**Administrators step up.** With `features.login.admin_second_factor: true` (the default) the **admin page** asks an
administrator's session for the factor **once per the realm's second-factor lifetime** (an hour unless an
administrator changed it: below): `/admin/...` sends a session whose proof ran out (`identity.sessions.second_factor_until`,
written at the step-up; before identity 019, `second_factor_at` plus an hour) to `/second-factor`, a one-field form (the app's code, or a recovery code), and
back to the page it was going to; an administrator **without** an enrolled app is sent to the Security block with a
sentence saying why. The sign-in itself and the session's life do not change: reading mail and files needs no code;
administering does. The API's admin abilities ask the same way -- `POST /api/v1/auth/admin-token` with the code buys a
**admin token** that lives as long (`docs/api.md`, "Tokens"), and nothing else runs them: not an administrator's sign-in token,
never a personal token. Every step-up is audited (`admin.step_up`, with `via` page or api and the method) and the
Security block lists the last ones. `false` switches the step-up off for the realm: the admin page runs on the password
alone and the admin token is minted on the sign-in token alone (`hearth doctor` notes it).

**The second factor's lifetime** is one realm-wide setting for both doors -- the admin page's step-up and the API's
admin token -- in minutes: **60** by default, 5 to 1440. An administrator changes it on the admin page under
**Settings** (`/admin/settings`: the field and Save, *Back to the default*), through the API (`second-factor-lifetime`,
`set-second-factor-lifetime`; `hearth-cli admin 2fa-lifetime show|set <minutes>`), or on a node with `sudo hearth account
2fa lifetime [<minutes>|default]`. It lives in the realm's database (`identity.settings`, name `second_factor_minutes`,
identity 019), so every login and API node reads the same value. A change applies to the step-ups after it: each
step-up writes its own expiry (the session's `second_factor_until`, the admin token's `expires_at`), so the ones made
before keep theirs. A sign-in that proved the factor counts as a step-up for the same time; a trusted browser never
does. Audited `settings.changed` (from, to) on the administrator who changed it.

**A fresh code for one action.** Some actions ask for a code of their own on top of the step-up -- today one: changing
the domain purchase guard (docs/domains.md "Buying a domain"; Settings -> Buying domains, the API's
set-domains-buy-settings). `Hearth::Identity::StepUp` is the one module for it, and the one check every typed code goes
through (the API's `check_code` and the account page's code box call its `check`): `confirm($store, $account_id, code =>,
recovery_code =>, purpose =>, session_id =>, client =>, via =>)` answers `(1, $method)` or `(0, $words, $reason)`, the
reasons `no_factor`, `missing`, `wrong`, `reused` (the app's code accepted before, a recovery code spent), `expired` (a
mailed code past its ten minutes) and `too_many` (the same count as the sign-in's: five wrong codes in ten minutes). A
code a step-up just used does not count again: the app's next one is needed. Every outcome is audited with the purpose:
`step_up.confirmed {purpose, method}`, `second_factor.failed {purpose, reason}` (the row the throttle counts),
`step_up.refused {purpose, reason}`.

An administrator locked out of their app (the phone is gone, the codes with it) asks an operator:
`sudo hearth account 2fa reset <email>` on the administrator box removes the app and its codes (audited
`second_factor.reset`, the person mailed), and they enrol again on the account page; `sudo hearth account 2fa status
<email>` says what is enrolled, how many codes are left and the last step-ups. The admin page's account page shows the
same line under *Who*. IMAP, SMTP, CalDAV, CardDAV and WebDAV clients send a password and nothing else, so no factor
can reach them: an account may give those programs **app passwords** instead and have its main password refused there
-- its owner's choice, or the realm's for every account with a factor ("App passwords" below; off by default). The QR is drawn by `libimager-qrcode-perl`, which the
login feature installs; the arithmetic and the sealing are `libcryptx-perl`'s, a dependency of hearthd already.

### The code by mail, the sign-in's second step, the approve link, trusted browsers

**A second method: a code by mail.** A ten-digit one-time code mailed to the account's **recovery address** is a second
factor too -- for a person without an authenticator app, or as the fallback beside one -- with three conditions
built in. The recovery address must be **confirmed**: saving one on the account page (or `set-account` over the API)
mails it a link to `login.<base_domain>/confirm/<token>`, a page with one Confirm button (a day, once; the mailbox here
is told of the change too, in case someone else did it with the password). It must be **outside the realm's own
domains** -- `base_domain`, the mail domains and every account's own `<local>.<domain>` are refused as a factor: a
mailbox the password opens would be the password again (it may still be the recovery address for a forgotten-password
link). And **changing it needs a current code** once a factor is enrolled, since it is where the codes go. *Turn the
code by mail on* in the Security block (or `POST /api/v1/auth/second-factor/mail`, `hearth-cli 2fa mail on`) then makes
it a factor; a notice goes to the account's own mailbox. Another address saved later is unconfirmed until its own link,
and the mail factor goes with the old one.

**The sign-in asks.** An account with a confirmed factor of either kind, signing in from a browser it has not trusted,
is stopped **after the password and before any session exists**: the attempt is a row of
`identity.second_factor_challenges` named by a ten-minute cookie (`hearth_attempt`), and `/login/second-factor` asks for
the factor -- the app's six digits, a recovery code, or *Send a code to a\*\*\*@...*: the mail carries the ten digits
(typed into the page, ten minutes, five tries) **and an approve link**. The link never signs anyone in on a GET
(scanners and previews fetch every URL in a message): it lands on `/approve/<token>`, a page saying what asked -- a
sign-in or the admin page, for which account, from which address and browser, how long ago -- with **Approve** and
**This wasn't me** buttons, both POSTs. Approve settles *that attempt*: the page that waits (it polls
`/login/second-factor/status` every three seconds) continues by itself, and the phone that pressed the button is not
signed in by it. *This wasn't me* ends the attempt (audited `second_factor.refused`, with the attempt's address) and the
page tells the person to change the password. Three mails an hour per account and at least 30 seconds between two (the page says how long to wait); with the mail as the only factor the page shows the **Send me a code** button first and the code box only once a code is out, with **Send again** beneath it; a wrong code counts like the app's
(five in ten minutes). A sign-in that proved the factor is fresh for the admin page's hour.

**Trusted browsers.** "Trust this browser for 30 days" on the sign-in's second step sets a cookie (`hearth_browser`)
with a random token, kept hashed in `identity.trusted_browsers` and bound to the account, named from the user agent
("Firefox on Linux", "Safari on an iPhone", "hearth-cli on Linux"): a sign-in from it skips the factor (the audit says
`factor: trusted`), **the admin step-up never does**. The Security block lists them -- this one marked, first and last
seen, where from, until when -- with *Forget* on each and *Forget all*; `GET /api/v1/auth/browsers`, `hearth-cli 2fa
browsers | forget`. hearth-cli is a device too: `hearth-cli login --trust` keeps the token the API hands out and sends
it with the next sign-ins.

**The same code, everywhere a code is asked.** On the account page, turning a factor off, making new recovery codes
and changing the recovery address take one current code of any kind: the app's six digits, a recovery code, or the ten
of a code mailed for this session by the Security block's *Send me a code* (or `POST /api/v1/auth/second-factor/mail/
send`, `hearth-cli 2fa send`). The admin page's step-up takes the same three, with its own Send button and the same
approve link and poll; the API's `admin-token` takes `send: "mail"` and then the code, or an empty body once the mail's
Approve button was pressed (`GET /api/v1/auth/second-factor` shows `challenge.status`).

An operator may mark an account as needing a factor: `sudo hearth account 2fa require <email>` (`--off` lifts it) --
the sign-in of such an account without one lands on the Security block with a sentence why, and the API's `required`
says so. **The admin role brings the mark with it** on a realm that asks its administrators for the factor
(`features.login.admin_second_factor`, the default): granting it -- `hearth account role <email> grant admin`, `hearth
account add --role admin`, the admin page's Make admin, the API's grant-role -- marks the account, and the login
feature's `hearth apply` marks every administrator not marked yet (`Hearth::Login::reconcile`, idempotent), so the
realm's administrators of today are marked by the upgrade that brought the rule, on every realm, with the grace running
from that apply. Revoking the role leaves the mark; `2fa require --off` lifts it (the next apply puts it back on an
account that still holds the role).

**The grace, and the enrolment-only session (identity 014).** The mark has a clock,
`identity.accounts.second_factor_required_since`, and a grace: `features.login.second_factor_grace_days` (7; 0 = none).
While the grace runs, the sign-in of a marked account without a factor works as before and lands on the Security block
with a notice saying how long is left (*Your account must have a second factor within 6 days (by 2027-01-01 10:00)*);
the block carries the same as a banner and the state in words (*required since ...; the grace ends ... (6 days left)*);
the API's sign-in hands out the token with `second_factor: {required, enrolled, grace_ends_at, days_left}` beside it and
hearth-cli prints the same note; `GET /auth/second-factor` says `required_since` and `grace_ends_at`. **Once the grace
has run**, the page sign-in makes an **enrolment-only session** (`identity.sessions.enrol_only`): `/auth` and `/whoami`
answer it `401 {"error": "this sign-in may only set up a second factor"}`, so every site behind the login sends the person
to the login, and the login -- seeing such a session -- sends them to the Security block instead of showing the form
(*Your sign-in is limited to setting up a second factor*); every Hearth app reading the cookie itself treats the session
as nobody the same way, and so do the OAuth door and the API's reference. The account page is served by the login daemon
from the session directly, so it is the one place that opens; the moment a factor is confirmed on that session (the
app's first code, or the code by mail turned on) the mark on the session is cleared in the same request and the person
is through -- the notice says so. The API's sign-in answers `403 {"error": "set up a second factor first", "how":
"https://account.<base_domain>/#security", "grace_ended_at": ...}` and mints nothing (audited `login.refused`, not a
failure: the throttle does not count it); a token minted earlier keeps working until it expires. The admin step-up is
untouched by all this. The admin page's Accounts list marks such an account (*second factor missing: the grace ends ...*
/ *ended ...*), its account page says *required since ...; the grace ends ...*, `sudo hearth account 2fa status <email>`
says the same, and the API's `list-accounts` / `show-account` rows carry `second_factor: {required, enrolled,
grace_ends_at}`. Every mark is an audit row, `second_factor.required`, with its reason (*the admin role*, or an
operator's). `sudo hearth account 2fa reset <email>` removes every factor, the recovery codes, the trusted browsers and the
open challenges (audited, the person mailed). Every step leaves an audit row: `second_factor.mailed`, `.approved`,
`.refused`, `recovery.confirmed`, `recovery_codes.renewed`, `browser.trusted`, `browser.forgotten`,
`browsers.forgotten`, `second_factor.required` / `.optional`, and `second_factor.enrolled` / `.removed` carry `kind`.
The mail texts live in `Hearth::Identity::FactorMail`; the login daemon and the API daemon send the same words.

```
GET  /second-factor            the code form (?next=/admin/... to go back to); an account without a factor is sent to /account#security
POST /second-factor            code (six digits, ten from the mail, or a recovery code) or approved=1 -> the session's proof is now, 302 to next (a page
                               under /admin, else /admin); a wrong code: 401 and the form; POST /second-factor/send mails a code, GET /second-factor/status polls
GET  /login/second-factor      the sign-in's second step (the hearth_attempt cookie names the challenge; no session yet); POST code | approved=1 | cancel=1
                               (trust=1 sets the trusted-browser cookie) -> the session; POST /login/second-factor/send; GET /login/second-factor/status
GET  /approve/<token>          the approve page from the code mail: what asked, from where; POST decision=approve|refuse. GET changes nothing
GET  /confirm/<token>          the recovery address's confirmation page; POST confirms (once, a day)
```

## Config

```yaml
features:
  login:
    enabled: true
    listen: http://127.0.0.1:8081   # where the daemon listens; nginx proxies login.<base_domain> to it
    session_days: 30
    smtp: 127.0.0.1:25              # where reset and invitation mails go out (default: see above). A mail host on
                                    # another node must list this node in features.mail.relay_from (docs/mail.md),
                                    # or a mail to an address outside the realm is refused ("Relay access denied")
    mail_from: noreply@example.com
    reset_hours: 2                  # a reset link's life; an invitation's is invite_days
    invite_days: 7
    admin_second_factor: true       # the admin page (and the API's admin token) ask administrators for an authenticator app's code once per the lifetime (Settings; 60 min),
                                    #  and every administrator must have a factor (the admin role marks the account; apply marks today's)
    second_factor_grace_days: 7     # the days a marked account has to enrol a factor; then a sign-in without one may only do that (0: no grace)
                                    #  (the api daemon reads max_failures, max_failures_account, session_days, admin_second_factor and this: apply restarts it too on a change)
    max_failures: 10                # failed sign-ins from one client address in 15 minutes before it is refused ("Brute force")
    max_failures_account: 50        # failed sign-ins for one account from every client in 15 minutes; both are the fallback of
                                    #  the realm's Sign-in security settings (identity.settings), which come first
    oauth_access_seconds: 3600      # the realm's own OAuth clients' access tokens (Roundcube's), and the fallback for oauth.access_seconds
    oauth:                          # OAuth 2.1 for apps and AI clients ("Apps and AI clients", above)
      registration: true            #   may apps register themselves (POST /oauth/register); false: an operator registers every client
      registrations_per_hour: 10    #   how many one client address may register in an hour (429 above)
      access_seconds: 3600          #   an app's access token
      refresh_days: 90              #   an app's refresh token; every refresh mints a new one with a fresh 90 days
    app:                            # the phone app's connect link and QR ("The phone app", above)
      enabled: true                 #   the "Get the app" block, the connect page and QR, the welcome mail's paragraph, the API's `app` block
      package: com.example.app      #   the app's Android application id ('' = unknown: no intent package, assetlinks.json answers [])
      android_url: ''               #   the store listing ('' = no store link)
      github_url: https://github.com/permittivity2/hearth-android   # the source ('' = no link)
      sha256_fingerprints: []       #   the signing certificate's SHA-256 fingerprints, for /.well-known/assetlinks.json
      entry_code:                   #   the phone app's Entry Code: how long away before it is asked again (docs/vault.md "Durations")
        default_timeout: 15m        #     what a person starts with (minutes, or units y mo w d h m)
        max_timeout: 28d            #     the longest a person may choose; the API's `app.entry_code` carries both as whole minutes
realm_name: MailMasker              # top level, beside base_domain: what the realm calls itself to people (else theme.product, else the base domain)
vault:                              # top level (docs/vault.md)
  available_to_all: false           #   true: every account may enrol in a Vault
  grace: 30d                        #   how long a Vault keeps working after its term ends
```

## How it runs

- Before the unit starts, hearth creates the system group `hearth` and the user `hearth-login`
  (in that group), and makes `/etc/hearth/secrets` 0750 root:hearth and the database password 0640
  root:hearth, so daemons read secrets without being root. The unit is hardened (NoNewPrivileges,
  ProtectSystem=strict, PrivateTmp, ...), restarts on failure, and runs with `MOJO_REVERSE_PROXY=1`.
- **Several login nodes share one secret.** The realm's sessions live in the database, so any login node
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

## Sessions
The cookie holds a random id of 48 letters and digits. The row in `identity.sessions` holds that id, or, once the realm
has switched, `sha256:` and its hex SHA-256 -- so a copy of the database (a dump, a backup, anyone who reads the table)
holds nothing a browser can present as a cookie: a cookie is letters and digits only, never the colon, and a stored
hash presented as one finds nothing. Every lookup by a cookie (`Hearth::Identity::Store::session`, the apps' and the
API's, `touch_session`, the sign-out) asks for both forms, so plain rows made before the switch keep working.

The switch is one command, run once **every node of the realm runs this version** (an older node would not find a
session made or rewritten after it): `sudo hearth account sessions hash`. It sets the realm's setting
`session_ids_hashed` (new sessions are stored hashed from then on, on every node) and rewrites every live plain row
in place -- the row copied under its hash, the OAuth codes and tokens and the second-factor challenges that hang from
it moved over, the old row deleted, one transaction per session; expired plain rows are deleted. Nobody is signed out.
A second run has nothing to do; `--dry-run` says what it would do. The API's session `id` (list-sessions,
end-session) stays twelve hex characters; a session's id there changes once, when its row is rewritten.

## What a new password ends
A new password signs out what the old one let in -- how much depends on who set it and why (security review
2026-12-30, finding 2). Every case is one `access.revoked` audit row on the account with the counts (`sessions`,
`tokens`, `apps`, `browsers`, and since identity 031 `app_passwords`) and the reason, and the page or the answer says
what went in words ("4 sessions signed out, 1 personal API token revoked, 1 connected app disconnected, 1 trusted
browser forgotten"). **App passwords** ("App passwords") go wherever the personal API tokens go:

| How the password was set | What goes |
|---|---|
| A **forgot-password reset** (the page's `/reset/<token>`, the API's accept-invitation with a reset link's token) | every session, and -- each a realm setting, all on by default -- every personal API token, every connected app (its consent, tokens, refresh tokens and codes) and every trusted browser. The reset page says so before the password is set |
| A **change on the account page** (or the API's change-password) | every other session, and the personal API tokens and app passwords made in the **last 24 hours** (the time someone else holding the password could have made one; the answer's `revoked_recent`); with the box "Also disconnect apps, revoke personal API tokens and forget trusted browsers" (`revoke_all: true` over the API) the rest as well, this session kept. The box is off unless the realm's `revoke_all_default` turns it on (then the API's `revoke_all` left out means true too) |
| **An administrator** sets it (the admin page, the API's set-password) | everything: every session, personal token, app and trusted browser -- an administrator sets a password when something went wrong |
| **`sudo hearth account passwd`** | everything, as an administrator's |
| **Roundcube's** Settings > Password (`identity.set_password()` in the database, identity 026) | every session, Roundcube's own included (the function cannot tell which is the person's): Roundcube's next call finds its token gone and the person signs in again with the new password. Tokens, apps and trusted browsers stay -- the person knew the old password |

Open second-factor challenges made on the old password go every time. **The phone apps (Hearth for Android and
iOS) are connected apps**: a reset (or a change with the box ticked, or an administrator's) signs them out, and they
ask the person to sign in again -- that is the point. HTTP Basic's ten-minute memory of a good password is keyed by
the stored hash, so it ends at the next request; the WebDAV daemon's own 60-second memory of an answer may let a
revoked personal token through for up to a minute -- since the review of 2026-12-31 (L12) that memory is believed only
while the account's stamp (status, lock, `updated_at`, which every new password, revocation, lock and suspension moves)
is what it was, so a lock or a revoked credential holds there at once. **Open mail connections** end too: every path
above, a lock and a suspension queue the fleet request `mail.kick-account` (docs/mail.md), which the node holding the
mail vip serves within the minute (`doveadm kick`, then `doveadm auth cache flush`).

## Security notices
Since 0.135 (identity 030; `Hearth::Security::Notice`) an account is told by mail when something happens to it that its
owner should know of -- so that someone who got in with a stolen password or a session is noticed, and stopped with one
click. The events:

| What | When |
|---|---|
| a password reset asked for / completed | a reset link made (the forgot page, an administrator's reset link) / a password set with one |
| the password changed | the account page, the API, an administrator (page or API), root's `hearth account passwd`, Roundcube's Settings > Password (the database function queues it itself) |
| the recovery address set, changed or cleared | -- the OLD address hears of a change too, when it was confirmed |
| a second factor turned on or off, new recovery codes | the authenticator app, the code by mail, an operator's reset |
| an app allowed in, a personal API token made | OAuth consent; create-token / the account page |
| a sign-in from a new place | a client network (an IPv4 /24, an IPv6 /64) and browser family not seen in 30 days -- only once the account has a history (its first sign-in after the upgrade only starts one); the realm's `notice_new_place` switches it off |
| the account locked or unlocked, an unlock request turned down | "Locking an account" below |
| suspended / active again | an administrator |
| a new device | a device registered (docs/notifications.md "Devices"), or a removed one back, on an account that had another device or signed in more than 15 minutes before -- never the very first device of a new account (`Hearth::Identity::Devices::register` calls `Hearth::Security::Notice::new_device`) |
| an app password made or revoked | its name and services ("App passwords"); one revoked because its device was removed says so |
| the main password used by a mail, calendar or file program during the app passwords' grace | `app_password_needed`, at most one a day, with the service, the client and the date the main password stops working there (queued by `identity.app_password_main_used()`, from Dovecot's passdb or the login) |

Every door is covered because the notices hang off the identity store's own audit rows (`Store::_audit` ->
`from_audit`): whatever page, ability or verb made the change, the event is queued in `identity.security_events` with
where it came from (the client address and the browser, from the request the daemon is serving) and who did it when that
was not the account itself.

**Where they go.** The account's own address (while its mailbox takes mail: a suspended or archived one's does not; a
locked one's does), and its recovery address once that is **confirmed** -- never an unconfirmed one, so pointing the
recovery address elsewhere does not hide the mail. A sign-in from a new place goes to the account's own address alone.
One mail per address per event, never two.

**How often** (people tire of mail fast). `hearth fleet requests run` sends them once a minute on every login node (no
timer of its own; an advisory lock lets one node of the pool send):

- **what changes the account itself goes at once, always** (since the review of 2026-12-31, S3): a new password, a reset
  done, the recovery address, a second factor on or off, new recovery codes, an app password made, a personal token
  made, an app allowed in, a new device -- whatever the window and the day's count say, with whatever waited riding
  along; such mails never count toward the cap (at most 20 of them a day before they fall back to it);
- a reset link asked for -- which anyone who knows the address can cause -- opens no window and spends nothing of the
  cap: it rides along with the next mail, or goes as a mail of its own at most once in 24 hours;
- otherwise (a new place, the main password used by a program, ...) the first event goes at once (within the minute);
  what happens after it within the window (`notice_window_hours`, 6) folds into ONE follow-up mail, "N more things
  happened", sent when the window ends; the same event again and again is one line with a count;
- at most four such folded mails per account in any 24 hours; the rest wait for the next day's digest;
- a lock and an unlock go at once whatever the window and the count say.

**The devices hear it too** (identity 029; docs/notifications.md). Each notice mail, once written down, is one
notification of kind `security` to every live device of the account: `event` (the notice's kind, or `several`), a short
`title`, the event lines as `body`, `at`, `client`, `device` (for a new device) and `link` -- the account page's Lock
block (`https://login.<bd>/account#lock`), or `https://login.<bd>/unlock` while the account is locked. Never a one-click
lock token: every device of the account can read its notifications. A lock and an unlock also send `device-control`
(`action` lock|unlock, `event` locked|unlocked) to every live device -- a hint only: the lock has already revoked their
tokens, so a device reads it after the account is unlocked and it signs in again.

**What a mail says.** What happened, when (UTC), from where (the address and the browser) and by whom, then -- when it
was not the person -- a **Lock my account** link: `login.<base_domain>/lock/<token>`, a one-time token of its own in every
mail (identity.tokens kind `lock`, 7 days, bound to no session; a later mail never voids an earlier one's), which opens a
page with one button: no sign-in needed. And how to unlock afterwards. A send that fails everywhere is tried again the next
minute (for a day; then dropped and audited `mail.failed`). A lock link never sets a password (`/reset/` and
accept-invitation take a reset or an invitation link only).

## Locking an account
A **lock** is not a suspension (docs/glossary.md "lock"). Locked (`identity.accounts.locked_at`), an account:

- cannot sign in on any door: the sign-in page, the API's sign-in, HTTP Basic (calendar and contacts sync, WebDAV),
  IMAP and SMTP submission (Dovecot's passdb asks `locked_at` once the mail role may read it -- `hearth apply` on the
  mail nodes grants it), XOAUTH2, OAuth;
- has every session, personal API token, connected app and trusted browser revoked at lock time, and each credential
  remembered (`identity.lock_tombstones`), so a client that still sends one is answered 403 with why, not a bare 401;
- sends nothing (Postfix's submission check `identity.send_check` answers REJECT);
- still RECEIVES mail: delivery does not ask the lock. (A suspension refuses mail too.)
- has its open IMAP and submission connections ended within the minute (the fleet request `mail.kick-account`, served
  by the node holding the mail vip); the lock, its revocations and its tombstones are one transaction;
- cannot be unlocked by a code to a recovery address confirmed less than 7 days before (the administrators then).

The right password at a door hears that the account is locked and how to unlock it -- an **administrator's** account
hears exactly one line and nothing else: `Your account is locked. ssh to <controller> and run: sudo hearth account
unlock <email>` (`features.login.controller`, else "an operator node of this realm"). Over the API: 403 with `locked: true`
(and `how`, the unlock page, for an ordinary account); hearth-cli prints the line.

Who locks: the person from a notice mail's link (`/lock/<token>`, the API's `lock-by-link`) or from the account page
(Security -> Lock your account, type LOCK; the API's `lock-account`, `hearth-cli lock LOCK`); an administrator (the
admin page's account page, `admin-lock-account`, `hearth-cli admin accounts lock`); root (`sudo hearth account lock
<email> [--why <words>]`). Each is audited `account.locked` with how, and mailed.

The ways back, all at `login.<base_domain>/unlock` (and the API: `unlock-send-code`, `unlock-with-code`,
`unlock-request`; `hearth-cli unlock code|with-code|request`), which answer the same words whatever the address is and
allow ten asks per client address in 15 minutes:

- **a code to the confirmed recovery address** (an ordinary account): ten digits, ten minutes, five tries, three mails an
  hour; the address and the code unlock it;
- **a request to the administrators**: by the address, or by the link in the lock's own mail (no typing); they see it on
  the admin page's Accounts (Unlock requests: Approve / Turn down), `admin-unlock-requests` /
  `admin-unlock-request-answer`, `hearth-cli admin accounts unlock-requests|unlock-request`, `sudo hearth account
  unlock-requests [--all] | approve|deny <id>`; the account is told by mail either way;
- **an administrator** unlocks any account, another administrator's too (the admin page, `admin-unlock-account`,
  `hearth-cli admin accounts unlock`); root: `sudo hearth account unlock <email>` -- the only way for a locked
  administrator on their own.

Unlocking clears the lock, the tombstones and a pending code; the sessions and tokens stay gone. Audited
`account.unlocked` and mailed.

## Passwords
A new password is 10 characters or more (the realm's `min_length`, Sign-in security settings below: 8 to 128), and
-- while the realm's `weak_check` is on, the default -- not one that is too easy to guess
(`Hearth::Identity::Password::weak`): one of the commonest passwords, a common word or the person's own address,
name or the realm's name with only digits or symbols around it (`Password123!`, `P@ssw0rd2026`, `ann2026!` for
ann@..., `example2026` in example.com), or a run along the keyboard or a repeat (`1234567890`, `qwertyuiop`,
`abababab12`). Asked at every door where a password is chosen -- the account page, a reset or invitation link, the
admin page's invite and set-a-password, the API's change-password, accept-invitation, invite-accept and the admin's
set-password -- which answers *That password is too easy to guess: <why>* (the API: 400, `the (new) password is
too easy to guess: <why>`). Existing passwords are never checked again; `hearth account add|passwd` (root, on a
node) is not asked. Everything is local: no list is fetched and no password leaves the node. Roundcube's own
password page (`identity.set_password()` in the database) still knows only the length.

## App passwords
Mail programs (IMAP and SMTP submission), calendar and contact apps (CalDAV and CardDAV at `calendar.<base_domain>`)
and file managers (WebDAV at `webdav.<base_domain>` and `drive.<base_domain>/dav/`) sign in with an address and a
password and nothing else: no second factor reaches them. Before 0.136.0 the account's main password opened all of
them, so a stolen password was the mailbox, the files, the calendars and the contacts of an account whose sign-in was
guarded by a factor (security review 2026-12-30, finding 3). An **app password** is a password Hearth makes for one
such program (`Hearth::Identity::AppPasswords`, identity 031):

- **made by Hearth, shown once**: four groups of four characters, `k7mp-2xqa-hv9r-tw4e`, 16 drawn by a CSPRNG from a
  32-letter alphabet (no l, o, 0 or 1) -- 80 bits. Type it with the dashes (mail programs check it as typed; the
  calendar and file doors also take it without dashes or in capitals). It is never shown again: lost, revoke it and
  make another.
- **kept as the account password is**: SHA-512 crypt, with its first four characters in the clear (`lookup`) so a
  check finds the one candidate of the account and spends one hash on it -- a guess against an account without app
  passwords costs no hash at all, and the four characters say nothing of the other twelve.
- **named, scoped, tied to a device if you like**: a name ("Thunderbird on the laptop"), the services it opens --
  `mail` (IMAP and submission), `calendar` and `contacts` (CalDAV/CardDAV: one server serves both at
  `calendar.<base_domain>`, so either opens it), `files` (WebDAV) -- all four unless you untick some, and optionally one
  of your devices (`docs/notifications.md` "Devices"): removing that device revokes it.
- **never a sign-in**: an app password opens nothing but those services. The sign-in page, the account page, the admin
  page, the API's sign-in, OAuth and every ability read the account password alone; an app password there is a wrong
  password.
- **revoked on its own**: one click on the account page, the API, hearth-cli, an administrator or root. Mail and
  calendars refuse it at the next sign-in; WebDAV within a minute (the webdav daemon remembers an answer 60 seconds).
  Revoked rows are kept 90 days, then deleted. **A lock revokes every one** ("Locking an account"), and so does whatever
  revokes the personal API tokens -- a forgot-password reset while `reset_revokes_tokens` is on, a password change with
  "Also disconnect apps ...", an administrator's sign-out-everywhere -- so an app password an intruder made does not
  outlive the cleanup. A plain password change leaves the older ones working, and revokes the ones made in the last 24
  hours (the time someone else holding the password could have made one; the review of 2026-12-31, S1b).
- Without a second factor, making one (and turning the rule on for yourself) asks for the account's **current password**
  (`current_password` over the API, at a prompt in hearth-cli); with a factor, a fresh code. A session or a token alone
  makes none.
- **last seen** (when, from which address, which service) is noted at most once a minute and listed beside it. For
  mail it is noted when Dovecot looks the app password up -- before it checks the rest of the password -- so it says
  "someone tried this one" rather than "it signed in" (the API's field keeps its name `last_used_at`).
- 50 live ones per account. Making one, revoking one and an administrator revoking one are audited
  (`app_password.created|renamed|revoked`) and are **security notices** ("Security notices" above): the mail says which.

**The rule on the main password.** `identity.app_password_state(account)` -- one SQL function, read by Dovecot's passdb
and the login alike -- says whether the main password still opens those services:

- **off**: it does, beside any app passwords. **Every account, by default** (identity 032), a second factor or not:
  nothing is refused and no grace notice is mailed until the owner opts in or the realm sets a requirement.
- **grace**: it does, until `main_password_until`; each use mails a notice, at most one a day (kind
  `app_password_needed`: "The main password was used by a mail, calendar or file program ... make an app password for
  each such program ... your main password stops working there on <date>"), and the account page shows a banner.
  A wrong password queues nothing.
- **on**: it is refused there -- IMAP and submission answer an authentication failure, the calendar and file doors
  `401` with `{"error": "this account requires an app password here: the main password does not work for mail, calendar,
  contacts or files programs -- make an app password on the account page (App passwords) and use it in this program"}`
  and a journal line `sign-in refused for <address> from <client> (<service>): the account requires app passwords here`.
  The main password is not even looked at, and the attempt counts as a failure for the throttle ("Brute force").

When is it required? **Per account, by its owner**: the account page's "Refuse my main password there",
`app-passwords-require`, `hearth-cli app-passwords require true` -- that holds at once, no grace (make the app passwords
first). **For the realm, if an administrator wants it** (Sign-in security, below): `app_passwords_enforce` = `off` (the
default: nobody but the accounts that opted in), `second_factor` (every account with a confirmed second factor) or `all`;
and `app_passwords_grace_days` (14; 0 = none). A realm's requirement gives each account its grace from the moment the
setting was written, or from the moment the account's factor was confirmed if that is later -- never earlier: a start
recorded before (identity 031 back-filled one for every account with a factor on the day it was applied, under the
default it had then; 032 cleared those and the rule ignores any left) cannot cut anyone off, and nobody loses the main
password without the grace's notices first. Writing the setting again (even to the same value) restarts the graces.
Withdrawing an owner's choice does not lift the realm's rule. Root:
`sudo hearth account app-passwords <email> require on|off`.

**Which doors.** Dovecot's passdb (IMAP and SMTP submission, which authenticates through Dovecot): an app-password passdb
first (`identity.app_password_lookup(user, the first four characters, 'mail', client)`, Dovecot checks the hash), then
the main one with `AND identity.main_password_allowed(account)`, then -- only after the main password checked -- a note
that queues the grace's notice (`identity.app_password_main_used`); the mail role may run those three functions and
reads no table of app passwords. XOAUTH2 (webmail, search, the API, the phone apps) is untouched. The login's `/auth`
over HTTP Basic: nginx's auth location of `calendar.<base_domain>` sends `X-Hearth-Service: calendar`, the webdav
daemon sends `X-Hearth-Service: files`; there an app password of that scope opens, and the rule above applies. Every
other site behind `auth: basic` sends an empty header (a client cannot claim one) and takes the main password alone,
as before. A personal API token as the WebDAV password works as it did.

**Setting up a program** (user name: your address; password: the app password, dashes included):

- *Thunderbird*: Account Settings -> Server Settings (IMAP, `mail.<base_domain>`, 993, SSL/TLS, normal password) and the
  Outgoing Server (587, STARTTLS, normal password): it asks for the password at the next connection -- give it the app
  password and tick "Use Password Manager". Its calendars and address books (CalDAV/CardDAV,
  `https://calendar.<base_domain>/`) take the same or another app password.
- *iPhone / iPad*: Settings -> Mail -> Accounts -> Add Account -> Other -> Mail account (and CalDAV / CardDAV account,
  server `calendar.<base_domain>`): the app password in Password.
- *Android* (DAVx5 for calendars and contacts, K-9/Thunderbird for mail): the same.
- *davfs2* (`docs/webdav.md`): `/etc/davfs2/secrets` (mode 0600) gets the line
  `https://webdav.<base_domain>/ you@<base_domain> <the app password>`; mount as before.

**Where.** The account page's **App passwords** block (make one with a name, the services and a device; shown once with a
Copy button; the list with the last use; Revoke; "Refuse my main password there" -- a fresh code from the second factor
for making one and for the switch when the account has one); the API (`app-passwords`, `app-password-create`,
`app-password-rename`, `app-password-revoke`, `app-passwords-require`; the administrator's `admin-app-passwords`,
`admin-app-password-revoke` -- never a secret, only `app-password-create`'s own answer carries it, once; an app's OAuth
token may not make, rename or revoke one nor change the rule); hearth-cli `app-passwords ls|create|rename|revoke|require`
(`--code` asks for the fresh code at the prompt); root `sudo hearth account app-passwords <email> [ls] [--all] |
revoke <id>|--all | require on|off`.

## Verbs

```
sudo hearth login status                    is the daemon answering, which version, database ok
hearth login url                            http://login.<base_domain>/
sudo hearth login apps [--json]             the apps and AI clients registered with the login (OAuth 2.1): client id, name,
                                            public or confidential, how many accounts connected it, live tokens, when
                                            registered and last used, its redirect addresses -- what the admin page's
                                            Apps list and the API's admin/oauth-clients show
sudo hearth login app remove <client_id>    the app goes with every consent and token of its (audited app.removed); a
                                            client a feature registered for itself (webmail, search) is refused
```

## Brute force
Two counts of failed sign-ins, each over its own window (`Hearth::Identity::Throttle`), at every door that takes a
password -- the sign-in page, the API's sign-in and HTTP Basic at `/auth` (calendar and contacts sync, `auth: basic`
sites, WebDAV by password; an app password there counts the same, and so does a main password refused because the
account requires app passwords):

- **per client address**: 10 failures in 15 minutes from one client and it is refused, whatever account it tries;
- **per account**: 50 failures in 15 minutes for one account from every client together, and that account is
  refused for the rest of the window, right password or not.

The account's number is higher on purpose (security review 2026-12-30, finding 6): before 0.133.0 ten guesses from
anywhere locked the owner out; now locking someone out takes fifty, while one guesser is still stopped at ten. Both
numbers and both windows are the realm's Sign-in security settings (below); without them `features.login.max_failures`
and `max_failures_account`, else 10 and 50. A refusal answers `429 Too Many Requests` with `Retry-After` set to the
window of the count that was reached, and is an `identity.audit` event (`login.throttled`). One exception, so that
nobody can lock an account out from elsewhere: a browser the account's owner trusted for 30 days (the second
factor's "Trust this browser"; over the API the `browser` token sign-in-second-factor answered with `trust: true`)
is let past the **account's** count, never past its own client's -- and the password still has to be right. The
counts come from the audit log, so they hold across restarts and nodes sharing a database.
Each failure and each refusal is also one line in the daemon's journal, at warn level -- `sign-in failed for
<address> from <client>`, `sign-in throttled for <address> from <client>` when this client's own failures reached the limit, else
`sign-in refused for <address> from <client>: the account is throttled` (an account under attack from
elsewhere; what was typed is one word, the client's address the last) -- for the badips feature's rules to read (`docs/badips.md`, "Where to run it").

## Sign-in security settings
The realm's knobs for all of the above, in identity.settings (identity 019), read by every login and API node before
the config file (`Hearth::Identity::Security`):

| Setting | Default | What it does |
|---|---|---|
| `client_failures`, `client_minutes` | 10, 15 | failed sign-ins from one client address and their window (3..1000; 3..1440 minutes) |
| `account_failures`, `account_minutes` | 50, 15 | failed sign-ins for one account from every client and their window (3..100000, never below `client_failures`; 3..1440) |
| `reset_revokes_tokens`, `reset_revokes_apps`, `reset_revokes_browsers` | on | what a forgot-password reset takes besides every session ("What a new password ends") |
| `revoke_all_default` | off | the account page's "Also disconnect apps ..." box ticked by default (and change-password's `revoke_all` when left out) |
| `weak_check` | on | refuse easy passwords ("Passwords") |
| `min_length` | 10 | the shortest password a person or an administrator may choose (8..128) |
| `notice_window_hours` | 6 | the security notices: further events within this many hours of a notice mail fold into one follow-up ("Security notices"; 1..48) |
| `notice_new_place` | on | a notice for a sign-in from a new place |
| `app_passwords_enforce` | off | whose MAIN password mail, calendar, contacts and files programs refuse, so only app passwords work there: `off` (nobody but the accounts that opt in), `second_factor` (every account with a factor), `all` ("App passwords") |
| `app_passwords_grace_days` | 14 | how long the main password still works there after the realm's requirement starts for an account (from the setting's change or the account's factor, whichever is later), each use mailing a notice (0..90; 0 = none) |
| `session_ids_hashed` | -- | read-only here: `sudo hearth account sessions hash` turns it on ("Sessions") |

Three ways to change them, each audited `settings.changed` { name, from, to } on the account that did it:

- the admin page's **Settings -> Sign-in security** (one form; only what was changed is written; "Back to the config
  file's and the defaults");
- the API: `GET /api/v1/admin/settings/security` (security-settings) and `PUT` (set-security-settings: any of the
  fields, a value or `default`), hearth-cli `admin security show|set`, the MCP tools of the same names;
- root on an identity node: `sudo hearth account security [--set <name>=<value>]... [--default <name>]... [--json]`.

The page and the API ask for a **fresh second-factor code** besides the admin page's step-up or the admin token
(`Hearth::Identity::StepUp`, purpose `settings.security`, as the domain purchase guard does); root's verb asks none.
A value is checked before the code is looked at, so a typo never spends a code.

## The admin page: `login.<base_domain>/admin`
For accounts with the `admin` role (the account page links to it, and so do the Admin tile of the launcher
and the Admin entries of the account menu on every page, which a plain user never sees). Plain users get 403;
signed-out visitors go to the sign-in form and back; an administrator's session proves the **second factor once per
the realm's lifetime** (an hour by default; above) -- a stale session is sent to `/second-factor` and back, one without an enrolled app to the account
page's Security block. One shell for every page: a **menu at the left** (the notes
pane's pattern, a drawer behind a Menu button on a phone) with the active item marked -- Home, Fleet, Accounts,
Invite, Domains, Features (with Certificates, Backups, Mail and Fleet upgrades under it when the realm has those features),
Settings, Activity, Requests (with the number of requests in flight) -- and the page at the right. The page never lists
every account: that list grows for ever; it is searched.

- **Home** (`/admin`) -- a box to find an account, then three cards: the fleet (nodes, reachable, features with
  problems, and the problem lines from the overview), the accounts by status, the requests in flight.
- **Fleet** (`/admin/fleet`, `/admin/fleet.json`) -- the fleet screen (`docs/fleet.md`, "The fleet screen"): every
  node this realm asks and every feature on it, ok/problem/down, read from the overview the masters' timer keeps
  in the realm's database (else the file here, when this node is a master too), never asked of a node inside a
  request; the grid says whose it is and how old and repaints itself every 30 seconds; without one the page says
  so plainly and what makes a master.
- **Accounts** (`/admin/accounts`) -- the search box: from two characters the page suggests accounts by address
  and name (`GET /admin/accounts/suggest?q=` -> `[{ email, display_name, status }]`, ten at most, the ones whose
  address starts with the text first); Open takes an exact address to its page and anything else to the list of
  matches (fifty at most). Shortcuts with their counts: Suspended, Archived, Over a limit (the accounts over
  their mailbox or drive limit, from the quota tables).
- **The account page** (`/admin/accounts/show?email=`) -- who it is: address, name, **status in words** with its
  stamp (active; *suspended* since; *archived* since), roles, since when, the last sign-in (from the account's
  audit rows), open sessions, whether a password is set, the second factor (the app since when, or none); its
  **limits** (below); its recent activity, with a link to all of it; and the **actions**, one panel each:
  - *Suspend* / *Unsuspend* -- status `disabled` / `active`: a suspended account is signed out everywhere, and
    sign-in, IMAP, SMTP and delivery to it and its addresses are refused (every gate reads `status = 'active'`);
    everything is kept.
  - *Set a password* (their sessions end) and the *Reset link* -- mailed to them, or shown for you to hand over any
    other way; an account without a password gets an invitation link instead.
  - *Admin role* -- make admin / revoke admin.
  - *Archive* / *Restore* -- status `archived` (identity 009): locked out exactly like a suspended account, everything
    kept (mail, files, notes, calendars), out of the day-to-day lists and counts; meant for an account that is over
    but may come back. Restore makes it active again. `hearth account archive|restore <email>` do the same.
  - *Delete* -- for good, after the address is typed to confirm: the identity rows go now (status deleted, every
    session ended, the credentials dropped, then the account row purged with everything hanging from it: aliases,
    roles, tokens), and one request per store feature the realm has (the fleet overview says which of mail, drive,
    calendar and webmail it runs) asks the nodes to remove the mailbox, the drive folder, the calendars and the
    webmail's Roundcube user with its identities
    (`mail|drive|calendar|webmail.purge-account { email, account_id }`), which they do within a minute -- the notice says
    what went now and what follows, and Requests shows it. Without the request queue (below) the notice says the
    files stay and names `sudo hearth account deprovision <email> --purge` for the nodes.
  You cannot suspend, archive or delete your own account, or take its admin role, from here.
- **Invite** (`/admin/invite`) -- invite someone (an account without a password: they set one through a link
  that works once, for `features.login.invite_days` days, mailed to them or shown to you) or add an account with a
  password and, if wanted, the admin role. Both land on the new account's page. A line points to Limits for the invite
  numbers.
- **Limits** (`/admin/limits`) -- the realm's limits in one place. It says first that an account in good standing
  has **no limit on mail out**; the numbers are for limited accounts and for invites: **Recipients a day for a limited
  account** (identity 020; 0 to 100000, 20 by default, 0 = a limited account sends nothing out; Save and *Back to the
  default*; who set it and when) and **How many invites people may send** (N in any D days; moved here from Invite,
  it still posts to `/admin/invites/settings`). An account's own numbers are on its page (the blocks Invites and
  **Mail out per day while limited**: a number, empty = the realm's, and *No limit even while limited*).
  `docs/invites.md`, "Mail out while limited".
- **Settings** (`/admin/settings`) -- the realm's settings an administrator changes (identity 019): the **second
  factor's lifetime** in minutes (5 to 1440, 60 by default) with Save and *Back to the default*; it says who set it
  and when, and how long your own step-up still holds (above, "The second factor").
  Under it, where the realm has the domains feature, **Buying domains**: the ceiling of one domain purchase in dollars
  (0 = buying is off) and the orders allowed in any 24 hours, stored for the realm and read by the node that buys
  before its config file (`features.domains.buy`); *Back to the config file's* undoes both; audited (docs/domains.md
  "Buying a domain").
- **Features** (`/admin/features`) -- one card per feature of the realm (the overview's columns): how many
  nodes run it, how many are ok / problem / down, the first problem line, and a headline from the facts the
  nodes report (the soonest certificate expiry, the oldest last backup, the mail queue, the hearthd versions). Four
  features have a page of their own, built from those facts (`fleet.facts`, written every minute by every node
  with a database; `docs/fleet.md`, "Admin requests and facts"):
  - *Certificates* (`/admin/features/certificates`) -- the realm's bundles (name, domains, days left, who ordered
    it and when; one row per bundle though every dns node reports them) each with **Renew now**, then every node's
    installed certificates (names, issuer, days left, bundle).
  - *Backups* (`/admin/features/backups`) -- per node: the last archive (when, ok or failed with the error, what
    that run added), the repository, how many archives, the next run, and **Back up now** for that node.
  - *Mail* (`/admin/features/mail`) -- per node: the queue, the mailboxes and when their use was counted, the mail
    store, the DKIM selectors (selector, domain, state, signing, key present).
  - *Fleet upgrades* (`/admin/features/fleet`) -- every node's hearthd and the hearthd the apt repository offers
    (the candidate), and when a candidate is newer than some node's version, **Upgrade the fleet to <version>**: a
    master runs the roll-out, each node's line goes to its journal (`journalctl -t hearth` there) and the result
    shows under Requests.
- **Domains** (`/admin/domains`) -- every domain of the realm (docs/domains.md): its owner (the account, linked, or
  "no user"), its registrar account, its state, when the registration runs out and whether auto-renew is on, the glue
  per public resolver (ok or no, and when it was checked) and a headline in words; a **Check now** button per row asks
  the resolvers at once from the login node and queues `domains.check` for the registrar's half. A domain's own page
  (`/admin/domains/show?domain=`) says its status in plain words, what each resolver named and at which addresses, and
  the recent registrar checks with their results. The list scales to thousands of rows: a search box (part of the
  name, any case, answering as you type), filters (state, level, registrar account incl. none, owner incl. none,
  expiring within N days, glue ok or not), headers that sort (click again for the other way), 50/100/250 a page with
  the total, and **Download CSV** of every match in the order shown -- all in the address bar, so a link or a refresh
  keeps it, and all of it works without JavaScript. Under the list, **Buy a domain** (off until a ceiling is set):
  a dry run in words first, then *Buy <domain> for $X* with the domain typed again (docs/domains.md "Buying a domain").
- **Activity** (`/admin/activity`) -- the identity audit log, newest first, in words ("signed in", "sign-in
  failed", "password set", "suspended", "archived", "deleted", "removed for good", "role granted: admin", "address
  blocked shop@ann.example.com via page", "footer link in mail turned off", "a mail could not be sent (reset)"...),
  with who and the client address; `?email=` one address's events alone, `?last=` 50 by default, 500 at most.
- **Requests** (`/admin/requests`) -- the queue: what was asked, by whom and when, its state (queued, running,
  done, failed, cancelled), the node that took it and its result; a queued request can be cancelled; the table
  repaints itself every 15 seconds (`?fragment=1`).

**How a button reaches a node.** The login daemon asks nothing of any node: a button writes a row into
`fleet.requests` (`POST /admin/requests` with the kind -- `certificates.renew`, `backup.run`, `fleet.upgrade` -- its
fields and, for a backup, the node; the admin's address is recorded as the asker), and every node with a database
runs `hearth fleet requests run` each minute, takes the rows its enabled features serve (one node per row, by
`FOR UPDATE SKIP LOCKED`), records the result, and writes its facts. A row nobody serves is failed after an hour.
Without the table (nodes before 0.89.0, or a realm whose fleet feature has no database) every page still renders
and says, where a button would be: "The request queue is not set up on this realm yet (it needs hearthd 0.89.0 on
the nodes and the fleet feature with a database)."

```
GET  /admin                    home
GET  /admin/fleet              the fleet screen (?fragment=1 the grid alone); /admin/fleet.json the overview
GET  /admin/accounts           search (?q=), the lists (?status=disabled|archived|over), the counts
GET  /admin/accounts/suggest   ?q= (two characters or more): [{ email, display_name, status }], ten at most
GET  /admin/accounts/show      ?email=: the account page (anything that is not an account becomes a search)
POST /admin/accounts/status    email, status=active|disabled|archived
POST /admin/accounts/password  email, password
POST /admin/accounts/role      email, role, action=grant|revoke
POST /admin/accounts/link      email, how=mail|show   a reset link (an invitation when the account has no password yet)
POST /admin/accounts/limit     email, feature=mail|drive, size   the account's mailbox or drive limit: a size, 0, or default
POST /admin/accounts/delete    email, confirm (the address, typed)
GET  /admin/invite             the invitation form and the add-account form
GET  /admin/limits             recipients a day for a limited account, and the invite numbers
POST /admin/limits/sends       per_day (0..100000) or default=1   the realm's number for a limited account
POST /admin/invites/settings   limit, days (empty = the config's)  the realm's invite numbers
POST /admin/accounts/send-limit  email, per_day | unlimited=1 | default=1   the account's own number while limited
POST /admin/accounts           email, name, password, admin        a new account with a password
POST /admin/accounts/invite    email, name, admin, how=mail|show   a new account without one, and its invitation link
GET  /admin/features           the cards;  /admin/features/certificates | backups | mail | fleet  the pages
GET  /admin/activity           ?email=, ?last=
GET  /admin/requests           the queue (?fragment=1 the table alone)
POST /admin/requests           kind, its fields (bundle, force; target for backup.run), back (a page under /admin to return to)
POST /admin/requests/cancel    request_id
```
The POSTs need an `Origin` under `base_domain`, like the account page's.

### Limits
The account page shows what its **mailbox** and its **drive folder** hold against their limits -- "mailbox 2.2 GB
of 1 TB", "drive 312 MB of 1 TB" -- with a small form each: type a size (`500M`, `2G`, `1.5T`; `0` or `unlimited` for
none) or `default` and press set. An account over a limit is marked in words and colour ("-- OVER" after the use),
since over its mailbox limit it can neither receive nor move mail; the Accounts page counts and lists the accounts
over a limit. The block's words give the realm's defaults, read-only: `features.mail.quota` and `features.drive.quota`
are the mail and drive nodes' config, so those nodes record their effective default in the database at every `hearth
apply` and the page shows it from there ("not recorded yet" until one has). The login node runs neither feature: it
reads `mail.quotas`, `mail.usage`, `mail.settings`, `drive.quotas`, `drive.usage` and `drive.settings` straight through
its own database handle (`Hearth::Quotas`, the realm's role owns the tables) and writes the quota rows the same way --
Dovecot reads `mail.quotas` at the next sign-in or delivery, the drive daemon reads `drive.quotas` on every request. A
feature whose tables are not in the database (a realm without mail) shows nothing for it. The mailbox use is what the
mail nodes last recorded (`hearth mail usage`, every ten minutes; `docs/mail.md` "Quotas"), the drive's the running
total the drive daemon keeps (`docs/drive.md`).

## The footer link, per account

When the mail feature's click-to-block link is on anywhere in the realm, the account page offers the block "The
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
