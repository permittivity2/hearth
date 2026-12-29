# webmail -- Roundcube at webmail.<base_domain>

`hearth enable webmail` (needs `web`, and the mail feature here or `mail_host` below) installs Roundcube and
PHP-FPM and serves Roundcube behind nginx at `webmail.<base_domain>`. Sign in with an account (the address, or
just the part before the @): Roundcube talks to this machine's Dovecot (IMAP over STARTTLS on 143) and sends
through Postfix's submission port with the same credentials -- or, on a node without the mail feature, to the
mail server `features.webmail.mail_host` names, the mail pool's vip ("Webmail on the web pool" below).

```yaml
features:
  webmail:
    enabled: true
    host: webmail          # under base_domain
    title: Mail            # shown in the browser
    password: true         # Settings > Password changes the account's password (through identity)
    dark: true             # dark by default; false: the browser's preference decides
    mail_host: 203.0.113.41   # where IMAP (993) and submission (587) are when the mail feature is not here: the mail
                              # pool's vip (default: features.mail.vip when the mail feature here has one, else this
                              # node's Dovecot and Postfix)
    mail_name: mail.example.com      # the name the mail server's certificate carries (default: imap.<base_domain> for
                                     # IMAP and smtp.<base_domain> for submission when mail_host is an address)
    carddav: http://127.0.0.1:5232   # Radicale, for the suite's address book in Roundcube ("The suite's address
                                     # book" below); default: the calendar feature's listen when it runs here
```

How it is set up:

- Roundcube's packages normally configure a database and a web server through debconf. Hearth answers
  those questions first ("no") and provisions things itself: a `roundcube` role and database on the suite's
  cluster, the schema from the distribution's dbconfig data, `/etc/roundcube/config.inc.php` written in full
  (database DSN, IMAP/SMTP hosts, `des_key` session secret from `/etc/hearth/secrets/webmail.des_key`,
  `username_domain = base_domain`, installer off). With the database on another node the role, database and
  schema are made there as the cluster's superuser (the password `hearth import` brings); every webmail node
  carries the same `webmail.password`, and one whose file does not open the existing role is told to import
  it, never to overwrite it (`docs/db.md`, "Roles of the features on a shared database").
- PHP runs in php-fpm; its unit name carries the PHP version (`php8.5-fpm.service`), which the module
  works out from the distribution before installing, so hearth gates the right unit.
- The nginx site is a PHP site of the web feature: static files from `/var/lib/roundcube/public_html`,
  `.php` through the php-fpm socket, Roundcube's internal directories denied.
- With the mail feature here, Roundcube talks to Dovecot and Postfix on the loopback and accepts whatever
  certificate they serve (the mail feature's self-signed one until the certificates feature). With `mail_host`
  the mail server's certificate is verified ("Webmail on the web pool", below).
- **Settings > Password** changes the account's password where it lives, in the identity schema -- the same
  credential the login service, IMAP and submission check. Roundcube's `password` plugin (package
  `roundcube-plugins`) hashes the new password the way hearth does (SHA-512 crypt, 100000 rounds) and calls
  `identity.set_password(email, hash)`, a function the identity feature ships: it runs as the schema's owner,
  writes the credential and the audit row, and refuses anything but an active account and a real hash. The
  `roundcube` role may execute that function and nothing else in identity (hearth grants it as the cluster's
  superuser, wherever the database is). The current password is required; at least 10 characters, like the account page.
  `/etc/roundcube/plugins/password/config.inc.php` is hearth's. `password: false` turns it off.
- **`hearth account deprovision <email> --purge`** removes the account's rows from the `roundcube` database too:
  its user row, and by cascade its preferences, identities, Roundcube's own address book and the caches (the
  suite's address-book cache among them). Through the roundcube role over the network, as Roundcube itself
  connects, so it works where the database is on another node; the plan lists it as `webmail: Roundcube rows`.

## Webmail on the web pool

The `mail.<base_domain>` -> webmail redirect site comes along: with `mail_host` set it is written on this node too, so
a mail pool without the web feature keeps its browser name answering.

Roundcube keeps nothing on the node but its config: its state is the `roundcube` database on the suite's
cluster, its sign-in is the login service's, and the mail it shows is wherever Dovecot is. So on a split suite
-- a mail pool behind `features.mail.vip`, a web pool with the login and the other apps (`docs/redundancy.md`)
-- it belongs on the web pool, talking IMAP and submission to the mail pool. Two settings, on every webmail node:

```yaml
features:
  webmail:
    enabled: true
    mail_host: 203.0.113.41       # the mail pool's vip: IMAP over TLS on 993, submission with STARTTLS on 587
    mail_name: mail.example.com   # optional: the name on the mail pool's certificate (the default is below)
```

- **`mail_host`** is where IMAP and submission are: an IPv4 address -- the mail pool's vip, which the node
  holding the mailbox side answers (`docs/mail.md`, "The vip") -- or a host name. Without the mail feature on
  this node it is **required**: `hearth enable webmail` and `hearth apply` refuse with *webmail needs the mail
  feature here, or features.webmail.mail_host naming the mail server (the mail pool's vip)*, and `hearth status`
  reports the same problem, until it is set. With the mail feature here it is optional: on a mail pool
  (`features.mail.vip` set) Roundcube talks to the vip by itself, verified under the same names -- only the
  holder serves the mailboxes, a node's own Dovecot must not be asked -- and an explicit `mail_host` still wins;
  on a mail node without a vip the config is what it always was: `tls://localhost:143` and `tls://localhost:587`,
  the local certificate taken as it is.
- With `mail_host`, `config.inc.php` gets `imap_host = 'ssl://203.0.113.41:993'` and `smtp_host =
  'tls://203.0.113.41:587'` (Roundcube 1.6 takes the scheme and the port in the host), and the **certificate is
  verified**: `imap_conn_options` and `smtp_conn_options` carry `verify_peer`, `verify_peer_name` and `peer_name`
  -- **`mail_name`** when set; otherwise the names the mail feature puts on its certificate, `imap.<base_domain>`
  for IMAP and `smtp.<base_domain>` for submission, when `mail_host` is an address, and the host name itself when
  it is a name -- and `cafile` the system bundle (`/etc/ssl/certs/ca-certificates.crt`), so a mail pool with a
  Let's Encrypt certificate verifies. When this node carries the Hearth CA (`/etc/hearth/tls/ca.crt`, the
  certificates feature's copy, or `/etc/hearth/ca/ca.crt` from `hearth cert ca import`), `cafile` is that and
  `capath` the system store (`/etc/ssl/certs`): PHP takes one `cafile`, and naming either leaves OpenSSL's default
  paths out, so the store comes along as a directory -- a mail pool signed by the Hearth CA verifies, and so does
  a public one. The options are PHP's stream-context options (`php.net/manual/en/context.ssl.php`), which is
  what Roundcube hands them to.
- **XOAUTH2 across nodes needs nothing more.** Roundcube hands the login's token to Dovecot, wherever it is, and
  Dovecot asks the login service whether it is live (`docs/mail.md`, "XOAUTH2") -- on a mail pool without the
  login feature, the mail nodes find it by themselves (the login's tables in the identity schema -> `login.<base_domain>`; `features.mail.oauth_url` to say otherwise). Settings > Password
  writes through the identity schema over the suite database, from any node.
- **The `mail.<base_domain>` redirect** ("The mail host name in a browser", below) is the mail feature's name, so
  it is served where the mail feature runs, not on a web node. The edge routes `webmail.<base_domain>` to every
  node that serves it (`docs/edge.md`): webmail on the web pool and still on the mail pool both answer.
- **The doctor** probes the mail server on 993 (a TCP connect, no credentials) and notes *the mail server
  203.0.113.41 does not answer on 993 (IMAP over TLS)* when it does not; `hearth status` names the mail host
  (*mail at 203.0.113.41*), and `hearth webmail status` says whether 993 answers and which names the certificate
  must carry. Nothing opens in the firewall: webmail makes connections, it takes none but the web feature's.

## The mail host name in a browser

People type the mail host out of habit. When the mail feature runs on this node under another name than
webmail's (`mail.<base_domain>` as a rule), that name on 80 and 443 answers with a redirect to webmail, the
path kept; the certificate covers it already (the mail feature serves it). A site of your own on that name
in `features.web.sites` wins.

## Signing in: once, for the suite

Roundcube has no sign-in form of its own here, and signing out of it signs you out of the suite: a plugin of
hearth's (`hearth_sso`, written into Roundcube's plugin directory at every apply; also the account menu and the
dark default, "The suite's look" below) sends the browser from
Roundcube's logout on to the login service's `/logout`. A visitor to `webmail.<base_domain>` is sent to the login
service (`login.<base_domain>/oauth/authorize`); someone already signed in anywhere in the suite comes
straight back into the inbox, a stranger sees the suite's sign-in form once and is then signed in
everywhere. Under the hood Roundcube is an OAuth2 client of the login service (`identity.oauth_clients`,
client `roundcube`, registered by this feature at every apply with the redirect URI Roundcube builds,
secret in `/etc/hearth/secrets/webmail.oauth_secret`, one for the suite: `hearth export | import` carries it to every webmail node, since a node with a secret of its own would re-register the client and break the others), trades the code for tokens at the login's own
address (the loopback when the login runs here), and signs in to IMAP and submission with XOAUTH2; Dovecot
asks the login whether the token is live (`docs/mail.md`, "XOAUTH2"). Tokens hang off the suite session:
signing out at `login.<base_domain>/logout` ends them, and Roundcube's next IMAP step fails and sends the
visitor back to the login. Signing out inside Roundcube ends Roundcube's own session only.

`features.webmail.oauth: false` keeps Roundcube's own form (email and password against Dovecot). While the
identity schema is older than 007 (no OAuth tables yet), the form stays too and `hearth status` says so.

## Writing from a masked address: identities

Every account owns a domain, `<local>.<domain>`, and any address at it is the account's (`docs/mail.md`, "Every
account's own domain"). To write *from* one in Roundcube -- so the shop only ever sees `shop@ann.example.com`
-- add it under Settings > Identities. The `hearth_sso` plugin checks every identity saved (`identity_create`,
`identity_update`): its address must be one the account may write from, by the rule Postfix's submission keeps
(`smtpd_sender_login_maps`, `Hearth::Mail::sender_query`) -- the account's own address, any address at its own
domain, an alias of its (an administrator's `hearth account alias` row, on any of the suite's mail domains), or any
address at a domain whose catch-all is its. The plugin asks the suite's database (`identity.may_send_from`, schema
identity 017) and a refusal names what is allowed in words: "An identity here can only use an address that is yours:
ann@example.com, any address at ann.example.com, sales@example.net or any address at example.org." (A domain merely
being one of the suite's is not enough: the account must hold an alias there or the domain's catch-all.) Without the
suite's database at hand the plugin falls back to the old rule: the account's address or one at its own domain. The
same rule holds at the server whatever a client sends: a From the account does not own is told `554 5.7.1 Sender
address rejected: not owned by user`. The identity Roundcube makes at the first sign-in carries the account's
address and is never questioned.

### Identities filled in by Hearth

At each sign-in (the plugin's `login_after` hook) Roundcube's identities are filled in: **one identity for every
address the account may write from** -- its own address (the default, when it has no default yet), each alias of its
that delivers to it (not paused, not a forward, not at its own domain, and not at a domain whose catch-all is its: that
domain's one identity stands for it), and `<local>@<domain>` for each domain whose catch-all is its (when nobody else
holds that address) -- no cap: an account with a thousand aliases gets a thousand identities. The masked addresses at its own domain get no row each:
any of them may be added by hand, as above. The list is `identity.from_addresses(email)` in the suite's database
(the same list the API's `mail-identities` answers, `Hearth::Identity::Account::from_addresses` in Perl; t/80 keeps
the two equal), and the work is one function in the roundcube database, `hearth_sync_identities(username, rows)`:

- an address that already has a live identity -- made by anyone, in any letter case -- gets no second one;
- what Hearth makes is tagged in the table `hearth_identities` (identity id, user id, address); an identity the person
  deleted stays deleted (its tag remembers it);
- a tagged identity whose address is no longer the account's (the alias removed or paused, the catch-all gone) is
  dropped the way Roundcube deletes (`del = 1`) -- never the default, never one whose address the person changed,
  never an identity the person made;
- names, signatures, reply-tos and Bcc are never written: a name or signature the person set on a Hearth identity
  stays;
- running it again changes nothing.

`sudo hearth webmail sync-identities [<email>]` runs the same for one account or for every account Roundcube knows,
from a webmail node (between sign-ins, after an administrator's alias change). `hearth apply` on a webmail node with
the suite's superuser makes the function and its table (as the roundcube role, versioned: a newer hearthd replaces
the function) and grants the roundcube role EXECUTE on `identity.from_addresses` and `identity.may_send_from` -- with
`identity.set_password`, all it may do in the suite's database; config.inc.php carries the connection as
`hearth_identity_dsn`. The plugin passes no list of mail domains: a webmail node rarely carries
`features.mail.domains`, so the account's own domain is taken as served (as the plugin always did). A failure is
written to Roundcube's errors log and never stands in the way of the sign-in.

### Your identities, over the API and on the account page

The rows above are the person's to see and change from outside the webmail too: the API's mail-identity-list,
mail-identity, mail-identity-create, mail-identity-update and mail-identity-delete (`docs/api.md`, "Mail") and the
account page's **Your identities** (`account.<base_domain>/account/identities`, `docs/login.md`) run the same code,
`Hearth::Webmail::Identities`, on Roundcube's own `identities` table -- what the phone apps' Settings show. Each row:
the address, the name, organization, reply-to, Bcc, signature (and whether it is HTML), whether it is the default,
`made_by` (`hearth`: a row nobody typed -- filled in by the sync, or the account's own address, which Roundcube makes by itself
at the first sign-in; `you`: a row the person added), when last changed. The sync names a row with an empty name that nobody
changed since its user was made -- the one Roundcube makes at the first sign-in, `name: ""` -- with the account's display name,
once (the row is tagged then, so a name the person clears later stays cleared); a name anyone typed, or a row edited since,
is never written over.

- **The list** runs the sign-in's sync first (`hearth_sync_identities`, above), so every address the account may write
  from has its row even if the webmail was never opened; a search box (`q`) over address and name, a page at a time --
  an account with a thousand aliases has a thousand identities.
- **An account that never opened the webmail** has no Roundcube user yet: one is made for it under the mail server
  Roundcube files it by at that account's first sign-in (`users.mail_host`, the bare host of `imap_host`) -- so it is the
  row Roundcube finds then: `features.webmail.mail_host` where the config names it, else (the webmail on the node with the
  mail feature) the mail vip or `localhost`, else the server the webmail's users signed in to last, else the mail server
  the API opens (`docs/api.md`, "Mail"). Only a suite that knows none of these answers 409, in words (open the webmail
  once). Users on several mail servers (a suite whose webmail moved from the mail nodes to the web pool) are no reason to
  refuse any more: the configured one wins.
- **Adding** takes an address the account may write from (the rule the submission port enforces:
  `Hearth::Identity::Store::address_kind`; refused naming what is allowed) and not one it has a live identity for.
- **Changing** writes only the fields given; `default` moves the default (one at a time). The sync never writes over
  any of it.
- **Removing** is Roundcube's own delete (`del = 1`); the row is tagged in `hearth_identities` (tagged now if the
  person had made it), so the sync never makes it again. The default is not removed -- another is made the default
  first. The address stays the account's to write from.
- **The reach.** The API and the login daemon connect to the database `roundcube` of the suite's cluster as the
  suite's own role (`db.password`, on every node) -- no webmail secret travels. `hearth apply` on a webmail node that
  reaches the superuser grants that role what this needs there (`Hearth::Webmail::identities_grant`: CONNECT;
  SELECT, INSERT, UPDATE on `users` and `identities`; SELECT, INSERT, DELETE on `hearth_identities`; the two
  sequences; never a DELETE of Roundcube's rows) and says so once. Until then the abilities answer 503 naming that
  fix; a suite without the webmail answers 404.

Every change is audited (`identity.created`, `identity.changed`, `identity.removed`, with `via` api or page).

## The suite's look

Roundcube wears the same look as the other apps, through supported Roundcube options and a plugin of
hearth's -- no skin or template of Roundcube's is edited, so a Roundcube upgrade changes nothing here.

- **The logo and the tab icon are the theme's** (`docs/theme.md`): `skin_logo` in `config.inc.php` names
  `/_theme/logo.svg` for every template and `/_theme/favicon.svg` for the tab, as full URLs on the
  webmail host (`https://webmail.<base_domain>/_theme/logo.svg`; nginx serves the merged theme at
  `/_theme/` on this site too). Full URLs on purpose: Roundcube rewrites a bare absolute path into its
  skin directory. Put your logo in `/etc/hearth/theme/default/logo.svg` and run `hearth apply`;
  Roundcube shows it at the next page load. The elastic skin sizes the rail's logo itself (at most
  5.6rem wide on a desktop, 40px on a medium screen).
- **The logo opens the suite's account menu**, as in every other app: the signed-in address, "Manage
  your account" (the login's `/account` page), the suite's other apps (the theme's launcher list without
  webmail itself and the account page), and "Sign out", which runs Roundcube's own logout command -- so
  it ends the suite session too (above). The menu is the `hearth_sso` plugin's: its PHP puts the menu's
  markup in the page footer, its script wraps the skin's logo in a button that opens it through the
  skin's own `UI.popup_init()` (the same popover, outside-click close and keyboard handling as the
  skin's menus). A button, not a link: the skin hides links in the rail's header on anything wider than
  a phone. On a phone, where the rail is a slide-in menu, the logo keeps its place next to the close
  button. Without the skin's popup machinery (another skin) the logo goes to the account page instead.
- **Dark by default.** Roundcube's elastic skin has a light and a dark mode and reads a `colorMode`
  cookie (`dark` or `light`) before the browser's preference; there is no server-side setting for it
  in Roundcube 1.6. The plugin gives a browser without the cookie one saying `dark`. The skin's own
  **Dark mode / Light mode** button at the bottom of the rail changes it from then on, and the skin
  keeps that choice for a year. `features.webmail.dark: false` leaves the colour to the browser.

The plugin is five files in `/usr/share/roundcube/plugins/hearth_sso/` (`hearth_sso.php`,
`hearth_contacts.php`, `hearth_sso.js`, `hearth_sso.css`, `localization/en_US.inc`), written at every apply
when they differ, linked from `/var/lib/roundcube/plugins/`, and removed with `oauth: false` and by `hearth
forget webmail`. It reads the keys hearth writes into `config.inc.php`: `hearth_logout_uri`,
`hearth_account_url`, `hearth_sites` (a list of `href`/`label` pairs, full URLs with the site's scheme),
`hearth_dark_default`, and `hearth_carddav_url` / `hearth_contacts_name` for the address book below.

## The suite's address book

With the calendar feature on the same node, Roundcube's **Contacts** tab shows a second source next to
Roundcube's own *Personal Addresses*: **Contacts** -- the account's address book, the cards the contacts app
(`docs/contacts.md`) and a phone keep in Radicale over CardDAV. Searching the tab searches it, opening a card
shows it (photo included), the compose window's autocomplete draws on it as well as on Roundcube's own
book (`autocomplete_addressbooks = ['sql', 'hearth_contacts']`), Roundcube's contact form **makes,
changes and deletes** contacts in it, and its **groups** on this source are the contacts app's **labels**: a
contact saved or labelled in webmail is on the contacts page at once and on the phone at its next sync, one
made or labelled there is in webmail at its next look (within a minute). Every live address
book of the account is in the one source; the contacts app's **Trash** book is left out. Roundcube's own
*Personal Addresses* stays, for what Roundcube keeps of its own.

**Writing from Roundcube** follows the contacts app's rules (`docs/contacts.md`, "How it writes"):

- **A new contact** (Create in the Contacts tab, or "Add to address book" from a message with *Contacts*
  chosen) becomes a vCard 3.0 with a fresh UUID as `UID` and file name, `PRODID:-//Hearth//webmail//EN` and
  `REV`, in the account's first address book -- made as *Contacts* when the account has none -- written with
  `If-None-Match: *`, so nothing is ever replaced by accident.
- **An edit** fetches the stored card and rewrites only the properties Roundcube's form owns -- `FN`, `N`,
  `NICKNAME`, `ORG` (the company; units a phone wrote after it stay), `TITLE`, `EMAIL`, `TEL`, `ADR`, `BDAY`,
  `URL`, `NOTE`, the `X-` fields of Roundcube's form (department, gender, maiden name, anniversary, assistant,
  manager, spouse, the instant-messaging names), `PHOTO` only when the photo was changed, `REV` -- each where the
  old one stood, rendered by Roundcube's own `rcube_vcard`, so a card written here reads back exactly as one of
  Roundcube's own. Every other line goes back out as it came in: the contacts app's labels and favorite
  (`CATEGORIES`), its `X-HEARTH-*` lines, Apple's `item1.X-ABLabel` groups, `X-ANDROID-CUSTOM`, `KEY`, `GEO`,
  a photo the form did not touch, the card's own version (a 4.0 card stays 4.0). The write carries `If-Match`
  with the ETag of the version Roundcube last showed; changed on a phone or on the contacts page meanwhile,
  nothing is overwritten and the form says *"This contact was changed somewhere else after webmail last looked
  at it; nothing was overwritten. Open it again to see the saved version, then make your change on that."*
- **A photo** uploaded in the form (Roundcube scales it to 160 px) is carried in the card as the contacts app
  carries one: `PHOTO;ENCODING=b;TYPE=JPEG` (PNG, GIF) in a 3.0 card, a `data:` URI in a 4.0 card; the form's
  *Delete* takes it off. A photo that is a link stays a link until the form replaces or removes it.
- **Delete** is the contacts app's Delete: the card, stamped `X-HEARTH-TRASHED` with when, goes into the
  account's **Trash** address book (made the first time) and then leaves its own with `If-Match` -- so it
  leaves the phone too, and the contacts page's Trash lists it with **Restore**. Roundcube's own Undo is not
  offered (the Trash is the undo); what has sat there longer than `features.contacts.trash_days` is dropped by
  the contacts feature's timer.
- **Required:** well-formed email addresses, and a name, a company, an email address or a phone number -- the
  contacts page's rule; Roundcube shows the message.

**Groups are the contacts app's labels.** The group list under *Contacts* is the labels in use -- the distinct
`CATEGORIES` across the account's live cards, sorted, **Starred** (the contacts page's favorites) left out --
and a group's members are the cards carrying that label; the ID Roundcube passes around is the name, URL-safe
base64 like a contact's ID. Choosing a group narrows the list, the search and the count to its members; the
*Groups* tab of a contact ticks its labels; the compose window's autocomplete offers *Friends (3)* and expands
it to every member with an email address, as does *Compose* on a selected group. Every change is a rewrite of
the `CATEGORIES` line of the cards concerned and of nothing else on them (`REV` bumped), with `If-Match` on the
version just fetched -- a card changed on a phone in that moment is skipped and Roundcube says so:

- **Add to group / remove from group** (drag and drop, the *Groups* tab, *Remove from group*) writes the label
  onto the card or takes it off; the star and the other labels stay; a card already in the state asked is
  skipped, and Roundcube counts what changed (*"No group assignments changed."* when nothing did). A new
  contact saved while a group is selected gets its label, as in Roundcube's own book.
- **Rename** rewrites every card carrying the label, as the contacts page's labels page does (`docs/contacts.md`);
  renamed to a name another label has, the two become one. **Delete** takes the label off every card carrying
  it -- **the contacts stay**, only the label goes.
- **Create group** has no card to write an empty label on, so the new group **waits** in Roundcube's per-user
  cache until the first contact is dragged into it; then it is a label like any other, on the contacts page
  and on the phone. While it waits it is listed only in webmail, and *a label with no contacts in it is
  forgotten after a while* -- when the cache lapses (a day without the address book being used), or when the
  label is deleted. Creating a group with the name of a label in use is that label (no *Friends (2)*).
- A label name is 1 to 100 characters as on the contacts page; a comma in it (the `CATEGORIES` separator)
  becomes a space; *Starred* cannot be made, renamed to or chosen as a group.

How it works: `hearth_contacts.php`, part of the `hearth_sso` plugin, is an `rcube_addressbook` of Hearth's
own -- no third-party Roundcube plugin exists in a stock package. It asks Radicale on the loopback **as the
signed-in account**: Radicale runs with `auth type = http_x_remote_user`, so a request carrying
`X-Remote-User: <address>` is that account, with its rights and nobody else's -- exactly what the contacts app
does. One `PROPFIND` finds the books and their ctags, one `addressbook-query` `REPORT` per book brings the
cards; plain PHP streams, cards parsed by Roundcube's own `rcube_vcard`. The cards (without photos) are kept
in Roundcube's per-user cache (the `cache` table of the `roundcube` database): for a minute nothing is asked
of Radicale, then one `PROPFIND` says whether a book changed and only that book is fetched again; a write puts
the card as stored (or takes it out) into the cache at once and forgets that book's ctag, so the next check
fetches the book again. When Radicale is down the source is empty (or what the cache has), one line goes to
`/var/log/roundcube/errors.log`, a save says the server did not answer, and the rest of Roundcube works as
before.

`hearth_carddav_url` in `config.inc.php` is the calendar feature's `listen` (`http://127.0.0.1:5232`) when
calendar is enabled on this node; `hearth enable calendar` after webmail is enough -- webmail renders its
config again after any feature is enabled (`reconcile`). On a fleet where webmail and calendar run on different
nodes, `features.webmail.carddav: http://<calendar node>:5232` points at that Radicale, which must listen there
(`features.calendar.listen`). **The header is the credential**: that URL must be the loopback or an address
only the fleet reaches (the service plane, a firewall rule) -- never a public one, since anyone who can reach
Radicale with a made-up `X-Remote-User` is that account. `carddav: false` turns the source off. The plugin is
off with `oauth: false`, and with it this source.

## Verbs

```
sudo hearth webmail status     answering behind nginx? which PHP; where the mail is, does it answer
hearth webmail url             http://webmail.<base_domain>/
sudo hearth webmail sync-identities [<email>]
                               fill in Roundcube's identities from the addresses an account may write from
```
