# identity -- accounts, roles and sessions

`hearth enable identity` applies the identity schema to the realm's database (so `db` must be
enabled, or a `database:` block must point at a cluster) and gives you the `hearth account` verbs.
There is no daemon yet; the login service will sit on this schema.

## Verbs

```
sudo hearth account list [--all|--archived]              the active and disabled accounts (--archived: the archived ones; --all: everything)
sudo hearth account add <email> [--name <n>] [--role <r>]... [--no-password]
sudo hearth account show <email>                         details, roles, every table holding its rows
sudo hearth account passwd <email>                       new password (stdin); every session, personal API token, connected app
                                                         and trusted browser of the account goes with the old one (docs/login.md)
sudo hearth account security [--set <name>=<value>]... [--default <name>]... [--json]
                                                         the realm's sign-in security settings, shown or set (docs/login.md
                                                         "Sign-in security settings"); no code asked of root
sudo hearth account app-passwords <email> [ls] [--all] [--json]
                                                         the account's app passwords (never a secret) and its rule on the main
                                                         password for mail, calendar, contacts and files (docs/login.md "App passwords")
sudo hearth account app-passwords <email> revoke <id>|--all   revoke one (or every one); audited, the person mailed
sudo hearth account app-passwords <email> require on|off the account's own requirement (the main password refused there at once)
sudo hearth account invite <email> [--name <n>] [--role <r>]... [--mail]   an account without a password + a one-time link (7 days) to set one
sudo hearth account reset-link <email> [--mail]          a one-time link (2 hours) to set a new password; printed, or mailed with --mail
sudo hearth account disable|enable <email>               disable ends its sessions (the admin page says Suspend)
sudo hearth account archive|restore <email>              set aside for good unless restored: locked like disable, out of the lists, everything kept
sudo hearth account lock <email> [--why <words>]         LOCK (not suspend): everything signed in goes, no sign-in, nothing sent; mail still arrives (docs/login.md "Locking an account")
sudo hearth account unlock <email>                       unlock it -- the one way back for a locked administrator besides another administrator
sudo hearth account unlock-requests [--all] | approve|deny <id> [--note <words>]   the locked accounts' requests to be unlocked, and the answer to one
sudo hearth account role <email> grant|revoke <role>
sudo hearth account roles
sudo hearth account deprovision <email> [--purge] [--dry-run]
sudo hearth account sessions purge                       delete expired sessions and spent or expired one-time links
sudo hearth account sessions hash                        store session ids as hashes from now on and rewrite the plain ones (docs/login.md "Sessions")
sudo hearth account alias add <address> <email> [--forward-to <outside>]   an extra address for an account
sudo hearth account alias remove <address> | list [<email>]
sudo hearth account alias disable|enable <address>          pause an alias (mail to it is refused) or resume it
sudo hearth account alias add @<domain> <email>                 a catch-all: everything else at the domain reaches that account
sudo hearth account import [--dry-run] < accounts.jsonl  accounts from another system, passwords and aliases kept (below)
sudo hearth account check-schema                         the deletability rule, live
sudo hearth account invites [<email>] | send <email> <address> [--link] | revoke <email> <id>   invites (docs/invites.md)
sudo hearth account standing <email>                     standing (good, limited, banned), score, history, the invite tree
sudo hearth account limit|ban <email> --reason <words> [--not-abuse]   limit or ban; for abuse the tree above loses points
sudo hearth account reinstate <email> --reason <words>   good standing again, the points given back
sudo hearth account credit run [--day <date>] | rules [<name> <value>]   the daily job; the score's constants
sudo hearth account devices <email> [--all] | rm <email> <uuid>   the account's devices (docs/notifications.md); rm ends its sessions and tokens
sudo hearth account notifications ls [<email>] [--device <uuid>] [--last <n>] | kinds | purge
sudo hearth account notifications send <email> --kind <kind> [--payload <json>] [--device <uuid>]   a notification to its devices (audited)
```

A new account may not take a reserved name at a domain of the realm (`whathappened`, `postmaster`, `abuse`, `admin`,
`root`, `hostmaster`, `webmaster`, `security` and a few more; `docs/invites.md`): `add` and `invite` refuse it.

`invite --mail` sends the realm's welcome mail: the link to set the password, and the phone app's connect
link with its QR attached (`docs/login.md`, "The phone app: the connect link and the QR"; the QR needs
`libimager-qrcode-perl`, a dependency of hearthd, and is left out where it is missing). `reset-link --mail`
sends the link alone.

Passwords are read from standard input (a hidden prompt on a terminal, or piped), never taken as
arguments. They are stored as SHA-512 crypt(3) hashes with 100000 rounds; an imported account keeps the
hash it came with (see Importing), and whatever prefix a stored hash has decides how it is checked.

## Importing accounts from another system

`hearth account import` reads one JSON object per line on standard input (UTF-8) and creates the accounts that do
not exist yet, **with their password hashes as they are**, so nobody has to reset a password:

```
{"email":"ann@example.com","name":"Ann","roles":["user"],"status":"active",
 "password_hash":"$argon2id$v=19$m=65536,t=3,p=1$...","aliases":[
   {"address":"shop@example.com","enabled":false},
   {"address":"@example.com"},
   {"address":"old@example.com","forward_to":"ann@elsewhere.example"}]}
{"email":"bob@example.com","aliases":[{"address":"@other.example"},{"address":"leak@other.example","enabled":false}]}
```

Hash kinds taken: sha512-crypt (`$6$`), sha256-crypt (`$5$`), bcrypt (`$2y$`), yescrypt (`$y$`) -- all
checked through crypt(3) -- and argon2 (`$argon2id$`, `$argon2i$`, `$argon2d$`, checked with
Crypt::Argon2, which the login feature installs; Dovecot has its own ARGON2 schemes and the mail feature
hands it the right prefix). `roles` defaults to `[user]`, `status` to `active` (`disabled` locks the
account), `aliases` are added when missing (`enabled: false` = paused, `@domain` = catch-all,
`forward_to` = delivered elsewhere). Addresses at the account's own domain (`anything@ann.example.com` for
`ann@example.com`, `docs/mail.md`) need no alias at all -- only the blocked ones come in, as paused aliases.
`"password_hash": null` makes an account with no password (send an invitation). An account that exists is left alone, its missing aliases still added, so an import can be
repeated. A line **without a `password_hash` key at all** is aliases only: the account must be here already (`exists
(aliases only)`, its missing aliases added and counted as usual); if it is not, that line is a fault (`no such account here
and no password_hash: import the account first`) and the others go on. An exporter writes such lines for what sits
under one domain but belongs to an account of another -- a catch-all domain routed into a mailbox of the main one, and
the blocked addresses under it (`docs/migration.md`). A line with a fault is reported and skipped (exit 1 at the end);
`--dry-run` tells what would happen, in the same words with "would". Writing the exporter for the old system is that
system's job; this is the format it writes.

## Suspending and archiving

An account has one of four statuses. **active** is the ordinary one. **disabled** (the admin page says *Suspend*)
locks it: no sign-in, its sessions ended, and since every mail lookup asks for an active account, mail to its address
and to every masked address of its own domain is refused at the door while it lasts (the sender sees the bounce);
`enable` undoes it. **archived** is the same lock meant to stay: the account leaves `list` and the admin page's
day-to-day lists (`list --archived` names them), everything it owns -- mailbox, drive folder, notes, calendars -- is
kept as it is, and `restore` brings it back whole; it is for someone who has left but whose things may be wanted
again. **deleted** is what `deprovision` leaves (below). The page shows an account's status and the stamp of its
last change (`disabled_at`, `archived_at`, `deleted_at`).

Standing (good, limited, banned) is apart from the status: `docs/invites.md`. Suspend stays the stop of sign-in and
mail altogether. The **lock** (identity 030, `locked_at`) is apart from the status too: no sign-in and nothing sent, but
mail still arrives, and its owner can set it off from a security notice mail and undo it (`docs/login.md` "Locking an
account"; `docs/glossary.md`).

## Deprovisioning

`deprovision` soft-deletes: status `deleted`, sessions and credentials removed, the row kept (grace
period; the email stays reserved). `--purge` deletes the account row, and **every row the account owns
anywhere goes with it** -- that is the schema rule, not a sweep:

> Every table that belongs to an account carries `account_id REFERENCES identity.accounts (account_id)
> ON DELETE CASCADE` (an audit log may use `ON DELETE SET NULL` to keep its rows and lose the link).

`--dry-run` walks the foreign keys and prints each table with its rule and how many rows would go.
Things an account owns **outside the database** are part of the walk too: an enabled feature can
implement `account_objects($email, %o)` (describe them) and `account_purge($email, %o)` (remove them); the mail
feature does, for the mailbox (the maildir and its index, removed as vmail -- `docs/mail.md`, "Deleting an account"),
the drive feature for the account's folder, the calendar feature for the calendars and address books. They are
listed with the rows (`mail: mailbox   DELETE   /var/mail/vhosts/example.com/ann (12 MB)`) and `--purge` removes them
before the database rows go. A store feature of the realm that does **not** run on the node where the command runs (the
fleet overview's columns; mail, drive, calendar and webmail) gets the same request the admin page's Delete queues --
`<feature>.purge-account { email, account_id }` in `fleet.requests`, taken by a node that runs it within a minute
(`docs/fleet.md`, "Admin requests"; `--dry-run` lists them as `REQUEST`), so the maildir, the drive folder, the Radicale
collections and the Roundcube user with its identities go wherever the command is run; a local hook that fails is queued
the same way. Without the request queue in the realm's database it says what stays and where to run the command too. The
hooks are handed `account_id` too: a store that names its things by the id (the
drive) can still find them when the admin page's Delete has already removed the account row and the nodes remove the
files afterwards by request (`docs/login.md`, "The admin page").
`check-schema` queries the catalog for any table with an `account_id` column that breaks the rule and
exits 1 if one exists; `t/07-identity.t` checks the shipped migrations statically so a build fails
before such a table reaches a database.

## Schema

`schema/identity/001_accounts.sql`: `identity.accounts` (email unique case-insensitively, status
active|disabled|deleted -- `009_archived.sql` adds archived and `archived_at`, timestamps), `identity.roles` (admin, user), `identity.account_roles`,
`identity.credentials` (kind password), `identity.sessions`, `identity.audit` (every change
to an account leaves an event; SET NULL on purge). `002_aliases.sql`: `identity.aliases` (an extra address
that delivers to the account or forwards to an outside address; CASCADE). `006_tokens.sql`: the one-time links
(`identity.tokens`). `007_oauth.sql`: the realm's OAuth clients, codes and tokens. `010_api_tokens.sql`: the API's
tokens (`docs/api.md`) -- `identity.oauth_tokens` takes the kind `personal` (no session; `name`, `scope`,
`last_used_at`) and the refresh rotation's memory (`successor_hash`, `rotated_at`); `identity.accounts.recovery_email`
(where a forgot-password link goes when set); `identity.sessions.via` and `user_agent` (a session the API made).
`011_second_factor.sql`: the second factor (`docs/login.md`, "The second factor") -- `identity.second_factors` (an
account's authenticator app: the key sealed under the realm's login secret, enrolled, confirmed, last used, the time
step of the last accepted code), `identity.recovery_codes` (ten one-time codes, hashed, each spent once),
`identity.sessions.second_factor_at` (when the session last proved the factor), and `identity.oauth_tokens` takes the
kind `admin` (the API's one-hour admin token); personal tokens of scope admin are revoked by it, each leaving an audit row.

`015_invites_and_standing.sql`: invites and standing (`docs/invites.md`) -- `identity.accounts.invited_by` (the invite
tree, SET NULL), `standing` with `standing_at` and `standing_reason`, `identity.invites` (CASCADE; one live or accepted
invite per similar-address key), `identity.standing_events` (CASCADE), `identity.scs_events` (CASCADE; the score's log),
`identity.scs_rules` (the constants), `identity.perks`, `identity.send_counts` (CASCADE) and `identity.send_check(text)`.

`029_devices_and_notifications.sql`: devices and notifications (`docs/notifications.md`) -- `identity.devices` (CASCADE;
one row per device an account signed in from: the device's own uuid, unique per account, a name, a kind, last seen and
from where, removed when; `notify_seq`, the device's notification counter), `identity.sessions.device_id` and
`identity.oauth_tokens.device_id` (SET NULL: a session or a session-less token belongs to a device), and
`identity.notifications` (CASCADE from the account and the device; one row per notification and device, 28 days).

`031_app_passwords.sql`: app passwords (`docs/login.md` "App passwords") -- `identity.app_passwords` (CASCADE; a name,
the first four characters in the clear (`lookup`, unique among the account's live ones), the rest as a SHA-512 crypt
hash, `scopes` of mail/calendar/contacts/files, the device it belongs to (SET NULL), made, last used with the address
and the service, revoked and why; revoked rows deleted after 90 days), `identity.app_password_policy` (CASCADE; the
owner's `opted_in` and `required_since`, when the requirement started: the grace runs from there), and the functions
`identity.app_password_state(account)` (the rule: off, grace or on), `identity.main_password_allowed(account)`,
`identity.app_password_main_used(login, service, client)` (the grace's notice, one a day) and
`identity.app_password_lookup(login, first four, service, client)` (Dovecot's app-password passdb) -- the mail role may
run the last three and reads no table of app passwords. The migration started the grace for every account that had a
confirmed second factor on the day it was applied (the default was second_factor then).

`032_app_passwords_default_off.sql`: nothing is required by default -- `app_password_state()` replaced so an unset or
unparsable `app_passwords_enforce` is `off`, and a realm's requirement never starts an account's grace before the setting
was written (`identity.settings.updated_at`) nor before its factor was confirmed; 031's back-filled starts are cleared
(unless the realm already set a requirement). An owner's opt-in holds at once, as before.

## The audit log
Every sign-in, failure, throttle, password change, role change, alias change and status change is a row in
`identity.audit`. `sudo hearth account audit [<email>] [--last <count>] [--since <when>]` shows them newest first (default 50; `--since 24h`, `7d`, `90m`, a date `YYYY-MM-DD` or a stamp `YYYY-MM-DDTHH:MM:SSZ` keeps the rows since that moment, so a reviewer pulls a day exactly;
`--json` for the raw rows), for everyone or for one address -- failed sign-ins name the address they were
for even though no account is linked. The second factor's events: `second_factor.enrolled`, `second_factor.removed`
(the person turned it off), `second_factor.reset` (an operator did), `second_factor.failed` (a wrong code; five in ten
minutes and the account's next try is refused), `recovery_code.used` (with how many are left), `admin.step_up` (the
method -- totp or recovery -- and via api or page). The API's `token.refused` (`docs/api.md`, "Limits") is nobody's
row: a credential that opened nothing, with the client's address and the first six characters of the credential's
hash (a prefix of the id a personal token is listed by) -- one row a minute per client, so a scan leaves a line a
minute, not a table.

## The second factor from the terminal
```
sudo hearth account 2fa status <email>     the authenticator app and the code by mail (since when, last used), recovery codes left,
                                           the recovery address and its confirmation, the trusted browsers, the last step-ups; since when a
                                           factor is required and when the grace to enrol ends (or ended); --json: required_since,
                                           grace_ends_at, grace_over
sudo hearth account 2fa reset <email>      remove every factor, the recovery codes, the trusted browsers and the open attempts: for a
                                           person locked out; audited (second_factor.reset), the person mailed; they enrol again
sudo hearth account 2fa require <email>    an operator's mark: the account must have a second factor -- the sign-in of one without lands on
                                           the account page's Security block while the grace runs (features.login.second_factor_grace_days,
                                           7), then may do nothing but set one up; the API's `required` says so; --off lifts it (an account
                                           that holds the admin role is marked again by the next apply on a login node)
sudo hearth account 2fa lifetime [<minutes>|default]   how long a step-up holds (the admin page's second factor and the API's
                                           admin token), 60 minutes by default; with a number (5 to 1440) or default, set
                                           it for the step-ups after this (identity 019; the admin page's Settings is the same
                                           setting); audited settings.changed; --json
```

The admin role brings the mark with it (`docs/login.md`, "The second factor"): `hearth account role <email> grant admin`
and `hearth account add|invite --role admin` mark the account (the verb says so, with the grace), unless
`features.login.admin_second_factor` is false on this node; `role revoke admin` leaves the mark and says how to lift it.

`013_mail_factor_and_trusted_browsers.sql`: the code by mail and trusted browsers (`docs/login.md`, "The code by mail") --
`identity.second_factors` takes the kind `mail` (the address the factor was enrolled for in `secret`),
`identity.accounts.recovery_email_confirmed_at` and `second_factor_required`, `identity.tokens` the kind `confirm`,
`identity.second_factor_challenges` (a sign-in or a step-up waiting for the factor: the attempt's or the link's hash, the
mailed code's hash, tries, approved/refused/used) and `identity.trusted_browsers` (a browser's token, hashed, bound to the
account, named from its user agent, 30 days).

`014_second_factor_grace.sql`: the grace and the enrolment-only session (`docs/login.md`, "The second factor") --
`identity.accounts.second_factor_required_since` (when the account was told it must have a factor: the grace,
`features.login.second_factor_grace_days`, runs from it; an account marked before this migration gets its clock set by
the migration, so its grace starts at the upgrade) and `identity.sessions.enrol_only` (a sign-in past the grace, without
a factor: the session may do nothing but enrol one; cleared by the request that confirms a factor). The administrators
themselves are marked by the login feature's apply (it reads `features.login.admin_second_factor`; a migration cannot):
every account holding the admin role and not marked yet, once, audited `second_factor.required` with the reason `the
admin role`. A sign-in the API refused for want of a factor is the audit row `login.refused`.

`019_suite_settings.sql`: the realm's settings an administrator changes (`docs/login.md`, "The second factor") --
`identity.settings` (name, value, updated_at, updated_by; a name missing is the code's default), the first being
`second_factor_minutes` (the step-up's lifetime, 60 by default, 5 to 1440), and `identity.sessions.second_factor_until`:
when a session's proof runs out, written at the step-up from the setting of that moment, so a change moves only the
step-ups after it; a session that proved the factor before the migration keeps its hour.
