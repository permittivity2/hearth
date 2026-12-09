# calendar -- calendars and contacts that phones sync

`hearth enable calendar` (needs `identity`, `login` and `web` enabled) installs **Radicale**, a small
CalDAV and CardDAV server, and runs it on the loopback (`radicale.service`, user `radicale`,
`127.0.0.1:5232`) behind the web feature at `calendar.<base_domain>`. Every suite account gets
calendars and address books there, and any phone or desktop program that speaks CalDAV/CardDAV syncs
them: iOS and macOS (Calendar, Contacts), Android with DAVx5, Thunderbird, GNOME, KDE, Evolution.

**Signing in is the suite account.** nginx asks the login service who the visitor is before anything
reaches Radicale -- the site is `auth: basic` (`docs/web.md`): the session cookie counts, and so does
**email + password the HTTP way** (Basic authentication), which is what a phone sends. The login
service checks the password against the account (`/auth`; the sign-in throttle applies, a checked
password is remembered for 10 minutes, a disabled account is refused at once) and nginx hands Radicale
the account in `X-Remote-User` (lowercased, so the folder's name is one spelling). Radicale never sees a password and has no users of its own.

## Setting up a phone or a program

```
Server / URL:   https://calendar.<base_domain>/
Username:       your email address
Password:       your account password
```

Clients that do discovery (iOS, DAVx5, Thunderbird) find everything from that: `/.well-known/caldav`
and `/.well-known/carddav` lead to the root, where Radicale answers for the account. A new account has
no calendars yet; the client offers to create one (DAVx5: "Create calendar"), or use Radicale's own
page at `https://calendar.<base_domain>/.web/` (sign in with the same email and password when the
browser asks, and again on the page). Someone else's calendar is never visible: rights are `owner_only`.

```
features:
  calendar:
    enabled: true
    listen: http://127.0.0.1:5232   # where Radicale listens (loopback; nginx proxies to it)
```

## Where the data is

One directory per account under `/var/lib/radicale/collections/collection-root/<email>/`, one
subdirectory per calendar or address book, one `.ics` or `.vcf` file per event or contact -- plain
files. The **backup** feature archives the directory with the mailboxes (`docs/backup.md`), and
`hearth account deprovision --purge` removes the account's directory with its mailbox.
`hearth forget calendar` leaves the directory alone unless `--data`. The files are **on this node**, not
in the suite's database: run `calendar` on one node (unlike `notes`, a second node would start empty).

## The verbs

```
hearth calendar status [--json]    is Radicale answering; how many accounts have something stored
hearth calendar url                the address to give a phone
hearth calendar accounts [--json]  per account: calendars, address books, items, size -- never the content
hearth calendar import <email> <file.ics|file.vcf> [--name <display name>]   a calendar or an address book from another system (below)
```

## Importing

`sudo hearth calendar import <email> <file.ics|file.vcf> [--name <display name>] [--dry-run]` brings a
calendar or an address book from another system: an `.ics` with any number of `VEVENT`, `VTODO` and
`VJOURNAL` components becomes one calendar collection of the account, a `.vcf` with any number of
`VCARD`s one address book. Radicale's storage is plain files, so the import writes what Radicale would
have written: `collection-root/<email>/<name>/.Radicale.props` (the tag and the display name) and one
file per item -- `<uid>.ics`, each a `VCALENDAR` of its own around the one component, with the source's
`PRODID` and the `VTIMEZONE` blocks the component refers to, alarms kept with their event; or
`<uid>.vcf`, the card as it was. Owner `radicale`, directories `0700`, files `0600`; Radicale's own lock
is taken while writing. The display name is `--name`, else the file's `X-WR-CALNAME`, else its base
name. A collection of the account with that name already (whatever its directory is called) takes the
items that are not there yet, **by UID**, and the rest are left alone, so the import can be run again; a
component without a UID gets one made from its content, so a second run finds it too. The account must
exist (active or disabled). Reported: the collection, how many items were added (events, to-dos, journal
entries, cards), how many were there already, and what was not taken (a `VFREEBUSY`, a `BEGIN`/`END` out
of step -- exit 1 then). The parser is small and tolerant -- CRLF or LF, folded lines, nested components
-- and does not validate the items: what the old system wrote is what the phone gets.

```
sudo hearth calendar import ann@example.com family.ics
ann@example.com: calendar "Family" at collection-root/ann@example.com/family (new)
  added 212 items (208 events, 4 to-dos), 0 already there; 3 had no UID and got one
sudo hearth calendar import ann@example.com contacts.vcf --name Contacts
ann@example.com: address book "Contacts" at collection-root/ann@example.com/contacts (new)
  added 57 items (57 cards), 0 already there
```

## What hearth writes

`/etc/radicale/config` is rendered whole (the package's copy is replaced; `hearth forget calendar`
removes hearth's): Radicale on `listen`, `auth type = http_x_remote_user`, `rights owner_only`,
`multifilesystem` storage, the internal web page, logging at warning. A changed `listen` restarts
Radicale on the next `hearth apply`. The directories `/var/lib/radicale/collections` and
`/var/cache/radicale` are made Radicale's own (the package leaves them root's, and the unit's
`ProtectSystem=strict` only lets it write there). The nginx site adds the two well-known redirects and a
50 MB body limit (address books with photos). Certified: Radicale 3.1 (Ubuntu 24.04) and 3.6 (26.04) (`features/calendar.yml`).

## Not yet

A calendar page of Hearth's own (Radicale's web page manages collections, it does not show a month);
sharing a calendar with another account (Radicale's `rights` file could, hearth does not write one yet);
invitations by mail (iMIP).
