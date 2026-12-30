# calendar -- calendars and contacts that phones sync, and a page to look at them

`hearth enable calendar` (needs `identity`, `login` and `web` enabled) installs **Radicale**, a small
CalDAV and CardDAV server, and runs it on the loopback (`radicale.service`, user `radicale`,
`127.0.0.1:5232`) behind the web feature at `calendar.<base_domain>`. Every realm account gets
calendars and address books there, and any phone or desktop program that speaks CalDAV/CardDAV syncs
them: iOS and macOS (Calendar, Contacts), Android with DAVx5, Thunderbird, GNOME, KDE, Evolution.
The same site carries **the web view** at `https://calendar.<base_domain>/app/` -- a month, a week, a
day, a form for an event -- served by a daemon of Hearth's own that talks CalDAV to Radicale as the
signed-in account (below).

**Signing in is the realm account.** nginx asks the login service who the visitor is before anything
reaches Radicale -- the site is `auth: basic` (`docs/web.md`): the session cookie counts, and so does
**email + password the HTTP way** (Basic authentication), which is what a phone sends. The login
service checks the password against the account (`/auth`; the sign-in throttle applies, a checked
password is remembered for 10 minutes, a disabled account is refused at once) and nginx hands Radicale
the account in `X-Remote-User` (lowercased, so the folder's name is one spelling). Radicale never sees a password and has no users of its own.

## Setting up a phone or a program

```
Server / URL:   https://calendar.<base_domain>/
Username:       your email address
Password:       an app password (calendar or contacts), or your account password where none is required
```

Each calendar or contacts app may get an **app password** of its own (the account page, *App passwords*; `docs/login.md`
"App passwords"); where the owner or the realm requires them (off by default) the account password stops working here. nginx tells the
login this is the calendar door (`X-Hearth-Service: calendar`), so an app password of scope calendar or contacts opens
it -- one server serves both.

Clients that do discovery (iOS, DAVx5, Thunderbird) find everything from that: `/.well-known/caldav`
and `/.well-known/carddav` lead to the root, where Radicale answers for the account. A new account has
no calendars yet; the client offers to create one (DAVx5: "Create calendar"), or use Radicale's own
page at `https://calendar.<base_domain>/.web/` (sign in with the same email and password when the
browser asks, and again on the page). Someone else's calendar is never visible: rights are `owner_only`.

```
features:
  calendar:
    enabled: true
    listen: http://127.0.0.1:5232       # where Radicale listens (loopback; nginx proxies to it)
    web_listen: http://127.0.0.1:8085   # where the web view's daemon listens (nginx proxies /app/ to it)
    timezone: Europe/Paris              # the zone the web view shows and types times in (default: the machine's)
    week_start: monday                  # the month grid's first column: monday (default) or sunday
    storage: auto                       # local | shared | auto: are the collections on storage other nodes share ("Several calendar nodes")
    vip: 203.0.113.50                   # the pool's floating address: Radicale is one writer at a time, only the holder is reached
    mail_host: 203.0.113.60             # where invitations go out and guests' answers are read, as the person ("Guests and invitations");
                                        # left out: what the API would use (the fleet overview's mail vip, ...)
    ai:                                 # the calendar's AI ("AI", below); off unless enabled, and needs the realm's AI service (docs/ai.md)
      enabled: true
      model: claude-sonnet-5-5          # propose, search by meaning, the zone of a place
      research_model: claude-opus-5-5   # "find out more": the web-search step
```

## AI

Off unless `features.calendar.ai.enabled` is true. It is a port of the old fleet's calendar AI onto Hearth's own
AI service (`docs/ai.md`: the `ai` feature runs on a few nodes, `fleet.ai` lists them; the calendar holds **no
key** and never talks to Anthropic itself -- `Hearth::AI::Client` carries every call, with the client name
`calendar` and the consent tag below). Without `fleet.ai` (or with the AI feature's key missing) the page says so
in a plain line and offers the form as it always was.

```
features:
  calendar:
    ai:
      enabled: true
      model: claude-sonnet-5-5          # propose, relate, the zone of a place (default)
      research_model: claude-opus-5-5   # "find out more" (default)
```

**Propose from text.** On the **New event** page (the month, week and day views link to it from the side:
"Propose an event from text") a box takes a pasted email, message or note. **Propose** sends it, and the form
below fills in -- title, all day or the times, place, notes -- for the person to read, change and press **Add**; the
event is made over CalDAV as the account exactly as before. Nothing is saved by the AI. The model's answer is
data: only the known fields are kept, dates must be real dates, a zone must be a zone the machine knows, text is
cut to what the form takes. Times the text gave in another zone (the model names the place's zone when it can) are
converted into the account's zone and the page says so; a whole-day event's end is the last day. When the text does
not look like an event the page says that, with the model's one-line reason, and still fills in what it read.

**Find out more.** When a proposal names something a web search could add facts about (a venue, a team, a public
event), a button runs the research step: the web-search server tool of the API, **capped at five searches per
call** (the model `research_model`), answering with up to eight facts -- label, value, where it belongs in the event,
and the page it came from. Each fact has a **Use** button that puts it in the place, the title or the notes;
nothing is added unasked. A source is shown only as an http(s) link.

**Consent, first.** Before the first use the page shows a notice (what is sent, to whom, that personal
information is not removed, that nothing is sent until a button is pressed) and an **Agree** button.
`calendar.ai_consent` (migration `schema/calendar/001_ai_consent.sql`: `account_id`, `consent`, `agreed_at`,
removed with the account) keeps the **sha256 of the notice's text** as the consent; every request carries it as the
consent tag (`calendar:propose:<first 16 hex>`; research, relate and zone have their own kind) so the AI service's
accounting shows which words a call was made under. Change a word in `Hearth::Calendar::AI::Consent` and everyone
is asked again. Until the account agreed to today's words, `/app/ai/*` answers 403 and **nothing is sent**; the
page's "Turn the AI off" removes the record. Requests carry an opaque key of the account, never its name or
address.

**Routes** (all `POST`, from a page of the realm like every other POST, JSON out, `Cache-Control: no-store`):

| route | in | out |
|---|---|---|
| `/app/ai/consent` | `sha` (the notice's hash; a stale page is refused), or `action=withdraw` | `{ok, agreed}` (a `back=/app/...` redirects instead) |
| `/app/ai/propose` | `text` (the first 12000 characters are read) | `{ok, event, why, kind, confidence, note, fields: {title, allday, start_date, start_time, end_date, end_time, location, notes}, research: {worth_it, about, query}, converted_from?}` |
| `/app/ai/research` | `about`, `query`, `text` | `{ok, summary, facts: [{label, value, field, source, confidence}], searches}` |
| `/app/ai/relate` | `query` (form or JSON) | `{ok, matches: [{title, when, location, calendar, url, why}], considered}` |

An error is `{ok: false, error}` with a plain one-line reason and a status: 404 (not turned on), 403 (no
consent: `consent_required`), 503 (no AI service here, or the database that keeps the consent does not answer),
502 (the AI service refused or could not be reached; a spent budget says so), 400 (nothing to read).

**Relate** is internal, for the search's Ask mode to call later: given a question it looks through the
account's own events (90 days back to 400 days ahead, the 300 nearest to today, each as `id | when | title |
place`) and the model names those related **by meaning** ("doctor" finds the infusion at the hospital); only
events it was shown can come back, once each, at most ten. `zone_for_place` (the zone a typed address keeps) is
in `Hearth::Calendar::AI` for the same callers; no page uses it yet.

The calls use the promise forms of the client (`propose_p`, `research_p`, `relate_p`), so a slow answer never
stops the daemon serving pages; the blocking forms (`propose`, `research`, `relate`, `zone_for_place`) are for
`hearth` verbs and tests. `hearth doctor` notes the AI being on with no `fleet.ai`, and flags a database where
`calendar` could not be migrated. `forget calendar` keeps the consent records with the rest of the database.

The mail-link runner -- a proposal made as each mail arrives, waiting behind the mail's link and in a Suggestions
list, under its own, third notice because it sends before a click -- is the next section.

## Mail links

"Add this to your calendar" at the end of your incoming mail, a form with the event filled in behind it, and, if
you want, the AI reading the mail as it arrives. A port of the old fleet's feature of that name. Two switches, both
**off** for everyone until the person turns them on at `calendar.<base_domain>/app/settings`:

- **Add a link to my incoming mail** (`mail_links_enabled`). The mail feature's milter (`hearth-mail-blocklink`, the
  same daemon as the click-to-block link, `docs/mail.md`) gives a message with a consenting recipient **one row** in
  `calendar.mail_links` -- a 64-hex token, the account ids that switched this on, Message-ID, Subject, From, Date and
  a text excerpt (at most 16000 characters: the first `text/plain` part, else the `text/html` one with its tags
  stripped, decoded) -- the header `X-Hearth-Calendar: <calendar url>/app/m/<token>` and a line in the footer:
  `Add this to your calendar: <url>` (a muted `<div>` with the link in an HTML part), next to the block-link line
  when that is on too. One message, one link, shared by every consenting recipient; a recipient who did not switch it
  on sees the line (the body is one copy) but cannot open it. A signed or encrypted message gets the header and the
  row, never a body rewrite. The row is the only part of the mail ever kept, for `ttl_days` (30); `hearth calendar
  purge` (daily, `hearth-calendar-purge.timer`) drops it, and the proposal with it. No AI is called in the milter,
  and any failure there delivers the mail untouched.
- **Propose automatically** (`auto_propose`, needs the link above and the AI). See the notice below.

```
features:
  mail:
    calendar_links:                 # off unless set; `true` takes the defaults
      url: https://calendar.example.com   # where the link points (default https://calendar.<base_domain>)
      ttl_days: 30                  # how long a link works
      excerpt_chars: 16000          # how much of the text is kept
  calendar:
    ai:
      auto_per_account_per_day: 50  # the arrival runner's proposals per account in 24 hours
```

`calendar_links` is read by the mail feature (the milter runs when `block_link` or `calendar_links` is on); the
tables are the calendar's (`schema/calendar/002`), in the realm's shared database, so the mail nodes need not run the
calendar -- the milter looks (`to_regclass`) and does nothing where the schema is not migrated.

**The page.** `calendar.<base_domain>/app/m/<token>` is for a signed-in visitor: nginx sends a stranger to the login
first (so a link prescanner that GETs every URL never reaches the lookup), and the app answers 404 -- "This link is not
valid" -- unless the visitor's account is on the link and the link is unexpired. The new-event form opens filled in
from the plain reading of the mail (`Hearth::Calendar::MailExtract::guess`: the subject without `Re:`/`Fwd:`, a date and
a time found in the text, a `Location:` line; all day tomorrow when it finds nothing), or from the AI's proposal when
the runner made one (with the AI's reading said above the form, and "not an event" said too when that was its answer).
**Propose with AI** (`POST /app/m/<token>/propose`) asks the AI now, behind the first notice like the box for pasted
text, with the mail's `From`, `Date`, `Subject` and the excerpt (and a hint that the person dismissed N earlier proposals
from that sender, when they did). Nothing is saved until **Save** (the form posts to `/app/new` as always, carrying the
link; the event goes into the account's own CalDAV, and `calendar.mail_link_events` remembers which). A link reused after
that offers *Already in your calendar*: **Open**, **Update from this email** (the made event's own form, its fields
replaced by the mail's reading) and the form again for **Add another**.

**Suggestions.** `/app/suggestions` (the side link, with a count) lists the proposals the runner made for the account:
**Save** (the event as proposed, in the first calendar) or **Dismiss**, or **Open** the link's page to edit first.
A dismissal is remembered with the sender: three from one sender in 60 days and the gate stops sending that sender's
mail to the AI. The JSON route (`GET /app/api/suggestions`) gives each item the `message_id` the milter recorded for its
mail (the API's calendar-suggestions adds where that mail is: `mailbox` and `uid`), and `POST
/app/api/suggestions/<token>/save` takes the edited fields -- `title`, `start`, `end`, `location`, `all_day`,
`description`, read as `POST /app/api/events` reads them -- over the proposal's own before it saves (an undated proposal
needs `start`).

**The arrival runner.** `hearth-calendar-propose.timer` runs `hearth calendar propose-links` every minute on every
calendar node (it exits at once while the AI is off or no account turned the switch on; the claim is `FOR UPDATE SKIP
LOCKED`, so a pool of nodes shares the work). Per run it frees jobs `running` for more than 10 minutes, leaves out the
accounts that used their day, and claims up to ten links that have no proposal, no event made, are under two days old
and unexpired, and have on them an account with the link and **Propose automatically** on, under today's arrival notice,
and whose mail arrived *after* it agreed. For each, for the first such account: the **gate** -- a score (an event word,
a date, a clock time: +2 each; a day word: +1; a transactional subject, an automated sender, three dismissals from this
sender: -2 each; -99 for the calendar's own reminders and the realm's own `[hearth] N problems` alerts) -- below 2 the
link is `skipped` and nothing leaves the machine; at 2 or more `Hearth::Calendar::AI::propose` is asked (kind `auto`,
model `features.calendar.ai.model`) and the answer is kept on the row with the zone and the account it was made for.
A failure frees the row for the next minute (`failed` at the third attempt); a refused budget frees it without counting
and ends the run. Cost is bounded three ways: the gate, `auto_per_account_per_day` (default 50 proposals per account per
24 hours), and the AI service's own per-client budget (`docs/ai.md`). Nothing about a message is logged. One proposal is
made per link, however many people it went to.

**The third notice.** The first notice promises "nothing is sent until you press one of those buttons", which the
runner would break; so the arrival has words of its own (`Hearth::Calendar::AI::Consent::notice_body('auto')`): mail
subjects, senders, dates and the first part of the text of mail that looks like an event are sent to the AI service as
the mail arrives, only mail that arrives after the agreement, not recalled when turned off. The agreement is the sha256
of those words in `calendar.account_settings.auto_consent` (a changed word asks everyone again; turning it off forgets
it), and every call the runner makes carries the tag `calendar:auto:<sha16>` in `X-Hearth-Consent`.

`hearth doctor` notes mail links the runner gave up on in the last day; `/metrics` of the web view carries
`hearth_calendar_mail_links{job_state="waiting|running|done|skipped|failed"}`, the unexpired links by state.
Not ported: "Find out more" at arrival (the web-search step) and the per-account entitlement for it; the switches are on the
calendar's own page, not yet on the account page at `account.<base_domain>`.

## The root

A browser at `calendar.<base_domain>/` (or at Radicale's own page, `/.web/`) is sent to the web view at
`/app/`; calendar clients probe the root with PROPFIND and OPTIONS and reach Radicale as before.

## The web view

`https://calendar.<base_domain>/app/` is the account's calendars on a page: **the month** (`?m=2026-01`;
previous, next, today), **a week** (`/app/week/2026-01-12`) and **a day** as a list (`/app/day/2026-01-15`).
Every calendar has a colour -- the one a phone or desktop set on it (`calendar-color`), else one of a
fixed palette -- and a checkbox to hide it for a while. Whole-day events sit at the top of their day,
timed ones follow with their start time; an event over several days is on each of them; a recurring
one is on every day its rule says, marked with a repeat sign (see below). Clicking an event opens
**its form**: calendar, title, all day or a start and an end, location, notes, how it repeats (never,
every day/week/month/year, or the rule it has), and a Delete button; **New event** from the header
(or from an empty day) is the same form. Times are shown and typed in `features.calendar.timezone`,
the machine's zone when unset (`/etc/timezone`, else `/etc/localtime`, else UTC); the footer says which.
An account without a calendar yet is offered one (a name, one button) -- or a phone can make it, or an import
("Importing a calendar", below) brings one in.

**Nothing is stored on the page's side.** The daemon, `hearth-calendar-web.service` (user `hearth-calendar`,
`bin/hearth-calendar-web`, `Hearth::Calendar::App` on `web_listen`), speaks CalDAV to Radicale on the
loopback *as the account* -- the `X-Remote-User` header Radicale's `http_x_remote_user` auth trusts from
this machine -- and never reads Radicale's files: `PROPFIND` for the calendars, a `calendar-query`
`REPORT` with a `time-range` for the days in view (Radicale expands recurrences for the filter), `PUT` of
a one-event `VCALENDAR` to add or change, `DELETE` to remove, `MKCALENDAR` for the first calendar. So
the page and a phone always agree, rights are Radicale's (`owner_only`), and the backup is still the
one directory. A new event is written with the account zone as `TZID` (whole days as `VALUE=DATE`, the
end exclusive), a random hex UID as the file's name, `DTSTAMP`/`CREATED`/`LAST-MODIFIED`, and `If-None-Match: *`
so nothing is ever replaced by accident. An edit rewrites only the properties the form knows
(`SUMMARY`, `DTSTART`/`DTEND`, `LOCATION`, `DESCRIPTION`, the `RRULE` when the repeat was changed, the stamps,
`SEQUENCE` + 1) and keeps the rest -- alarms, attendees, categories, the zone the event had (a UTC event
stays UTC, a `TZID` event stays in its zone, converted from what was typed) -- and goes with `If-Match:
<the ETag the form carried>`: changed on a phone meanwhile, Radicale answers 412 and the page refuses
with the saved version shown next to what was typed, nothing overwritten (like notes' stale revision).
A recurring event opened on its first day is the series; opened on any other day it offers **This event
only** or **All events in the series** (below). Delete removes the file, the whole series for a recurring one;
a stale delete is refused the same way.

Who the visitor is comes from nginx: the site is `auth: basic` for the phones' sake, and under `/app/` the
same `auth_request` to the login's `/auth` runs (a cookie counts, so does a password), but a stranger is
sent to sign in (`error_page 401 = @hearth_signin_app`, a 302 to `login.<base_domain>/login?next=...`)
instead of getting a browser's password prompt; the daemon trusts `X-Hearth-Email` alone, which nginx sets
from the login's answer and overwrites whatever the client sent. POSTs must come from a page under
`base_domain` (Origin/Referer). The daemon has no files of its own and keeps nothing about events; its one table is the AI's consent record ("AI", below); `hearth calendar
status` reports it next to Radicale, `hearth doctor` flags one that answers but is not healthy, an upgrade
restarts it (`hearth apply`).

**Recurrence.** The expander (`Hearth::Calendar::RRule`) does the rules phones and desktops write:
`FREQ=DAILY|WEEKLY|MONTHLY|YEARLY` with `INTERVAL`, `COUNT`, `UNTIL`, `WKST`; `BYDAY` for weekly (`MO,WE`),
for monthly and yearly with an ordinal (`2TU` the second Tuesday, `-1FR` the last Friday) or without (every
Tuesday of the month), for daily as a filter (weekdays only); `BYMONTHDAY` (`15`, `-1` the last day);
`BYMONTH` for yearly; `EXDATE`. Everything is wall clock -- a weekly 09:00 is 09:00 whatever the clocks
did, a whole-day event never gains an hour -- and `DTSTART` is always the first occurrence. **Not expanded:**
`BYSETPOS`, `BYWEEKNO`, `BYYEARDAY`, `BYHOUR` and finer, `HOURLY` and finer, a yearly `BYDAY` without a month,
`RDATE`: such an event is shown on its first day only, marked `↻?` (hover says why); the phone that wrote
the rule still shows every occurrence, and the event can still be edited here.

## The JSON routes

Beside its pages the web view answers a JSON family under `/app/api/` -- the same CalDAV reads and writes as the
account, the same checks, the same files written, so a phone, the page and a call never disagree. It is what the
realm's API relays `/api/v1/calendar/...` to (`docs/api.md`, "Calendar"; `Hearth::API::Calendar`) with the caller's
token, and a script of one's own may call it with a token too (`Authorization: Bearer <token>`: nginx asks the login
who that is, as for a page). `GET /app/api/calendars` and `POST /app/api/calendars {name}`; `GET
/app/api/events?from=&to=&calendar=` (every occurrence touching the days from..to, one row each, an occurrence of a
series carrying `recurrence_id`); `POST /app/api/events {calendar, title, start, end, all_day, location, description,
repeat}`; `GET|PATCH|DELETE /app/api/events/<calendar>/<file>[?recurrence_id=]` (one event, or one occurrence: a PATCH
with `recurrence_id` writes a RECURRENCE-ID override, a DELETE an EXDATE -- what "This event only" does on the page;
`etag` refuses a change over someone else's with 409); `GET|PUT /app/api/settings` (the zone and the week start, the
account's mail-links switch); `PATCH|DELETE /app/api/calendars/<calendar>` (`{name, color}`; `?confirm=true`),
`POST /app/api/events/<calendar>/<file>/invite` and `.../attendee-status`, `GET /app/api/invitations`, `POST
/app/api/invitations/<id>/answer` ("Guests and invitations", above); every event carries `alarms`, `organizer`, `attendees`,
`is_organizer` and `occurrence_key`, and POST/PATCH take `alarms`, `attendees`, `notify` and (PATCH) `to_calendar`; `GET /app/api/suggestions`, `POST /app/api/suggestions/<token>/save|dismiss`; `POST /app/api/imports` (a file, see "Importing a
calendar"), `GET /app/api/imports[?limit=]`, `GET /app/api/imports/<id>`. Times are
ISO 8601 with the offset of `features.calendar.timezone` (`2026-01-20T16:00:00+01:00`), a whole-day event dates with
the end exclusive (one day on the 15th: start `2026-01-15`, end `2026-01-16`); times come in the same way, an offset
or `Z` honoured, none meaning the realm's zone. Every error is `{"error": "..."}`: 400 with the form's own sentence,
404, 409 with the stored event in `current`, 503 when Radicale did not answer. The full list with every field is in
the header of `lib/Hearth/Calendar/App.pm` and on the API's reference pages.

## One occurrence of a series

Clicking an occurrence of a repeating event -- any day of it but the first -- opens its form with a choice at
the top: **This event only** (the default; the form shows that occurrence's own day and times) or **All events
in the series** (the series' form, with its own start and its repeat). The choice is two pages rather than a
dialog, so each shows the right dates. What is written is RFC 5545's, in the same `.ics` as the series, so a
phone syncing the calendar sees exactly the same thing:

- **Save** under *This event only* adds a `VEVENT` with the series' `UID` and a `RECURRENCE-ID` -- the
  occurrence's original start, written as the series' `DTSTART` is (`;TZID=Europe/Berlin:20260120T100000`,
  `:20260114T120000Z` for a series kept in UTC, `;VALUE=DATE:20260112` for whole days) -- carrying the fields
  typed (`DTSTART`/`DTEND`, `SUMMARY`, `LOCATION`, `DESCRIPTION`; never a rule), `DTSTAMP`, `CREATED`,
  `LAST-MODIFIED` and the series' `SEQUENCE`. An occurrence that already has such an override (a phone's, or an
  earlier save here) gets it replaced -- its alarms kept, its `SEQUENCE` + 1 -- never doubled. The series' own
  `VEVENT` is not touched, not even its stamp.
- **Delete this event** (the button under an occurrence's form) adds an `EXDATE` to the series' `VEVENT`, in the
  same form as the `RECURRENCE-ID` above (one `EXDATE` line per deleted occurrence), removes the override for
  that occurrence if there is one, and moves the series' `DTSTAMP`/`LAST-MODIFIED`/`SEQUENCE`. The file stays.
- **All events in the series** is the ordinary edit of the series (above). The occurrences changed or deleted one
  by one are keyed on the series' own starts, so they stay while the start and the repeat do: a new title or a
  longer end for the series leaves a moved occurrence where it was moved to, with its own title (as RFC 5545 has
  it) and a deleted one deleted. **Change when the series starts (the date, the time, or whole-day or not) or how
  it repeats, and the series is whole again:** the overrides and the `EXDATE`s go and every occurrence is where
  the rule puts it -- their keys would name nothing otherwise. The form says so whenever there is something to
  lose ("1 occurrence changed and 1 deleted one by one keep that, unless the start or the repeat changes here").
  *Repeats: never* does the same. **Delete the series** removes the file, as before.

Every write is a `PUT` of the whole file with `If-Match`: changed on a phone meanwhile, Radicale answers 412 and
the page refuses, showing the saved version of that occurrence next to what was typed, nothing overwritten; a
stale delete sends you back to the occurrence's form. The month, week and day views show an edited occurrence
at its new time and not at the old one, a deleted one not at all, and the rest of the series as it was -- the
same reading as for what a phone wrote (an override stands in for the occurrence its `RECURRENCE-ID` names,
`EXDATE`s are skipped). An occurrence's link carries its key (`?r=20260120T100000`: the original start in the
series' own zone, the day alone for whole days); the first occurrence, and a series reached any other way, is
the series itself (an occurrence a phone changed on its own is reached by its key, the first one too).

## Where the data is

One directory per account under `/var/lib/radicale/collections/collection-root/<email>/`, one
subdirectory per calendar or address book, one `.ics` or `.vcf` file per event or contact -- plain
files. The **backup** feature archives the directory with the mailboxes (`docs/backup.md`), and
`hearth account deprovision --purge` removes the account's directory with its mailbox.
`hearth forget calendar` leaves the directory alone unless `--data`; the schema `calendar` (the AI's consent, the mail links,
the import queue, the invitations sent and received) is the realm's database's. The files are **on this node**, not
in the realm's database: a second calendar node needs them on shared storage and a floating address ("Several
calendar nodes", below); unlike `notes`, it would otherwise start empty.

## Several calendar nodes

Radicale is **one writer at a time**: its lock is a file in the collections directory and is not safe across
machines, so two live Radicales on one directory would tread on each other. A calendar pool is therefore
**active/passive behind a floating address**: `features.calendar.vip` (an address on the fleet plane that keepalived
floats among the calendar nodes, `docs/redundancy.md`), the edge sends `calendar.<base_domain>` and `contacts.<base_domain>`
to the vip on its own -- the nodes report both names under the vip in `hearth --json status` (`vips[].hosts`), and
`hearth edge routes` shows them with `HOW` = `vip` (`docs/edge.md`) -- and only the node that holds it is reached. nginx listens on every address, so the vip's arrival needs nothing of it;
Radicale and the web view's daemon stay on the loopback behind it on every node, and clients, the web view and the
contacts page only ever talk to the holder's. What the holder writes the next holder reads, because the collections
are on **shared storage**: `features.calendar.storage` -- `auto`, the default, is shared when a network or cluster
filesystem is mounted at `/var/lib/radicale/collections`; `shared` forces it, `local` forces it off (`docs/drive.md`,
"Several drive nodes", has the words). A vip without shared storage is a problem for the doctor (*calendar: a vip
needs shared storage*), and so is `storage: shared` with nothing mounted there (`hearth apply` refuses rather than
start Radicale into an empty mountpoint).

On shared storage Radicale's unit gets `/etc/systemd/system/radicale.service.d/hearth-storage.conf`
(`RequiresMountsFor=/var/lib/radicale/collections`: a mount that fails keeps Radicale down), and the files must have
one owner everywhere: `radicale` is made with uid **5002** on every node -- Hearth makes the user just before the
package is installed (`pre_install`), and the package's postinst leaves an existing user alone. A node where the
package made the user first keeps its uid; the doctor says when the collections are owned by another uid, with the
fix. What must run once per pool -- the contacts' trash purge (`hearth contacts purge`), `hearth calendar import`
-- runs on the holder only; elsewhere it says so and does nothing.

To add a node: mount the collections there, at the same path; `hearth export | ssh new sudo hearth import`; set
`features.calendar.vip` on both and `sudo hearth enable calendar` on the new one; the edge follows at its next refresh
(within five minutes, or `sudo hearth edge refresh` there), and a hand `routes.sites` entry for the name is no longer needed.
One server with neither key set behaves exactly as before.

## Guests and invitations

An event may have **guests** -- any valid email address, an account of the realm or anyone outside it -- and **reminders**,
and both are in the event's own `.ics` as RFC 5545 has them, so a phone syncing the calendar shows the same guests and rings
the same reminders: a guest is an `ATTENDEE` (`CN` the name, `ROLE` required or optional, `PARTSTAT` the answer), the account
that invites is the `ORGANIZER`, a reminder is a `VALARM` in the `VEVENT` (`TRIGGER:-PT15M`, `ACTION:DISPLAY` -- or `EMAIL`,
addressed to the account itself). The form has **Reminder** (none, at the start, 5 minutes to a week before; on the phone and
computer, or by mail) and **Guests** (each guest with the answer so far and a box to untick, and **Invite**: addresses separated
by commas); the API has `alarms` and `attendees` on every event (`docs/api.md`, "Calendar"). Reminders a client wrote that the
form has no word for (several, a fixed time, before the end) are kept as they are ("keep as it is") and go back as they came
through the API. An email reminder is stored for the clients that act on one; **the server does not mail reminders itself**.

**The invitation.** Saving an event with guests mails each new guest the invitation -- an iTIP `REQUEST` (RFC 5546) sent as iMIP
(RFC 6047): `multipart/mixed` with the words for a person (who invites, the title, when in the realm's zone, where, how it
repeats, the guests, the notes) and the calendar object both inline (`text/calendar; method=REQUEST`) and as `invite.ics`, which
is what Gmail, Outlook, Apple Mail and Thunderbird look for to offer Yes / No / Maybe. It goes **from the account's own address
over the realm's submission port as the account** (`Hearth::Calendar::Post`: STARTTLS, XOAUTH2 with a two-minute token of the
calendar's own OAuth client `hearth-calendar`, made in `identity.oauth_clients` on first use and deleted after the call), so
Postfix checks the sender and counts it against the account's mail-out limit like any message the person sends. What the guests
get leaves out the organizer's reminders and its program's `X-` lines. A change the guests would see -- the time, the title, the
place, the notes, the repeat, an occurrence changed or taken out, the guest list -- mails the guests who had it an update (the
`SEQUENCE` the edit raised, "Updated invitation: ..."); a reminder changed or an answer recorded is the organizer's alone and mails
nobody. A guest taken off the list gets a `CANCEL`, and so does every guest of a deleted event or of an event in a deleted
calendar. `notify: false` (the API) sends nothing for that change. The event is saved whatever the mail server says; the page's
notice and the API's `invitations: {sent, updated, cancelled, error}` say who was mailed and what went wrong. **Send the
invitation again** (the page, `calendar-invite-resend`) mails it once more, to everyone or to the guests named. The guests of an
event someone else organizes (it came from a phone, an import, another program) are theirs: the page shows them, the API refuses
to change them (403); an event with guests and no `ORGANIZER` gets the account as its organizer the first time it is sent.

Where the mail server is: `features.calendar.mail_host` (an address or a name the certificate carries; `mail_name`/`smtp_name`
beside it, as for the API), else what the API would use (`docs/api.md`, "Mail": the search's, webmail's or API's `mail_host`, the
mail feature on the node, else the fleet overview's mail vip) -- a production calendar trio needs no setting.

**Answers.** A guest's answer comes back by mail as an iTIP `REPLY` to the organizer's address. **The reply runner** --
`hearth calendar invite-replies`, the first step of `hearth-calendar-propose.service` every minute, one node of a pool at a time (a
PostgreSQL advisory lock) -- reads, for each account with an event that has guests and has not ended a week ago
(`calendar.invites`), the INBOX over IMAP as the account (read-only, nothing marked read), only the messages after where it stopped
(`calendar.reply_cursor`; the last 200 the first time), and of those only the ones that are multipart or `text/calendar` and under
1 MB. Each `REPLY` it finds is applied to the event with that UID -- only an event this realm sent invitations for -- and only for a
guest whose address is the message's `From`: that guest's `PARTSTAT` is set over CalDAV as the organizer (If-Match; an answer for
one occurrence goes to that occurrence when it has its own `VEVENT`). Nothing else of the event changes, nothing of a message is
kept or logged. The organizer can also record an answer by hand (`calendar-set-attendee-status`, nobody mailed).

**Guests of this realm.** An invitation to an address that reaches an account here (its own address, a masked address, its own
domain) is mailed like any other, and also waits under **Invitations** (the side link, with the count; the top of the Suggestions
page; `calendar-invitations` in the API; `calendar.inbox`): **Yes** or **Maybe** puts the event into one of the guest's calendars with
the answer on it, **No** takes it out, and the organizer's event shows the answer at once -- no mail needed either way. The copy
carries the organizer's reminders (the `VALARM`s the invitation itself leaves out; an email reminder addressed to the guest) and,
once it is in the guest's calendar, the guest's own: a later update or a second answer keeps them. An account with no calendar
yet (a phone app that never opened the calendar) answering Yes or Maybe over the API gets its first calendar, "Calendar", made
for the answer (`calendar_made` in the answer). A later
change by the organizer updates the copy in the guest's calendar (the answer kept); a cancellation takes it out and marks the
invitation cancelled. The Suggestions machinery ("Mail links") is not used for this: an invitation is no guess, and it needs no AI.
A guest answering an event that is in their calendar but organized elsewhere (a phone put a Gmail invitation there) answers with
`calendar-set-attendee-status` or the page's **Going? Yes / Maybe / No**: the copy changes and the organizer gets an iTIP `REPLY`
by mail from the address the guest was invited at.

**Calendars.** `calendar.<base_domain>/app/calendars` (and `calendar-change`, `calendar-remove`): rename and recolour a calendar
(PROPPATCH `displayname` and `calendar-color`, as a phone's "Edit calendar"; the slug stays), or delete it with every event in it --
for good: Radicale keeps no trash, so the page asks for a ticked box and the API for `confirm=true`. The account's only calendar is
never deleted (a phone and the page need one to put new events in). An event moves to another calendar from its form (the
Calendar select) or with `to_calendar` (the whole series; a PUT into the new calendar under the same file name, then the old one
deleted with If-Match -- a stale event moves nothing).

Not yet: an invitation from an organizer **outside** the realm is not put in the guest's calendar by the server (the mail
program or phone does that, as before; answering it from the page works once it is there); the server does not mail `EMAIL`
reminders; delegation (`DELEGATED-TO`) and counter-proposals (`COUNTER`) are read as plain answers or ignored; a guest list per
occurrence (the guests are the series').

## The verbs

```
hearth calendar status [--json]    is Radicale answering, is the web view's daemon; how many accounts have something stored
hearth calendar url                the address to give a phone (the web view is <that>/app/)
hearth calendar accounts [--json]  per account: calendars, address books, items, size -- never the content
hearth calendar propose-links      the arrival runner, once (hearth-calendar-propose.timer, every minute; "Mail links")
hearth calendar invite-replies     the reply runner, once: guests' answers by mail set on the organizers' events (the same timer, first;
                                   "Guests and invitations"; one node of a pool at a time)
hearth calendar purge              drop mail links past their days (hearth-calendar-purge.timer, daily)
hearth calendar import <email> <file.ics|file.zip|file.vcf> [--name <display name>]   a calendar (or a zip of them) or an address book from another system (below)
```

**Deleting an account** (`hearth account deprovision <email> --purge`, or Delete on the admin page) removes the account's
directory `collection-root/<email>` -- its calendars and, since the contacts feature keeps the address books in the same
directory of the same Radicale, those too: one purge for both (the contacts feature has no hook of its own). From the page
the request `calendar.purge-account { email, account_id }` goes to the calendar nodes (`docs/fleet.md`, "Admin requests");
the directory is named by the address, so the account row may be gone already. On a shared store the look and the removal
run as `radicale` through `runuser`, the user that owns the collections and the only one who can see them from an
unprivileged container; an address with a slash or a leading dot names nothing, and only `collection-root/<email>` itself
is ever removed.

## Importing a calendar

A person brings a calendar from another system themselves -- **from the calendar page**, **the API** or **hearth-cli** --
with no root and no vip: an **`.ics`** (or `.ical`) file, what a phone, Outlook, Thunderbird or Apple Calendar exports, or the
**`.zip`** Google Calendar gives (Settings, Import & export, Export: one `<address>.ics` per calendar; a Google Takeout of the
calendar is the same zip under more folders). Everything in it comes in: every calendar of the file, with its events, series,
reminders, attendees, attachments and whatever X- properties Google, Microsoft or Apple wrote. The reader and the writer are
one module, `Hearth::Calendar::Import`, shared by the page, the API, the background worker and the root verb below.

**What is read.** Each `.ics`/`.ical` member of a zip, at any depth, is one calendar (anything else in the zip -- `__MACOSX/`,
dot files, a readme -- is left out); a plain `.ics` is one. A calendar's name is its `X-WR-CALNAME`, else the file's name without
its extension, else *Imported*; `X-WR-TIMEZONE` is kept as its zone hint. Its `VEVENT`, `VTODO` and `VJOURNAL` components are
grouped **by UID**: a series' master and every `RECURRENCE-ID` override of the same UID make **one** resource, written as one
`VCALENDAR` with the file's `PRODID`, the `VTIMEZONE` blocks the components refer to and the components as they came --
`VALARM`s inside their events, every X- property, `ATTENDEE`s, `ATTACH`es -- re-folded at 75 characters, CRLF. A component
without a UID gets one made from its content, so a second run finds it. `METHOD:PUBLISH` or `REQUEST` on the file is dropped (a
stored calendar object has none); CRLF or LF, folded lines, a UTF-8 BOM, whole-day `DATE` values, floating times, `EXDATE`,
a `DTEND` left out, `DURATION` and a description of several KB all pass through unchanged. `VCARD`s and `VFREEBUSY`s in a
calendar file are counted and skipped.

**Where it goes.** Over CalDAV to Radicale **as the account** (`X-Remote-User`, exactly as the page writes an event), one `PUT`
per UID, so Radicale's own index is right and a phone sees the events at its next sync. By default every calendar of the file
goes into the account's calendar **of that name** -- there is one when the same calendar was imported before, so a newer export
lands in the same place -- else a new calendar is made (`MKCALENDAR` with the name; a slug another calendar holds gets `-2`);
or the person picks one of their calendars and everything goes into it. An event that is **there already, by UID** -- whatever
file a client gave it -- is skipped and counted, unless *Replace events already here* is on, when the file's version goes over
it. So importing the same file twice adds nothing. An event Radicale refuses is counted as failed with its reason (the first
twenty kept).

**At once, or in the background.** A file of **200 components or fewer** is imported inside the request and the answer has the
counts. A bigger one -- thousands of events -- would outlive nginx's and the daemon's patience, so its bytes are kept in the
realm's database (`calendar.imports`, schema `calendar/003`: account, file, target, replace, state, progress, result; the
bytes as `bytea` until done) with a row of kind **`calendar.import`** `{import_id, account_id}` in `fleet.requests`, and **any
calendar node's** `hearth fleet requests run` (every minute, `docs/fleet.md` "Admin requests and facts") claims it: it reads the
bytes, writes the events over CalDAV to its own Radicale as the account, writes its progress to the row every 25 events and the
result at the end, drops the bytes, and the fleet row says `import #12 for ann@example.com (export.zip): 648 added, 0 replaced,
0 skipped, 0 failed (655 events in 1 calendar)`. The database rather than a spool directory because the web view's daemon
(user `hearth-calendar`, not a pinned uid) cannot make a file `radicale` owns, and on a shared store root cannot read either:
the database is the one place every member of a calendar pool and the worker read alike, and nothing of an upload touches a
disk. An account may have **three** imports waiting or running at once (429 past that); finished rows stay **30 days**
(`hearth calendar purge` drops them, the daily timer) and go with the account. **Account-scoped**: the page and the API show an
account its own imports and nobody else's; `fleet.requests` is the administrator's view.

**The page.** `calendar.<base_domain>/app/import` (a link in the sidebar, and on the no-calendar page): the file, *Into* (new
calendars named as in the file, or one of the account's), *Replace events already here* (off), Import. A small file comes back
imported with a notice; a big one shows a **status card** -- waiting for a calendar node, running (so many of so many events,
a bar), done with the counts and the calendars made (linked), with failures, or failed with the reason -- that repaints every
three seconds until it is done; the page lists the account's imports so far, newest first, each a card.

**The API** (`docs/api.md`, "Calendar"): `POST /api/v1/calendar/imports` (**calendar-import**: a multipart part `file` with the
fields `calendar` (a slug) and `replace`, or the file itself as the body with `?name=&calendar=&replace=`; 200 with the row
done, 202 with the row queued; 400 for a file that is not a calendar or too big, 404 for a calendar that is not yours; not an MCP
tool, it carries bytes), `GET /api/v1/calendar/imports[?limit=]` (**calendar-imports**), `GET /api/v1/calendar/imports/{import_id}`
(**calendar-import-status**: `state`, `progress {done, total}`, then `added`, `replaced`, `skipped`, `failed`, `events`,
`calendars`, `errors`, or `error`) -- relayed to the calendar app's `/app/api/imports` family on a calendar node.

**hearth-cli:** `hearth-cli cal import export.zip` (queued: the import's id), `cal import export.zip --wait` (polls the status every
two seconds and prints the counts), `cal import family.ics --calendar family --replace`, `cal imports` (a table), `cal
import-status 12`.

**Limits.** `features.calendar.import_max_mb` (50) is the biggest file; nginx's `client_max_body_size` on the calendar site is set
from it (never under 50 MB, for the address books' photos), and the API site takes 64 MB in one request. A zip member may not
unpack to more than that, every member together not to more than twice it, and a zip holds 500 files at most: a zip bomb is
refused in words. The fixture `t/lib/CalendarFixture.pm` makes a synthetic Google export of a real one's shape (655 events, 7
overrides, 106 alarms, two zones, Google's and Microsoft's X- properties) for `t/72-calendar-import.t` and the proofs.

### The root verb

`sudo hearth calendar import <email> <file.ics|file.zip|file.vcf> [--name <display name>] [--dry-run]` brings a
calendar (or a zip of them) or an address book from another system for an administrator with the file on the server: an
`.ics` with any number of `VEVENT`, `VTODO` and `VJOURNAL` components becomes one calendar collection of the account (a `.zip`
one collection per member, named by each member's `X-WR-CALNAME`), a `.vcf` with any number of `VCARD`s one address book.
Radicale's storage is plain files, so this verb writes what Radicale would have written: `collection-root/<email>/<name>/.Radicale.props`
(the tag and the display name) and one file per item -- `<uid>.ics`, each a `VCALENDAR` of its own around one UID's
components (read by the same `Hearth::Calendar::Import`: a series with its overrides is one file), with the source's `PRODID`
and the `VTIMEZONE` blocks they refer to, alarms kept with their event; or `<uid>.vcf`, the card as it was. Owner `radicale`,
directories `0750`, files `0640` (what Radicale's own umask makes; on a shared directory the backup reads the collections as
radicale, `docs/backup.md`); Radicale's own lock is taken while writing; on a pool it runs on the vip holder only. The display
name is `--name`, else the file's `X-WR-CALNAME`, else its base name. A collection of the account with that name already
(whatever its directory is called) takes the items that are not there yet, **by UID**, and the rest are left alone, so the
import can be run again; a component without a UID gets one made from its content, so a second run finds it too. The account
must exist (active or disabled). Reported: the collection, how many items were added (events, to-dos, journal entries, cards),
how many were there already, and what was not taken (a `VFREEBUSY`, a `BEGIN`/`END` out of step -- exit 1 then). The parser is
small and tolerant -- CRLF or LF, folded lines, nested components -- and does not validate the items: what the old system wrote
is what the phone gets.

```
sudo hearth calendar import ann@example.com family.ics
ann@example.com: calendar "Family" at collection-root/ann@example.com/family (new)
  added 212 items (208 events, 4 to-dos), 0 already there; 3 had no UID and got one
sudo hearth calendar import ann@example.com contacts.vcf --name Contacts
ann@example.com: address book "Contacts" at collection-root/ann@example.com/contacts (new)
  added 57 items (57 cards), 0 already there
sudo hearth calendar import ann@example.com ann@example.com.ical.zip
ann@example.com: calendar "Sample Family Calendar" at collection-root/ann@example.com/sample-family-calendar (new)
  added 648 items (648 events), 0 already there
```

## What hearth writes

`/etc/radicale/config` is rendered whole (the package's copy is replaced; `hearth forget calendar`
removes hearth's): Radicale on `listen`, `auth type = http_x_remote_user`, `rights owner_only`,
`multifilesystem` storage, the internal web page, logging at warning. A changed `listen` restarts
Radicale on the next `hearth apply`. The directories `/var/lib/radicale/collections` and
`/var/cache/radicale` are made Radicale's own (the package leaves them root's, and the unit's
`ProtectSystem=strict` only lets it write there). The nginx site adds the two well-known redirects, a
body limit of `features.calendar.import_max_mb` MB (50 at least: address books with photos, and an import's file), and the
`/app/` location for the web view (above). The web
view's service user `hearth-calendar` (group `hearth`) is made like the other daemons'. Certified: Radicale
3.1 (Ubuntu 24.04) and 3.6 (26.04) (`features/calendar.yml`).

## Not yet

Contacts on the page are the `contacts` feature's (`docs/contacts.md`: the same address books, over CardDAV);
sharing a calendar with another account (Radicale's `rights` file could, hearth does not write one yet);
the parts of invitations listed at the end of "Guests and invitations"; the rules listed above as not expanded.

## Metrics it exposes
The **`hearth`** job (`docs/metrics-exposed.md`): the daemon answers `/metrics` -- requests by method and status
class, a latency histogram, requests in flight, `hearth_build_info` with the hearthd it runs -- and nginx serves it
to `fleet.metrics` alone as `/_hearth/metrics/calendar/` on the node's default server (by address, any Host), no login
(the path leads to the web view's daemon; Radicale has none).
