# contacts -- the address book on a page, like contacts.google.com

`hearth enable contacts` (needs `calendar`, `login` and `web` enabled) runs Hearth's contacts app,
`hearth-contacts.service`, a small Mojolicious daemon on `127.0.0.1:8086` (user `hearth-contacts`, group
`hearth`) fronted by the web feature at `contacts.<base_domain>` as a site **behind the login**: nginx asks
the login service who the visitor is before anything reaches the app, and hands it the account in
`X-Hearth-Email`. A stranger is sent to `login.<base_domain>/login` and comes back to the page they asked for.

**One source of truth.** The page has no database and no files of its own: everything it shows and writes
goes over **CardDAV to Radicale** (the `calendar` feature, `docs/calendar.md`) on the loopback *as the
signed-in account* -- the `X-Remote-User` header Radicale trusts from this machine -- so the address book on
the page is the one a phone syncs with `https://calendar.<base_domain>/`, the account's email and password.
A contact made on the page is on the phone at its next sync; one the phone made is on the page at once.
**Webmail has the same address book**: Roundcube lists it as *Contacts* next to its own, completes addresses
from it when composing, and its contact form makes, changes and deletes contacts in it by this page's rules
(`docs/webmail.md`, "The realm's address book").

```
features:
  contacts:
    enabled: true
    listen: http://127.0.0.1:8086   # where the daemon listens (loopback; nginx proxies to it)
    trash_days: 30                  # a contact in the trash is dropped after this many days
```

## The page

Laid out like Google Contacts, on the realm's shared look (`docs/theme.md`):

- **Down the left:** a big **Create contact** button; **Contacts** with the count; **Birthdays** (with how many
  fall in the next 30 days); under *Fix & manage*:
  **Merge & fix** (with a red count when two cards may be one person), **Import**, **Export**, **Trash**;
  under **Labels** (with a `+`), every label with how many contacts carry it. On a phone the column is behind
  a **Menu** button and a `+` sits next to the search box.
- **The list:** a search box across the top, then the table **Name** (a round avatar: the card's photo -- carried
  in the card or a link, below -- or the initial on a colour taken from the name) · **Email** · **Phone number** · **Job title & company**,
  with a star at the end of every row. **Favorites** come first, then everyone else, alphabetical by name;
  a card without a name is listed by its company, email or number. Email and job leave the table on narrow
  screens. Every address book of the account is in the one list (a phone or an import may have made several).
- **Search** (`?q=`) is a substring over names, nicknames, email addresses, phone numbers (digits alone
  find a number however it was typed), companies, job titles, labels and notes; `?label=<name>` shows one
  label, and the box then searches within it.
- **The card** (`/c/<uid>`): the photo or initial, the name, nickname and job line, the labels as chips, then
  every email (a `mailto:` link, with its kind: Home, Work, Mobile...), phone (`tel:`), address, company,
  job title, birthday, website and the notes; **Edit**, **Star**, **Labels** (a popover: tick labels, type new
  ones), **Delete** (to the trash), and **Download .vcf**.
- **The form** (`/new`, `/c/<uid>/edit`): photo (JPEG, PNG, GIF or WebP up to 2 MB, carried in the card),
  first and last name (prefix, middle name, suffix and nickname under *More name fields*), company and job
  title, any number of emails, phones and addresses (each with a kind; **Add** buttons make more rows, the
  `×` takes one away, and without scripts there is always one empty row), birthday (`YYYY-MM-DD`, or
  `--MM-DD` without the year), websites, notes, and the labels as checkboxes plus a box for new ones. A name,
  a company, an email or a phone is enough to save. The first email and phone are the preferred ones.
- **A photo that is a link** (a `PHOTO` holding a URL, as Google's and some phones' cards do) is shown as the
  picture in the list, on the card and in the form **when it is `http:` or `https:`**; any other scheme
  (`javascript:`, `file:`, ...) gets the initial. The browser fetches the picture, as a mail client would, sending
  no referrer (`referrerpolicy="no-referrer"`); **Hearth never fetches the link itself** (no proxying), so the page
  tells the other side nothing about who is looking, and the form's *Remove the photo* takes the link off.
- **Birthdays** (`/birthdays`): everyone whose card has a `BDAY`, sorted by the next time it comes round from
  today -- **Today**, **This week** (the next seven days), **This month** (the rest of it), **Later** (on through the
  year and past New Year) -- each row the contact (a link to its card), the date as *12 Dec*, the age they turn
  when the card has the year (a `--MM-DD` birthday shows none), and *today* / *tomorrow* / *in N days*. The day
  is read in the calendar feature's `timezone`, as the calendar does; a 29 February falls on the 28th in a year
  without one. The sidebar's count is those within the next 30 days. The card page shows the birthday as stored.
- **Favorites** are the cards carrying the label **Starred** (Google's CSV writes `* starred` in *Group
  Membership*; phones show it as a group like any other). Starred never appears among the labels.
- **Labels** are the vCard's `CATEGORIES`, which phones show as groups. `/labels` lists them with counts;
  **Rename** and **Remove** change every card that carries the label. The `+` in the sidebar makes a label by
  name; it shows in the list once a contact carries it (there is nowhere to keep an empty one).
- **Merge & fix** (`/merge`): the pairs of cards that may be one person, in three tiers, each with why; Merge,
  Not duplicates, Merge all sure pairs, and the AI behind the account's agreement -- its own section below.
- **Import** (`/import`): a `.vcf` (vCard 3.0 or 4.0, any number of cards: what a phone, Outlook, Thunderbird
  or Apple Contacts exports) or **Google's CSV** (contacts.google.com: Export, "Google CSV"; both the old
  shape with *Given Name* / *E-mail 1 - Type* and the 2023 one with *First Name* / *E-mail 1 - Label* are
  mapped: name parts, nickname, company and title, birthday, notes, emails, phones and addresses with their
  kinds, websites, and *Group Membership* / *Labels* as labels -- `myContacts` dropped, `starred` as Starred;
  a photo URL is not fetched). Up to 50 MB. A vCard 2.1 file (Android's, Outlook's and Windows' older exports:
  quoted-printable names, `TEL;CELL:`, `PHOTO;ENCODING=BASE64;JPEG:`) is read and stored as 3.0. A card whose UID is
  already in any of the account's address books is left alone, so importing the same file twice adds nothing. With several address books the form asks which.
  A small file is in the list when the page comes back; a big one is imported in the background ("Importing" below)
  and the page says at once how many contacts it found. The form lists the account's imports.

- **Export** (`/export/choose`, the menu's Export; a search's or a label's list offers "Export these"): the contacts
  as one file in three formats -- **vCard** (the default), **CSV** and **Markdown**; "Exporting" below.
  **Download .vcf** on a card and `hearth contacts export` give the vCard too.
- **The trash:** **Delete** moves the card into a second address book of the account named **Trash** (made
  the first time), stamped `X-HEARTH-TRASHED` with when; `/trash` lists what is there with **Restore** (back
  into the first address book; pressed twice, or after a restore whose clean-up failed, it never makes a second copy:
  a card of the same UID already in a book is the restored card, and only the copy in the trash goes) and **Delete for
  good**, plus **Empty the trash**; what has sat there longer
  than `trash_days` (30) is dropped by `hearth-contacts-purge.timer`, daily. A second address book rather
  than a marker on the card because a deleted contact must leave the phone: a card left in place with a
  marker would stay on every phone for thirty days. A phone that syncs every address book of the account
  shows the trash as a list called "Trash"; leave it unticked there (DAVx5 does by default for new books).

## Merge & fix

The page `/merge` lists the pairs of cards that may be one person in **three tiers**, each pair with the card to
keep (the one **updated most recently**: the later `REV`; a card without one counts as the older; with the same `REV`
the card with more lines), the other, and **why** in a sentence a person understands. **Merge** keeps that card
**exactly as it is** -- every line it has, with its custom labels (`item1.X-ABLabel`), `TYPE=iPhone`, `TYPE=INTERNET`,
`PREF` and an address's `LABEL=` -- and adds what the other card has and it lacks, as new lines with their own
parameters: emails, phones, websites and addresses it does not have (compared by their normal form), and every other
property -- anniversaries (`X-ANDROID-CUSTOM`, `X-ABDATE`), related names (`X-ABRELATEDNAMES`), `IMPP`,
`X-SOCIALPROFILE`, `GEO`, `KEY`, `ROLE`, ... -- with its group renamed when the kept card uses the same `itemN`.
A single field (name, nickname, company, title, birthday, photo) keeps the kept card's value and takes the other's only
when the kept card has none; labels are joined; the notes are joined with a line break. The other card goes to the
trash, whole, for `trash_days`.
**Not duplicates**, next to Merge, says the pair is two people: each card gets a line `X-HEARTH-NOT-DUP:<the other
card's UID>` (a card may hold several), and the pair is not proposed again in any tier while either card names the
other -- so the memory survives an edit from a phone that strips `X-` lines from one of them. It lives on the cards
because the page keeps nothing of its own; the UID of a card since trashed or deleted is a harmless leftover. Every
write carries `If-Match` like every other change here. A third card sharing the same address is still proposed with
each of the two.

**Sure** -- only what cannot be two people: **the same email address under names that agree** -- the same name once
case, accents, punctuation and the order of the words are set aside, one card without a name, one name the other with
a middle name or an initial more, or the same last name with a first name written two ways (an initial, a shorter
spelling, a short form: Bill / William). A shared phone number alone is **likely**, never sure (a household's
landline, an office's number), so is the same name alone (two John Smiths), and so is an email address under two
different names (Mom and Dad at the family's address: "the same email address, family@..., though the names
differ"). Two cards with the same vCard UID are one contact copied into two address books and are not paired.
(hearthd up to 0.143 also called a shared phone number or the same name sure; that put two people into one card with
one click of Merge all.) **Merge all sure pairs** (behind a confirm) does every pair of the tier in order, and checks
each pair again by this rule just before it merges it (a run queued before an upgrade, or a card changed since, is
skipped with "not merged: the two cards no longer share an email address under names that agree"): a card that is in two pairs is merged into whichever card survives (a card folded away points at the
one it went into), a pair whose two cards became one card already is skipped, so is one a card of which is gone or
was changed meanwhile -- the banner counts and explains every one.

**Many pairs go to the background.** A few pairs that can be written in about five seconds (25 at most; a merge costs
Radicale ~0.3 s in a book of 5,000) are merged in the request, a pair per turn of the daemon's event loop, and the
banner says what happened as before. More -- the hundreds of pairs an import from Google leaves -- are merged in the
background, the way a big import is ("Importing"): the pairs as the page listed them are kept in `contacts.merges`
(`schema/contacts/003`) with a fleet request of kind `contacts.merge`; the node whose Radicale is live (the calendar's
vip holder) merges them pair by pair within the minute, `merge_budget` seconds (45) a batch, its place and every pair's
result saved after each pair; the page goes to `/merge/runs/<id>`, a status card that repaints itself (Stop: the run
ends after the pair it is on, what was merged stays merged). One run per account at a time; finished runs are kept 30
days (`hearth contacts purge`). A worker that stops -- a restart, a crash, a kill -- lets its lease run out and the
minute's housekeeping queues the run again from where it was (five times at most).

**No contact is ever lost by a merge.** A merge is three writes over CardDAV as the account, in this order: the kept
card with the other's fields added (`If-Match`: a card changed meanwhile is left alone and the pair skipped), a copy of
the other card into the Trash book, and only then the other card deleted (`If-Match`). Stopped between any two, every
contact is still somewhere; run again, the same pair is merged again harmlessly -- the kept card absorbs what it has
already, a copy of the same UID already in the trash is that copy, and a card already gone from its book while its
copy sits in the trash counts as merged (`t/107-contacts-merge-background.t` kills the worker after each write).

**A key many cards share is not evidence.** A phone number on 40 cards is a switchboard, an email address on a dozen
is a team's, ten "John Smith"s are ten people, "Anna" at a company of hundreds is a colleague: a key shared by more than
8 cards (`Hearth::Contacts::Duplicates::CROWD`) pairs nothing in any rule, and the page says how many such groups it
left out. That also keeps the work near-linear: 10,000 cards are paired in about half a second ("Thousands of
contacts" below).

**Likely** -- rules of thumb (`Hearth::Contacts::Duplicates`), one sentence each:

| rule | the sentence |
|---|---|
| the names equal once accents and punctuation are set aside (`Zoë Example` / `Zoe Example`) | the same name once accents and punctuation are set aside |
| the same words of the name in another order (`Kelly Kristine` / `Kristine Kelly`) | the same words of the name in another order |
| an initial against a first name, with the same last name (`A. Becker` / `Aaron Becker`) | the initial A. Becker could stand for Aaron, with the same last name |
| a short form of a first name, with the same last name (a built-in table of a few dozen: William/Bill/Will, Robert/Bob/Rob, Elizabeth/Liz/Beth, Margaret/Peggy/Maggie, James/Jim, Richard/Dick/Rick, Jennifer/Jen, Michael/Mike, Katherine/Kate/Kathy, Thomas/Tom ...) | Bill is a short form of William, with the same last name |
| a seven-digit number against the last seven of a longer one | the same phone number without the area code |
| the same email name at different domains (role names like `info@` do not count) | the same email name, pat.one@, at different domains |
| the same last name and the same birthday (the year may be missing on one) | the same last name and the same birthday |
| the same first name at the same company | the same first name at the same company, Example Ltd |

Also likely, with the sentences above: the same email address under names that differ, the same phone number, the same
name. A pair several rules match is listed once with every reason; a pair the sure rule matches is sure. Each rule
carries a confidence (sure 1, the same phone number 0.9 (0.6 under names that differ), the exact name 0.9, the folded
name 0.8, an email address under names that differ 0.8, a swapped name, a short form or a last name with a birthday
0.7, an initial or a local number 0.6, an email name or a first name at a company 0.5) and the strongest
is the pair's. Merge all merges the likely tier only when asked for by name (the API and hearth-cli; the page has
the button for the sure tier alone).

**The AI thinks** -- the third tier, behind two gates: this node reaches the realm's AI service (`fleet.ai`, or
the `ai` feature here; `docs/ai.md`) and the account **agreed to the contacts' AI notice**. The notice is shown
in the section with **Agree**; it says what is sent (for every contact: the name, the nickname, the email addresses,
the phone numbers, the company and the birthday -- never the notes, the postal addresses, the photo, the labels or
the websites), to whom (this server's AI service, which is Anthropic's API, a third party), that nothing is merged
by the AI (every merge happens when the person presses Merge; a suggestion is only shown), that personal
information is not removed first and that it can be turned off at any time without recalling what was sent. The
agreement is recorded by the sha256 of the words read (`contacts.ai_consent`, `schema/contacts/001`,
`Hearth::Contacts::AI::Consent`), so a changed notice asks everyone again; **Turn the AI off** withdraws it. Once
agreed, **Ask the AI** sends the cards in batches of 120, sorted by name so alike ones share a batch, 600 cards at
most (the page says when the book was cut), and the model answers with the pairs it thinks are one person -- each
with how sure it is and a sentence -- and with a verdict on the pairs the rules found (one person, two people, not
sure), written under them. What comes back is data: both uids must be live cards, the pair not marked Not
duplicates and not one the rules have, the confidence a number between 0 and 1, the sentence cut short. **Suggest
the merged card**, on any pair once agreed, sends the two cards and shows which name, nickname, emails, phones,
company and birthday the model would keep and why -- only values that are on one of the two cards (a made-up one
is dropped), shown and never applied. Every call carries the consent tag `contacts:merge:<sha16>` or
`contacts:suggest:<sha16>` and an opaque account key, so the AI service's accounting (`ai.requests`) shows which
words it was made under; the daemon logs one line per call with no address in it. `features.contacts.ai.enabled:
false` hides the tier; `model` picks the model (`claude-sonnet-5-5`).

```
features:
  contacts:
    ai: {enabled: true, model: claude-sonnet-5-5}   # the AI tier; needs fleet.ai (docs/ai.md) and the account's agreement
```

Through the API (`docs/api.md`, "Contacts"): `contacts-duplicates` (`GET /api/v1/contacts/duplicates?tier=sure|likely|ai|all`),
`contacts-merge` (`POST /contacts/merge {keep, drop}`), `contacts-merge-all` (`POST /contacts/merge/all {tier}`: 200 with
`{ok, tier, merged, skipped, reasons, pairs}` when merged at once, as always; 202 with the run -- `merge_id` (also as
`job_id`), `state`, `pairs_found`, `progress`, `status_path` -- when it goes to the background; 409 while a run of the
account waits or runs), `contacts-merges` (`GET /contacts/merges`), `contacts-merge-status` (`GET /contacts/merges/<id>`:
the run, with `pairs` -- every pair's result -- once done), `contacts-merge-cancel` (`POST /contacts/merges/<id>/cancel`),
`contacts-not-duplicates` (`POST /contacts/not-duplicates {a, b}`), `contacts-merge-suggestion` (`POST
/contacts/merge/suggest {a, b}`), `contacts-ai-consent` / `contacts-ai-agree` / `contacts-ai-withdraw` (`GET`,
`POST {sha}`, `DELETE /contacts/ai-consent`); every one an MCP tool too. hearth-cli: `contacts dups [--tier
sure|likely|ai|all]` (a table: keep, drop, tier, why), `contacts merge <keep> <drop>`, `contacts merge-all [--tier
sure|likely] [--yes] [--wait]` (shows the pairs and asks first; `--wait` follows a background run to its end), `contacts
merges`, `contacts merge-status <id>`, `contacts merge-cancel <id>`, `contacts not-dups <a> <b>`, `contacts merge-suggest <a> <b>`,
`contacts ai-consent [--agree|--withdraw]` (prints the notice and asks before agreeing).

### The AI tier on a node

The tier is on wherever the contacts daemon can reach the realm's AI service unless `features.contacts.ai.enabled` is
false. Reaching it takes two things on the node that serves the page -- every contacts node of a pool, since the edges
share the page among them: **the service's address** (`fleet.ai`: the fleet addresses of the nodes that run the `ai`
feature; a node that runs `ai` itself needs none) and **the realm's token** `/etc/hearth/secrets/ai.token`, 0640
root:hearth (the daemon runs as `hearth-contacts` in group `hearth`), which `hearth export | hearth import` carries from
a node with the `ai` feature. A token readable by more than root and the `hearth` group (0644, or another group) is a
doctor **problem** (the realm's key to a paid service), and `hearth contacts ai` says how to tighten it. When either is missing the page says "The AI is not set up on this server" -- to an
administrator with why and what to do -- `GET /api/v1/contacts/ai-consent` answers `mode: unconfigured` (with `why` and
`fix` for an administrator), and the doctor notes it on a realm that has an AI (fleet.ai, the ai feature, the calendar's
AI or the token on the node). `sudo hearth contacts ai` says it all on one node:

```
sudo hearth contacts ai
contacts AI (Merge & fix's third tier): NOT set up
  model:     claude-sonnet-5-5
  service:   none known (fleet.ai unset, no ai feature here)
  token:     here, readable by the hearth group
  why:       this node knows no AI service: fleet.ai is not set and the ai feature is not enabled here
  to fix:    list the nodes that run the ai feature in fleet.ai (their fleet addresses), in a drop-in such as /etc/hearth/config.d/contacts-ai.yml, then sudo hearth apply
```

The settings, as the calendar's AI has them in `calendar-ai.yml` -- a drop-in `/etc/hearth/config.d/contacts-ai.yml` on
every contacts node (the account still agrees to the notice before anything of its contacts is sent):

```
features:
  contacts:
    ai:
      enabled: true
      model: claude-sonnet-5-5      # the model of the pairs and the merged card
      batch: 120                    # cards per call (10-300)
      max_cards: 600                # cards per Ask the AI (10-3000)
fleet:
  ai: [10.0.0.67, 10.0.0.68]        # only where the node runs no ai feature itself: the fleet addresses of those that do
```

## Importing

A person's import -- the page's form, the API's `contacts-import` (`docs/api.md`, "Contacts"), hearth-cli `contacts
import <file> [--wait]` -- answers within seconds, whatever the file's size:

1. **The look.** The upload (50 MB at most: nginx's `client_max_body_size 50m` on the site; nginx keeps the body on
   disk and the daemon reads it from its own temporary file) is scanned without parsing a card whole
   (`Hearth::Contacts::Import::scan`): vCards or Google's CSV, how many cards, how many with an email, with a phone,
   and the first problems ("line 12: BEGIN:VCARD without END:VCARD -- that card is left out", "row 8 has 3 fields, the
   header 14"). A file that holds no card answers with the sentence and nothing is kept.
2. **Small: at once.** A file of 200 cards or fewer that can be written in about ten seconds is imported in the
   request over CardDAV as the account, as before (the page back on the list with the counts; the API 200 with
   `cards, added, existed, failed, book` as always, plus `import_id`, `state: "done"`, `cards_found`, `status_path`).
   "About ten seconds" is an estimate: a PUT costs Radicale ~10 ms and a look at every card of the collection (it
   checks every PUT for a clash of UIDs, ~0.18 ms a card), so 150 cards into a book of 5,000 go to the background.
3. **Big: in the background.** The file's bytes and the scan's counts go into a row of `contacts.imports` (schema
   `contacts/002`), and a fleet request of kind **`contacts.import`** (`docs/fleet.md`) with `{import_id,
   account_id}`. The page redirects to `/import/<id>`: "N contacts found ... importing in the background", a progress
   bar repainted every three seconds from `/api/imports/<id>`, **Cancel the import**. The API answers **202** with the
   row (contacts-import-status's shape). Three imports may wait or run per account (429 beyond).
4. **The worker.** `hearth fleet requests run` (every minute, as root) on the contacts node that holds the calendar's
   vip -- the node whose Radicale is live; a node of its own always -- claims the request and **takes** the import
   under a lease (two minutes, renewed every 50 cards). It reads the cards one at a time from where the row's
   `position` says (the text and one card in memory, never all of them as objects), skips every card whose UID is in
   any of the account's books (the trash too) or whose content is that of a card an earlier import gave a `hearth-` UID
   ("UIDs" below), and **writes the new ones straight into the address book's
   directory** (`Hearth::Contacts::Files`): a hundred files at a time under Radicale's own storage lock
   (`<collections>/.Radicale.lock`, the flock Radicale takes for its writes), each written beside under a hidden name
   and linked into place, never over a file that is there, as Radicale's user (root forks a child that drops to
   radicale, so a share whose server squashes root works too), mode 0640. Every 50 cards the place and the counts are
   saved. After `import_budget` seconds of writing (45) the batch ends: the lease is let go and the next batch is a
   request of its own, which the same minute's run takes when it has room. When the cards end, the worker asks
   Radicale to read the book once (`Hearth::Contacts::DAV::warm`: a sync-collection REPORT of the ETags from no token,
   up to ten minutes; a PROPFIND where the server will not sync) -- Radicale parses and caches each new card at its
   first read and, at a book's first sync, writes a history entry for each (3,000 cards: ~50 s on hearth-sb53, then
   ~1 s), and that should be the worker's wait, not the person's first look at the list, which syncs the same way
   ("Thousands of contacts"). It does so after the first batch (so a look at the list meanwhile is quick) and after the
   last, not after every batch. Then it **checks what Radicale shows** (`Hearth::Contacts::Import::verify`): Radicale
   reads a file only when it next reads the book, and a card its parser (vobject) rejects is skipped with one line in
   its journal (`Skip broken item ...`) and shown nowhere -- on the page, on a phone, in a sync -- while the file is
   there. So every file this import wrote (the batches' list is kept beside the cards as a hidden
   `.hearth-import-<id>.list`) is compared with Radicale's listing of the book (a PROPFIND of the ETags); a file it does
   not list is renamed to a hidden `.hearth-broken-<file>` (Radicale ignores names that begin with a dot, so its UID is
   free again for a corrected card), taken out of `added`, counted `failed` with "Radicale could not read this card",
   and kept with the failed cards for the download. Then the row is done and its bytes are dropped. (hearthd 0.140-0.143
   had no such check: an Android vCard 2.1 export's cards with a photo were counted added and never shown, and a
   second import said "already there". `sudo hearth contacts verify <email>` finds them; below.)
5. **Restarts and retries.** A worker that stops (a restart, a crash) lets its lease run out; the minute's
   housekeeping on any contacts node (`Hearth::Contacts::minutely`) finds the import -- its lease out for two
   minutes, or waiting with no queued request behind it (no node took the request within the hour) -- closes the
   request the stopped worker held and queues it again, five times at most (then it fails, said why). The cards a
   stopped batch wrote are found by UID and counted "already there": nothing is ever written twice.
6. **Cancel** (the page's button, `contacts-import-cancel`): the row is cancelled and its bytes dropped; a running
   worker stops at its next save. The cards written so far stay.

**UIDs.** A card without a UID (Google's vCard export has none) gets one derived from what it says: `hearth-` and 32
hex digits of a SHA-1 over its `VERSION` and its property lines as they came (unfolded, trailing blanks gone; a 2.1 line
as it was before it was smoothed to 3.0), without `REV` and `PRODID` (an exporter stamps those anew each time) and
Hearth's own `X-HEARTH-` lines -- the same card in the same file, or in tomorrow's export, gets the same UID. The UID
hearthd up to 0.138 derived (a hash of the card as Hearth wrote it) is looked for too, and so is the derived UID of the
**content** of every card already stored under a `hearth-` UID: a fresh export of unchanged contacts that stamps a new
`REV` or `PRODID` (Outlook, Apple, Thunderbird) is "already there" even when 0.138 imported it. A changed line, or the
lines in another order, is a new card. A CSV row's UID is made from
the row, as before.

**What is kept.** The row: the file's name and size, what the scan found, the book, the state, the place, `added`,
`skipped` (there already), `updated` (0: an import never overwrites a card), `failed`, the first 20 failures as {card,
name, why}, and the failed cards themselves as a .vcf (2 MB at most) for **Download the cards that failed** on the
status card (`/import/<id>/failed`, the API's `contacts-import-failed`). An account sees its own imports only. The
bytes go when the import ends; finished rows are purged after 30 days by `hearth contacts purge` (the daily timer).

**Timings** on a sandbox (Radicale 3.6, one busy CT), the same Google-style vCard (photos on one card in twenty, names
outside ASCII, no UIDs): one CardDAV PUT a card (hearthd 0.138) took 29.3 s for 500 cards into an empty book and had
written 3,577 of 5,000 when it was stopped after ten minutes (each PUT slower than the last); into the files, 500 took
0.5 s and 5,000 took 4.6 s, the same 5,000 again (all there already) 3.0 s. Radicale's first read of a book of 5,000
new cards took 2 min 40 s on that node (the warm-up's wait), then 1.4 s.

`features.contacts.import_writer: dav` keeps every import on CardDAV PUTs (slow for big files, as described);
`features.contacts.import_budget` sets the seconds of a batch (45, 5 at least).

**The scan never holds the daemon.** The page's and the API's look at an upload runs on the daemon's event loop a slice
of 40 ms at a time, reading the bytes as they came (no decoded copy), and finds a line number only for the 20 problems
it keeps: a 50 MB file of nothing but broken `BEGIN:VCARD` blocks is scanned in seconds while every other request is
answered (hearthd up to 0.143 counted the lines from the start of the file for every broken block: hours of one CPU).
The upload stays at 50 MB: the request holds the bytes once and the database row's copy while it is written (about
twice the file per import in the daemon's memory); a busier node would want fewer imports at a time rather than a
smaller file. The worker keeps the bytes of an import in its batches in `/var/lib/hearth/contacts-imports/<id>.bin`
(0600, root's) instead of fetching 50 MB from the database per batch; the copy goes when the import ends, and one
older than two days is removed by the minute's housekeeping.

**Leftovers.** A write killed between its hidden temporary file and the link leaves a `.hearth-import-<pid>-<n>` in the
book's directory (Radicale ignores it); an import's start and the minute's housekeeping on the node whose Radicale is
live remove such files older than an hour, and a batch list older than a day.

**Cards on disk Radicale does not show.** `sudo hearth contacts verify <email> [--json]` (on the node whose Radicale is
live) lists, per address book, the files Radicale does not list (its parser refused them; `journalctl -u radicale`
says why) and the ones an import hid as `.hearth-broken-*` -- file names only, never a contact's name -- and exits 1
when there are any. The doctor notes it on that node when Radicale's journal of the last 24 h has `Skip broken item`
lines (it counts items: an event of the calendar can be among them). A hidden card is in its import's "Download the
cards that failed"; for one hidden by hand, the file itself is the card.

## Thousands of contacts

An export from Google brings thousands of cards; the page stays quick with them:

- **The daemon keeps what it read** (`Hearth::Contacts::Cache`): per account and book every card parsed into the row the
  list shows, with its etag and the book's sync token. Every view asks Radicale only **what changed** since that token
  (a `sync-collection` REPORT, RFC 6578) and parses only those cards; the list's order and the Merge & fix pairs are
  worked out once per change. Radicale stays the one truth -- a phone's change, another node of the pool, the page's own
  write all come back through the next sync, and a token Radicale forgot starts the book over. Measured with 5,250
  cards on Radicale 3.6: every card 2.0 s, nothing changed 0.5 s (Radicale's own time).
- **Nothing blocks the daemon.** The requests to Radicale are made on the daemon's event loop and the changed cards are
  parsed 250 at a time with a turn of the loop between, so `/healthz`, the metrics (`/_hearth/metrics/contacts/`) and
  everyone else's pages are answered while a big book is read; a Merge all of more than a few pairs runs on the worker
  (above), a small one a pair per turn of the loop.
- **Bounded**: 30,000 cards over every account in a daemon (`features.contacts.cache_cards`) and 256 MB of their text
  (`features.contacts.cache_bytes`: bytes, or `256M`, `1G`; 16 MB at least -- a card weighs what its photo weighs, so
  thousands of cards with photos cannot grow a daemon by the gigabyte), the account used longest ago leaving first;
  an account not looked at for half an hour leaves.
- The pairs are near-linear (a crowded key pairs nothing, above): 500 / 3,000 / 10,000 cards in 0.02 / 0.15 / 0.6 s,
  where the old rules took 0.04 / 1.4 / 20 s and, on a book with a few big companies, ran a daemon out of memory.
- Merge & fix lists the first 200 pairs of a tier; Merge all takes them all.

## Exporting

`GET /export` answers the account's contacts as one file -- every live address book, the trash never -- and stays
**vCard by default** (a script that fetched `/export` before gets what it always got). `?format=` picks the file:

| format | Content-Type | what it is |
|---|---|---|
| `vcf` (default; `vcard` too) | `text/vcard; charset=utf-8` | every card as it is stored, back to back -- photos and every property a phone wrote included -- except the `X-HEARTH-NOT-DUP` lines (Merge & fix's memory: they name cards of this address book and mean nothing anywhere else). What any address book imports. |
| `csv` | `text/csv; charset=utf-8; header=present` | one row per contact under a header row, in **Google Contacts' own column names** (the 2023 shape: First Name, Middle Name, Last Name, Name Prefix/Suffix, Nickname, Organization Name/Title/Department, Birthday, Notes, Labels, `E-mail N - Label`/`Value`, `Phone N - Label`/`Value`, `Address N - Label`/`Formatted`/`Street`/`City`/`PO Box`/`Region`/`Postal Code`/`Country`/`Extended Address`, `Website N - Label`/`Value`), plus `Name` first (the name as shown: the old shape's column) and `UID` last. The numbered columns go as far as the contact with the most of each needs. Labels as Google writes them: `* myContacts ::: * starred ::: Friends`; the preferred email or phone's label with a `* ` in front (`* Home`); a birthday without a year `--MM-DD`. |
| `md` (`markdown` too) | `text/markdown; charset=utf-8` | a heading, "N contacts, exported YYYY-MM-DD.", then a GitHub-flavoured table -- Name \| Email \| Phone \| Organisation \| Birthday \| Notes -- sorted by name, a favorite's name with a star; several emails or phones in one cell with `<br>`; a note cut at 200 characters; no photos. Nothing in a cell becomes markup when it is rendered: `\|`, `<` `>` as entities, `[` and `]` escaped (no link, no image -- `[click](javascript:...)` and `![x](https://tracker)` read as text) and a `javascript:`, `data:` or `vbscript:` loses its colon to `&#58;`. Meant to be pasted into a note. |

**The CSV is RFC 4180**: CRLF line ends, a cell in double quotes where a comma, a quote or a line break needs it (a
street or a note keeps its line breaks), UTF-8 **without** a byte-order mark; `bom=1` puts one in front, which Excel
needs to show accents right (the page's "For Excel" link). **Every cell that starts with `=`, `+`, `-`, `@`, a tab or
a carriage return gets a `'` in front**, so a spreadsheet never runs a contact's name as a formula (`Hearth::Util::
csv_cell`, the same guard as the domains' CSV) -- a phone number like `+1 555 0100` arrives as text, not as a sum.
Hearth's own import takes that `'` off again.

**The CSV goes back in.** contacts.google.com and Outlook.com import it as Google's CSV; Hearth's own Import
(`Hearth::Contacts::VCard::google_csv_card`) reads every column it writes, keeps a note's and a street's line breaks,
reads the `* ` of the preferred email or phone, and takes the card's UID from the `UID` column -- so an export imported
into an empty address book gives the same contacts (name and its parts, nickname, company, department, title,
birthday, note, labels and the star, every email, phone, address and website with its kind -- a custom label
such as "Büro" on a phone too, kept as the phone writes one (`item1.X-ABLabel`); `myContacts`, which Google's vCards carry
as a category, is written once), exported again it is the
same file byte for byte, and importing your own export into the same account adds nothing. What CSV cannot carry stays
in the vCard: photos, and the properties only a phone knows.

**Which contacts.** The list's filters ride along: `?book=<slug>` one address book (404 for one that is not the
account's, the trash included), `?label=` one label, `?q=` the list's search (name, nickname, company, title, emails,
phones, labels, notes; three digits or more inside a phone number), `?starred=1` the favorites. The file's name says
what is in it: `contacts-YYYY-MM-DD.<format>`, or `contacts-<book, label, favorites, search>-YYYY-MM-DD.<format>`
(slashes and quotes as `-`); `Content-Disposition` carries it as ASCII in `filename` and as UTF-8 in `filename*`
(RFC 6266) when it holds anything else. `X-Hearth-Contacts` is the number of contacts in the file, `Cache-Control:
no-store`; `X-Content-Type-Options: nosniff` comes from the site's nginx (one set of safety headers).

**The page** `/export/choose` has the three buttons -- vCard (.vcf, "for other address books"), CSV (.csv, "for
spreadsheets", and "For Excel"), Markdown (.md, "a table you can paste into notes") -- the count of contacts they
take, and a choice of address book when the account has more than one; opened from a search or a label it exports
those, with a link to export everyone instead.

**Large books.** The cards come from the daemon's card cache ("Thousands of contacts" above), brought up to date first
as the list is: a book exported before, or listed, is asked only what changed since (a `sync-collection` REPORT) and
only those cards are parsed, 250 at a time with a turn of the event loop between, so an export never holds the daemon
up. The file is **streamed**: written in pieces of 250 cards with chunked transfer encoding, so the bytes of the whole
file are never held at once and the first bytes leave at once; the same cards give the same bytes whether they were
read just now or kept (`t/93-contacts-export.t`). Measured under the tests with a fake CardDAV: 5,000 contacts in 0.5 s
as vCard (1.2 MB, the first read: every card parsed), then 0.2 s as CSV (0.8 MB) and 0.05 s as Markdown (0.5 MB) from the
warm cache.

**Over the API** the same file is `GET /api/v1/contacts/export?format=&book=&label=&q=&starred=&bom=` (contacts-export,
`docs/api.md`; read scope; relayed to the app's `GET /api/export`, which answers its errors as JSON: 400 `{"error":
"format is vcf, csv or md"}`, 404 `{"error": "No such address book."}`, 503 when Radicale did not answer). hearth-cli:
`hearth-cli contacts export [--format vcf|csv|md] [--book <slug>] [--label <name>] [--q <words>] [--starred 1] [--bom
1] [-o <file>]` -- to standard output unless `-o` names a file (or a folder: the server's name, in there). Not an
MCP tool: a file of megabytes is no answer for an AI client (contacts-list pages the same contacts as JSON).

## The JSON routes

Beside its pages the app answers a JSON family under `/api/` -- the same CardDAV reads and writes as the account,
the same checks, the same cards written. It is what the realm's API relays `/api/v1/contacts/...` to (`docs/api.md`,
"Contacts"; `Hearth::API::Contacts`) with the caller's token, and a script of one's own may call it with a token too
(`Authorization: Bearer <token>`). `GET /api/books`; `GET /api/contacts?q=&label=&starred=1&limit=&offset=` (the list
the page shows, searched and filtered the same way, a hundred at a time); `POST /api/contacts {...}` (the fields the
form knows: the name in parts or as one piece, nickname, org, title, birthday, note, emails, tels, urls, addresses,
labels, starred); `GET /api/contacts/<uid>` (as JSON, or the card itself with `Accept: text/vcard`; `GET
/api/contacts/<uid>/vcard` the same as a download); `PATCH /api/contacts/<uid>` (a key given is set, a list given
replaces its list, everything else -- a phone's own properties too -- stays; `etag` refuses a change over a phone's
with 409 and the stored card in `current`); `DELETE /api/contacts/<uid>` (to the Trash book), `GET /api/trash`, `POST
/api/contacts/<uid>/restore`; `GET /api/labels`, `POST /api/contacts/<uid>/labels {labels}`, `DELETE
/api/contacts/<uid>/labels/<name>`; `POST|DELETE /api/contacts/<uid>/star`; `POST /api/import` (a .vcf or a Google
CSV as a multipart `file`, as JSON `{text, book, name}`, or as the raw body with `?name=&book=`: 200 done or 202 queued,
"Importing" above), `GET /api/imports`, `GET /api/imports/<id>`, `POST /api/imports/<id>/cancel`, `GET
/api/imports/<id>/failed`; `GET /api/export?format=vcf|csv|md&book=&label=&q=&starred=1&bom=1` (the file,
"Exporting" above); Merge & fix: `GET
/api/duplicates?tier=sure|likely|ai|all` (sure and likely when left out; `ai` asks the model: 409 with the notice and
its `sha` before the account agreed, 503 without an AI), `POST /api/merge {keep, drop}`, `POST /api/merge/all {tier}` (200 merged now, or 202 with
the run), `GET /api/merges`, `GET /api/merges/<id>`, `POST /api/merges/<id>/cancel`,
`POST /api/not-duplicates {a, b}`, `POST /api/merge/suggest {a, b}`, `GET|POST|DELETE /api/ai/consent`; for good: `POST
/api/trash/empty {confirm: true}` (every card in the trash deleted from the server: `{ok, deleted, failed}`) and `DELETE
/api/trash/<uid>?confirm=true` (one card of the trash; a live card is 404 -- the trash first), each 400 without `confirm`;
the photo: `GET /api/contacts/<uid>/photo`, `PUT` and `DELETE` the same ("The photo" below). Every error
is `{"error": "..."}`: 400 with the form's own sentence, 404, 409, 503 when Radicale did not answer. The full list is in the header of
`lib/Hearth/Contacts/App.pm` and on the API's reference pages.

The address book also feeds **recipient suggestions**: the API's `mail-recipients` (`docs/api.md`, "Recipient
suggestions") reads `GET /api/contacts` page by page as the person, offers one row per email address of a card
(starred cards first, the address's type as its label) merged with the addresses the account wrote to from its Sent
folder, and keeps the rows a minute per account on the API node -- a card added or starred here shows in a phone's
To field within a minute.

## The photo

A card's photo is the vCard's `PHOTO`, stored on the card as a phone stores it (3.0: `ENCODING=b;TYPE=JPEG`, 4.0: a
`data:` URI), so a synced phone shows the same picture. Over the JSON routes (and the API's contacts-photo,
contacts-set-photo, contacts-remove-photo, `docs/api.md` "Contacts"): `GET /api/contacts/<uid>/photo` answers the
image's bytes with its own Content-Type (`image/jpeg`, `image/png`, `image/gif` or `image/webp`; `Cache-Control:
private, no-store`), 404 `{"error": "This contact has no photo."}` without one, and 404 with `uri` when the card's photo
is a link (some phones write one: the app may fetch it itself; Hearth never does). `PUT /api/contacts/<uid>/photo`
takes the image three ways -- the bytes as the body with their type, a multipart part named `file` (the page's form
sends `photo`, taken too), or JSON `{"data": "<base64, or a data: URI>"}` -- and answers `{uid, photo: {mime, bytes},
etag}`; `DELETE /api/contacts/<uid>/photo` takes it off (`photo: null`). `POST /api/contacts` and `PATCH
/api/contacts/<uid>` take `photo` in the body the same way as base64 or a data: URI (`{"data": ...}` too); `null` on a
PATCH takes the photo off, no `photo` keeps it. **The rules**, the page's: JPEG, PNG, GIF or WebP, told by the image's
first bytes (whatever the Content-Type claims), **2 MB at most** -- anything else is 400 with the sentence ("The photo
must be a JPEG, PNG, GIF or WebP image.", "The photo is too big (2 MB at most)."). The write goes with If-Match, as
every other.

## How it writes

A new contact is a vCard 3.0 (the version every phone and Google write) with a random hex UID as the file's
name, `PRODID:-//Hearth//contacts//EN` and `REV`, written with `If-None-Match: *` so nothing is ever replaced by
accident. An edit rewrites only the properties the form knows -- `FN`, `N`, `NICKNAME`, `EMAIL`, `TEL`, `ADR`,
`ORG`, `TITLE`, `BDAY`, `URL`, `NOTE`, `CATEGORIES`, `PHOTO` when changed, `REV` -- each where the old one stood,
and keeps everything else byte for byte: Apple's `item1.X-ABLabel` groups, `X-ANDROID-CUSTOM`, `KIND`, `GEO`,
`KEY`, a photo the form did not touch, the card's own version (a 4.0 card stays 4.0, with `PREF=1` and `--MMDD`
the way 4.0 writes them). The write goes with `If-Match: <the ETag the form carried>`: changed on a phone
meanwhile, Radicale answers 412 and the page refuses with the saved version shown under what was typed,
nothing overwritten (the calendar's and notes' rule). Star, labels, merge and Not duplicates write the same way,
and so does Roundcube's contact form (the `webmail` feature): it owns the same properties but the labels, keeps
every other line, and its delete is this page's Delete ("In webmail" below).

POSTs must come from a page under `base_domain` (Origin or Referer). The daemon trusts `X-Hearth-Email` alone,
which nginx sets from the login's answer and overwrites whatever the client sent; `hearth contacts status`
reports it, `hearth doctor` flags a daemon that answers while Radicale does not, an upgrade restarts it.

## The verbs

```
hearth contacts status [--json]        is the daemon answering, is Radicale; how many accounts have an address book
hearth contacts url                    where it is served
hearth contacts accounts [--json]      per account: address books, contacts, in the trash -- never a name
hearth contacts import <email> <file.vcf|file.csv> [--book <name>] [--dry-run]   a file already on the server: into the store's files on the node whose Radicale is live, else over CardDAV as the account
hearth contacts export <email> [<file.vcf>]   every contact of the account as one .vcf (to stdout without a file)
hearth contacts purge                  drop what has sat in the trash longer than trash_days, and imports and merge runs finished over 30 days ago (what the timer runs)
hearth contacts verify <email> [--json]   the cards that are files on disk but not shown by Radicale (its parser refused them), and the ones an import hid as .hearth-broken-*
hearth contacts ai [--json]            is Merge & fix's AI tier set up on this node: the service it would ask, the token, and if not, why and what to do
```

```
sudo hearth contacts import ann@example.com google.csv
ann@example.com: Google CSV into address book "Contacts" (new)
  added 309 contacts, 0 already there
sudo hearth contacts import ann@example.com google.csv
ann@example.com: Google CSV into address book "Contacts" (exists)
  added 0 contacts, 309 already there
```

`hearth calendar import <email> <file.vcf>` still works and writes Radicale's files directly (a collection of
its own, named after the file); `hearth contacts import` goes into the account's first address book (or `--book`),
which is what the page and a phone show first -- through the store's files on the node that holds the calendar's vip,
as the background import does, over CardDAV elsewhere.

## Where the data is

In Radicale's directory, with the calendars: `/var/lib/radicale/collections/collection-root/<email>/<book>/`,
one `.vcf` per contact (`docs/calendar.md`). The **backup** feature archives it through the calendar feature,
`hearth account deprovision --purge` removes it through the calendar feature, `hearth forget contacts` has
nothing to take away, and the `search` feature's contact hits link to the card here once contacts is enabled.
Like the calendar, run `contacts` on the node that runs `calendar`. On a calendar pool (`docs/calendar.md`, "Several
calendar nodes") the trash purge runs on the node that holds the calendar's vip; elsewhere `hearth contacts purge`
says so and does nothing.

## In webmail

Roundcube (the `webmail` feature) shows this address book as a source of its own, **Contacts**, next to its
*Personal Addresses*: the Contacts tab lists and searches it, a card opens with its photo, the compose
window's autocomplete completes from it, and Roundcube's contact form writes to it by this page's rules -- a
new contact as a 3.0 card with a fresh UUID, `If-None-Match: *`, into the first address book (made when there
is none); an edit that rewrites only the properties Roundcube's form owns (`FN`, `N`, `NICKNAME`, `ORG`,
`TITLE`, `EMAIL`, `TEL`, `ADR`, `BDAY`, `URL`, `NOTE`, its `X-` fields, `PHOTO` when changed, `REV`) and keeps
every other line -- labels and the star (`CATEGORIES`), `X-HEARTH-*`, what a phone wrote -- with `If-Match`,
refused with a message when the card changed meanwhile; a photo as `PHOTO;ENCODING=b`; and a delete that is
this page's **Delete**: stamped `X-HEARTH-TRASHED`, into the Trash, out of the live book. A contact made or
changed in webmail is here at once; one made here is in webmail at its next look (within a minute). Roundcube
speaks to Radicale as the signed-in account the same way this page does. The trash is not shown there.

**Labels are Roundcube's groups there.** The group list under *Contacts* in webmail is this page's labels (the
`CATEGORIES` in use, *Starred* left out, since that is Favorites); choosing one lists the contacts carrying
it; dragging a contact into a group, the *Groups* tab of a contact, *Rename* and *Delete* on a group do what
the label pop-up and the labels page do here -- rewrite `CATEGORIES` on the cards concerned and nothing else,
with `If-Match`; deleting a group removes the label, never the contacts. A group made in webmail with no
contact in it yet waits there until the first contact is dragged in (there is no card to store an empty label
on): until then it is not on this page, and *a label with no contacts in it is forgotten after a while* (a day
without webmail's address book being used). Mailing a label from webmail -- the group in the compose window's
autocomplete, or *Compose* on a selected group -- addresses every contact in it that has an email address.
A label set here is a group in webmail at its next look (within a minute). Details and the knob for a split
fleet: `docs/webmail.md`, "The realm's address book".

## Not yet

**Frequent** and **Other contacts** (addresses seen in
mail but never saved) need the mail feature's data (Dovecot's or Postfix's view of who was written to) and a
decision about keeping it; left out. Sharing an address book with another account (Radicale's rights file).

## Metrics it exposes
The **`hearth`** job (`docs/metrics-exposed.md`): the daemon answers `/metrics` -- requests by method and status
class, a latency histogram, requests in flight, `hearth_build_info` with the hearthd it runs -- and nginx serves it
to `fleet.metrics` alone as `/_hearth/metrics/contacts/` on the node's default server (by address, any Host), no login.
