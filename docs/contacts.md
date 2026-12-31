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
  a photo URL is not fetched). A card whose UID is already in any of the account's address books is left
  alone, so importing the same file twice adds nothing; a CSV row gets a UID made from the row for the same
  reason. With several address books the form asks which.
- **Export** (`/export`) hands over every contact (the trash left out) as one `contacts-YYYY-MM-DD.vcf`, each
  card as it is stored except for the `X-HEARTH-NOT-DUP` lines, which are left out (they name cards of this
  address book and mean nothing anywhere else); **Download .vcf** on a card and `hearth contacts export` do the
  same. The memory stays on the stored cards.
- **The trash:** **Delete** moves the card into a second address book of the account named **Trash** (made
  the first time), stamped `X-HEARTH-TRASHED` with when; `/trash` lists what is there with **Restore** (back
  into the first address book) and **Delete for good**, plus **Empty the trash**; what has sat there longer
  than `trash_days` (30) is dropped by `hearth-contacts-purge.timer`, daily. A second address book rather
  than a marker on the card because a deleted contact must leave the phone: a card left in place with a
  marker would stay on every phone for thirty days. A phone that syncs every address book of the account
  shows the trash as a list called "Trash"; leave it unticked there (DAVx5 does by default for new books).

## Merge & fix

The page `/merge` lists the pairs of cards that may be one person in **three tiers**, each pair with the card to
keep (the older one: the earlier `REV`; a card without one counts as older), the other, and **why** in a sentence a
person understands. **Merge** keeps the older card and adds the other's emails, phones, addresses, websites, labels
and notes to it, filling in a missing name, company, title, birthday or photo; the other card goes to the trash.
**Not duplicates**, next to Merge, says the pair is two people: each card gets a line `X-HEARTH-NOT-DUP:<the other
card's UID>` (a card may hold several), and the pair is not proposed again in any tier while either card names the
other -- so the memory survives an edit from a phone that strips `X-` lines from one of them. It lives on the cards
because the page keeps nothing of its own; the UID of a card since trashed or deleted is a harmless leftover. Every
write carries `If-Match` like every other change here. A third card sharing the same address is still proposed with
each of the two.

**Sure** -- the rule the page has always had: the same email address, the same phone number (its last ten digits,
so a country code or a trunk prefix in front is tolerated and `(816) 204-5705` is `+1 816 204 5705`), or the same
name once case and punctuation are set aside. **Merge all sure pairs** (behind a confirm) does every pair of the
tier in order, re-reading the cards as it goes: a card that is in two pairs is merged into whichever card survives
(a card folded away points at the one it went into), a pair whose two cards became one card already is skipped, so
is one a card of which is gone or was changed meanwhile -- the banner counts and explains every one.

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

A pair several rules match is listed once with every reason; a pair a sure rule matches is sure. Each rule carries a
confidence (sure 1, the exact name 0.9, the folded name 0.8, a swapped name, a short form or a last name with a
birthday 0.7, an initial or a local number 0.6, an email name or a first name at a company 0.5) and the strongest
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
`contacts-merge` (`POST /contacts/merge {keep, drop}`), `contacts-merge-all` (`POST /contacts/merge/all {tier}`),
`contacts-not-duplicates` (`POST /contacts/not-duplicates {a, b}`), `contacts-merge-suggestion` (`POST
/contacts/merge/suggest {a, b}`), `contacts-ai-consent` / `contacts-ai-agree` / `contacts-ai-withdraw` (`GET`,
`POST {sha}`, `DELETE /contacts/ai-consent`); every one an MCP tool too. hearth-cli: `contacts dups [--tier
sure|likely|ai|all]` (a table: keep, drop, tier, why), `contacts merge <keep> <drop>`, `contacts merge-all [--tier
sure|likely] [--yes]` (shows the pairs and asks first), `contacts not-dups <a> <b>`, `contacts merge-suggest <a> <b>`,
`contacts ai-consent [--agree|--withdraw]` (prints the notice and asks before agreeing).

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
CSV as a multipart `file`, as JSON `{text, book, name}`, or as the raw body); Merge & fix: `GET
/api/duplicates?tier=sure|likely|ai|all` (sure and likely when left out; `ai` asks the model: 409 with the notice and
its `sha` before the account agreed, 503 without an AI), `POST /api/merge {keep, drop}`, `POST /api/merge/all {tier}`,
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
hearth contacts import <email> <file.vcf|file.csv> [--book <name>] [--dry-run]   a file already on the server, over CardDAV as the account (above)
hearth contacts export <email> [<file.vcf>]   every contact of the account as one .vcf (to stdout without a file)
hearth contacts purge                  drop what has sat in the trash longer than trash_days (what the timer runs)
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
its own, named after the file); `hearth contacts import` goes through Radicale into the account's first address
book, which is what the page and a phone show first.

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
