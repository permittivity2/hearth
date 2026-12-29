# search -- one box for everything of yours

`hearth enable search` (needs `identity`, `login` and `web` enabled) runs Hearth's search page,
`hearth-search.service`, a small Mojolicious daemon (user `hearth-search`, `127.0.0.1:8084`) fronted
by the web feature at `search.<base_domain>`, behind the login. One box; it asks the apps the node runs,
**live and on the signed-in account's own behalf** -- nothing is indexed, nothing copied, no account ever
sees another's things because every question is scoped to the one asking:

| source | what is searched | how |
|---|---|---|
| **Notes** | title and body (full text, the notes app's own) | `notes.notes` on the suite's database, when the table is there |
| **Files** | the names of files and folders in the account's drive folder | **asked of the drive daemon, as the person**: `GET /api/find` on `features.drive.listen` (default `http://127.0.0.1:8083`) with the same short-lived bearer token as Mail (one token per request, shared, deleted after), when `drive` is enabled on this node. The search daemon never reads anything of the drive itself: the names are rows in the suite's database and the bytes blobs under ids (`docs/drive.md`, "The layout on disk"), both the drive daemon's; the daemon answers from the rows at once, no sweep needed. A drive daemon that does not answer is the section's error ("could not ask the drive"); without a drive address there is no Files source |
| **Calendar** | summary, description, location of events | Radicale `calendar-query` reports with `text-match`, as the person (`X-Remote-User`), when `calendar` is enabled here |
| **Contacts** | name, email, organisation, phone, nickname | Radicale `addressbook-query` reports, likewise |
| **Mail** | subject, sender, recipients **and the text** of the person's messages -- answered from Dovecot's full-text index (`features.mail.fts`, `docs/mail.md`, "Full-text search"); with `mail_fts: false` the text only in folders of at most `mail_body_max` messages | IMAP over TLS (993) **as the person**, XOAUTH2, on `features.search.mail_host` (see "Mail" below) |

**Files, by what they say.** Once an account's files have been swept (`hearth drive index`, nightly; `docs/drive.md`,
"Metadata and the index"), the Files source is answered from the drive's index and the words also match what the files
say about themselves: keywords, description, tags (every level of `Places|USA|Utah` finds the photo), people, camera and
lens, a document's title and author, a zip's contents. Four filters sit under the date range: **Files** *of any kind /
photos / videos / audio / PDFs / documents / zip files* (`kind=image|video|audio|pdf|doc|archive`), **camera**
(make or model), **person** and **tag**; they can be used without words ("photos by Acme"). On the files source the date range
is the day a photo was *taken* (its own date; any other file: modified), and a photo hit says "taken 2026-08-03" and the
camera. The same parameters on `GET /` and `/api/search`: `kind`, `camera`, `person`, `tag`. An account that has never been
swept is answered by names alone (the filters that need the facts answer nothing). A photo's place is never part of any of
this, and Ask mode's prompt is built from the hit lines, which carry no coordinates.

Each source answers on its own; one failing costs the page that section ("Could not ask: ...") and
nothing else. Up to 20 hits per source are shown, newest first, with "N, the newest 20 shown" when
there are more. A hit links into the app that has it (the note, the file's download or folder, the
`.ics` or `.vcf`, the message in Roundcube). The checkboxes under the box limit the question to some
sources (none ticked = all).

**Date range.** Two date boxes beside the checkboxes, *From* and *to* (`from` and `to`, `YYYY-MM-DD`; either may
be empty; a bad date is ignored, a *from* after the *to* is swapped). Notes: last changed in the range;
files: taken in it (a photo's own date; any other file: modified) (from 00:00 of the first day to 23:59:59 of the last, the daemon's local time); calendar:
events in it (a CalDAV `time-range` in the VEVENT filter, UTC days); mail: arrived in it (`SINCE`/`BEFORE`).
Contacts have no date and ignore it ("(not contacts)" on the page). The results line says it: `12 results for
"x" between 2026-11-01 and 2026-12-01`. Ask mode searches within the same range.

```
features:
  search:
    enabled: true
    listen: http://127.0.0.1:8084   # where the daemon listens (loopback; nginx proxies to it)
```

```
GET  /?q=words[&in=notes&in=files...][&from=YYYY-MM-DD][&to=YYYY-MM-DD][&kind=image][&camera=..][&person=..][&tag=..]   the page
GET  /api/search?q=words[&in=...][&from=..][&to=..]   the same as JSON (the range echoed as `range`), for the cookie or `Authorization: Bearer <session id>`
GET  /?q=words&ask=1                    Ask mode (above)
POST /ai/consent                        granted=1 + notice_sha256 (the one the page showed) agrees, granted=0 withdraws
GET  /healthz                           {"ok":true,"hearthd":"...","db":"ok","sources":["notes","files","calendar","contacts","mail"]}
```

## Mail

The daemon opens the signed-in person's mailbox **as that person**, the way Roundcube does: IMAP over TLS on
993 with XOAUTH2. The token is made by the daemon for the occasion: a random 48-character access token in
`identity.oauth_tokens` (client `hearth-search`, bound to the person's session, good for two minutes), which
Dovecot validates by asking the login service's `/oauth/introspect` -- no change to Dovecot, no password anywhere,
and a sign-out ends it with the session. It is deleted when the search is over, whether the search worked or not. The
client `hearth-search` (`identity.oauth_clients`, redirect `https://search.<base_domain>/`, a random secret nobody keeps)
is registered by `hearth enable search` / `apply` when the identity schema has the OAuth tables, never overwritten; the
daemon makes it itself if it was missed. A search with a bearer session id on `/api/search` uses that session.

```
features:
  search:
    mail_host: 10.0.0.241              # the mail server: an address or host name (the mail pool's vip as a rule)
    mail_name: imap.example.com        # the name its certificate must carry (default imap.<base_domain> for an address, the host name otherwise)
    webmail_url: https://webmail.example.com   # where a hit links (default https://webmail.<base_domain>)
    mail_fts: true                     # the mail server has a full-text index (features.mail.fts): search the text of every folder (default)
    mail_body_max: 5000                # with mail_fts: false, folders with more messages are searched by subject/sender/recipients only
```

`mail_host` defaults to `features.mail.vip` when the mail feature is enabled on this node and has a vip; with neither
there is no mail source (the page does not show Mail). The certificate is verified against the Hearth CA when the node
has one (with the system store beside it), else the system store -- as Roundcube's connection (`docs/webmail.md`). The
node needs `libmail-imapclient-perl` (the feature's packages) and a way to 993 on the mail server (the mail pool's
firewall opens it to the web pool as it does for Roundcube). The connection is `Hearth::Mail::Client`, the client the API's
mail abilities share (`docs/api.md`, "Mail").

**What is searched.** INBOX first, then Sent, Archive, then every other folder; Trash and Junk (by special-use flag, or
the names Trash, Junk, Spam) are left out. In each folder the server's `SORT (REVERSE ARRIVAL)` when it has it, else
`SEARCH`: every word must appear in the subject, the sender, a recipient or the text. The mail server has a full-text
index (the mail feature's `fts`, on by default), so `BODY` is answered from the index and no folder is too big to
search by its text (`mail_fts: true`, the default: "search the text always"; the section says `searched N folders in X s,
through the full-text index`). With `mail_fts: false` -- a mail server without the index: Dovecot would read every message
for `BODY` -- the old cap holds: the text only in folders of at most `mail_body_max` messages, a bigger folder by headers
only, and the Mail section says so. The newest 20 of each folder are fetched (headers only), merged
newest first and cut to 20; the total is the sum of the folders' counts. A word that is not ASCII goes as an IMAP literal
(`CHARSET UTF-8`). The whole source has ten seconds: when they run out the section says `searched INBOX, Sent; the other
folders were not reached`. A hit shows the subject, `From ... · To ...`, the arrival time and folder, and links to
`<webmail_url>/?_task=mail&_mbox=<folder>&_uid=<uid>&_action=show`. A failure is that section's line ("could not sign in
to the mail server", "the mail server did not answer"), never the page. Message bodies are never shown or kept.

## Ask mode

An optional box next to the search: you ask in words ("when is dinner with Mom?") and an AI answers
from what your own search finds, shown above the results with the notes, files, events and contacts it
relied on linked. It is off until `features.search.ai.enabled` is true and the suite has an AI service
(the `ai` feature, found through `fleet.ai`; see `docs/ai.md`). Without one the box says so plainly and
the search works as always.

```
features:
  search:
    ai:
      enabled: true
      model: claude-opus-5-5          # writes the answer
      gate_model: claude-haiku-5-5    # decides which sources and which words
      per_account_per_day: 100        # questions one account may ask a day
```

**What happens, in order.** (1) *Consent*: the first time, the page shows a notice (what is sent, to whom)
and an Agree button; nothing is sent before. The agreement is stored in `search.ai_consent`
(`account_id`, the consent tag, `agreed_at`); the tag is `search:` plus the sha256 of the notice text, and
every call to the AI service carries it (`X-Hearth-Consent`). A changed notice changes the tag, so everyone
is asked again; a person withdraws with the link at the foot of the page (the row is deleted). (2) *The cap*:
`per_account_per_day` questions a day per account (`search.ai_usage`); past it the page says so and the
normal search still runs. (3) *The gate* (`gate_model`): from the question alone, whether it is about the
person's things at all, which sources to search and up to three short keyword queries. (4) *The search*: the
live sources as above, as the signed-in account, with those queries -- nothing is indexed or copied for Ask.
(5) *The answer* (`model`): the question and the top results (up to 10 per source: source, title, date, a
short excerpt, numbered) go to the model, which returns a few plain sentences and the numbers of the results
it relied on.

**What is sent.** The question, and the titles, dates and excerpts of that account's own results -- never
another account's, never the links, never the account's address (the AI service gets an opaque key). The page
shows which words were searched for. **What is shown.** The model's words appear as plain text only (markup,
links and control characters are removed); its sources are numbers of results the server itself sent, so
anything else it names is dropped. A model cannot put a link on the page. **Budgets.** The per-account cap
here, and the AI service's own per-client daily budget (`docs/ai.md`); a refusal from either is a plain line
on the page. A question the gate finds off-topic costs one small call and sends no data of yours.

Mail is part of Ask when the mail source is on: the model receives the subjects, senders and dates of the hits (never a
message text -- the snippet of a mail hit is `From ... · To ...`), and the notice says so, so everyone is asked to agree again
to the new wording. Notes, files (names), calendar and contacts are, as before.

## Over the API: the handles, and Ask

`GET /api/search` (the API's `search`, `docs/api.md`) answers every hit with the handle its own ability takes, so an
app opens it without reading the link: a note's `id`, a file's or folder's `id`, a message's `uid` and `mailbox`, a
contact's `id` (its UID, what contacts-get takes; `uid` the same) with `book_id` (the address book's slug), an event's
`calendar_id` (the calendar's slug) and `file` (what calendar-event takes) with its `uid` (`id` the same; for a card or
an event without a UID, `id` is null). `calendar` and `book` keep their display names.

### Ask over the API

`ai=1` (`true`, `yes`, `on` too) is Ask mode for a call: the same gate, the same live sources, the same answer as the
page's box, given as `answer` -- `{state, answer, cited, queries, sources}`; `state` is `answered`, `off_topic`,
`capped`, `busy` or `error` -- beside the results the answer relied on. It needs the account's agreement to the notice
above, recorded the same way whether it was given on this page, on the account page's "AI approvals" or through the
API's ai-consent-agree (`docs/ai.md`, "Your AI approvals"); before it, 409 `{"error": "Ask needs your agreement to the
search's AI notice first: ...", "consent_required": true, "use": "search", "notice", "sha"}` and nothing is sent. With
Ask off (`features.search.ai.enabled` not set on the search nodes) or no AI service in the suite: 503 in words. The
day's cap counts these too. hearth-cli: `search --ai <words>`.

## The verbs

```
hearth search status | url               is the daemon answering; which sources it asks here
hearth search probe <email> <words>      ask every source as that account: how many answers, which source failed -- never the answers;
                                         mail is only connected to (no one is signed in on the command line): `connects: TLS ok, XOAUTH2 offered`;
                                         files the same: `asks the drive daemon at <url> (a signed-in session does the search); /healthz answers`
```

## Not yet

The content of files, and a search across the fleet when apps run on other nodes (today the drive's and the
calendar's files are local to a node; the notes are in the shared database and found from any node; mail is
asked wherever `mail_host` points, from any node that runs the search).

## Metrics it exposes
The **`hearth`** job (`docs/metrics-exposed.md`): the daemon answers `/metrics` -- requests by method and status
class, a latency histogram, requests in flight, `hearth_build_info` with the hearthd it runs -- and nginx serves it
to `fleet.metrics` alone as `/_hearth/metrics/search/` on the node's default server (by address, any Host), no login.
