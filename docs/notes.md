# notes -- one person's notes, behind the login

`hearth enable notes` (needs `identity`, `login` and `web` enabled) runs Hearth's notes app,
`hearth-notes.service`, a small Mojolicious daemon listening on `127.0.0.1:8082` (user `hearth-notes`,
group `hearth`) and fronted by the web feature at `notes.<base_domain>` as a site **behind the login**:
nginx asks the login service who the visitor is before anything reaches the app (`docs/web.md`, `auth`),
and the app reads the session cookie itself on top of that. A stranger is sent to
`login.<base_domain>/login` and comes back to the page they asked for. The login's account page links to
Notes when it is enabled. The one door that is open to everyone is `/s/<token>`, the share links (below).

A note is a **title and a Markdown body**, in at most one **notebook**. Notes can be **pinned** (they sort
first), **searched** (Postgres full text over title and body, language-neutral, plus a title containing the
words as typed), **shared by a public read-only link**, and moved to the **trash**, where they stay until
the daily `hearth-notes-purge.timer` drops those older than `features.notes.trash_days` (30), or until
"Delete for good" / "Empty the trash". Every note can be read as plain text, and **Export** hands over
every note (trash included) as one JSON file. The first line of the body stands in for a missing title
(without its `#` marks, if it is a heading).

Saving is **conflict-safe**: every note carries a revision, bumped on each save; a save that carries an
older revision (the same note open in two tabs, or on the phone and the laptop) is refused, and the page
shows the unsaved text next to the version that is saved. Nothing is merged, nothing is lost; saving again
keeps yours. `Ctrl+S` saves; leaving a page with unsaved changes asks first.

```
features:
  notes:
    enabled: true
    listen: http://127.0.0.1:8082   # where the daemon listens (loopback; nginx proxies to it)
    trash_days: 30                  # a note in the trash is dropped after this many days
    max_note_kb: 1024               # a note's body may be this big
```

## Markdown

A note's page shows the body rendered; **Edit** opens the editor on the source, and the plain-text view,
the export and the API carry the source untouched. The renderer is Hearth's own (`Hearth::Markdown`, no
extra package: Debian's `Text::Markdown` passes raw HTML through, which rules it out) and understands a
CommonMark subset:

- `# Heading` to `###### Heading` (ATX headings; no setext underlines)
- paragraphs; a hard line break with two spaces or a backslash at the end of the line
- `*em*` / `_em_`, `**strong**` / `__strong__`, `***both***`; `` `code` ``
- fenced code blocks (`` ``` `` or `~~~`, an optional language word becomes `class="language-x"`) and
  indented (four spaces) code blocks
- `-`, `*`, `+` bullets and `1.` / `1)` numbered lists, nested by indenting (eight levels at most)
- `> quotes`, `---` rules
- `[text](url)` links with an optional `"title"`, `<https://...>` and `<address@domain>` autolinks, bare
  `http://` and `https://` URLs in running text
- backslash escapes (`\*` is a star)

**Nothing of the source reaches the page as markup.** Every character is HTML-escaped as it is emitted:
`<script>`, `<img onerror=...>`, `<iframe>`, comments and any other HTML in a note show on the page as the
text that was typed, and entities (`&amp;`, `&lt;`) are shown as typed, never decoded. A link keeps its
`href` only when the URL is `http:`, `https:` or `mailto:` -- `javascript:`, `data:`, `vbscript:`,
relative paths and anything else are rendered as the literal `[text](url)` -- and images (`![alt](url)`)
are rendered as the text that was written. Tables are GitHub's pipe tables (a header row, a row of dashes with
colons for the alignment, then rows). Not supported, on purpose: raw HTML, reference-style links, footnotes.
`t/28-markdown.t` is the contract.

## Notebooks

A notebook is a name on the note (`notes.notes.notebook`, NULL for none); there is no notebooks table. A
notebook exists while a note names it: the editor offers the names already in use (a datalist, free text
otherwise), the index page's sidebar lists **All**, **Pinned**, each notebook with its count, and
**Trash**, and `?notebook=<name>` filters the list (search works within it). From a notebook's page,
**Rename** moves every note of that name (the trash too) to the new name in one update, and **Remove
notebook** takes them out of any notebook; the notes stay. Export and the JSON API carry `notebook` (null
when none); a `PUT` that does not mention `notebook` keeps the note's.

## Sharing by link

**Share by link** on a note's page makes a public, read-only link, `https://notes.<base_domain>/s/<token>`
(24 random URL-safe characters), that expires after 1, 7 or 30 days, or never ("until I stop sharing").
Anyone with the link reads the **current** text of the note, rendered, with its title and a last-updated
stamp -- nothing about the owner. Edits show up on the link; **Stop sharing** (or `hearth notes unshare`)
removes the row and the link answers 404 at once, as it does once it has expired, when the note is in the
trash, or for a token nobody issued. A note has one link at a time: sharing again replaces it (the old one
dies). The page carries `Cache-Control: no-store` and `X-Robots-Tag: noindex`.

How the door opens: the notes site sits behind the login (`auth_request`), and the module adds one nginx
location for `/s/` to its site with `auth_request off`, the same proxy headers the site's `/` gets, and
**the identity headers blanked** (`proxy_set_header X-Hearth-Account ""` and friends: nginx drops a header
set to "" instead of passing whatever the client sent). The handler itself reads no cookie and no identity
header; the token is the whole key. Shares live in `notes.shares`, owned by the account and by the note
(both `ON DELETE CASCADE`), so deprovisioning the account or deleting the note takes the links with it.

## The pages

```
GET  /                  the list, pinned first, then the last edited (?q=words searches, ?notebook=<name>, ?pinned=1)
GET  /new   POST /new   a new note (title, notebook, body) -> /n/<id>; ?notebook=<name> prefills the notebook
GET  /n/<id>            the note, rendered; the share link and its expiry if it has one
GET  /n/<id>/edit       the editor; POST /n/<id> saves title, notebook, body and revision
                        (409 and both texts when the revision is older than the saved one)
POST /n/<id>/pin        on=1|0;   POST /n/<id>/trash, /n/<id>/restore, /n/<id>/destroy (from the trash only)
POST /n/<id>/share      days=0|1|7|30 (0: never expires): a new link, replacing the old one
POST /n/<id>/unshare    the link stops working
GET  /n/<id>/text       the note as text/plain (the Markdown source)
POST /notebooks/rename  from=<name> to=<name> (to empty: the notes leave the notebook)
GET  /trash             the trash; POST /trash/empty
GET  /export            every note, trash included, as JSON (notes-YYYY-MM-DD.json)
GET  /s/<token>         PUBLIC: the shared note; 404 when unknown, expired, revoked or trashed
GET  /healthz           {"ok":true,"hearthd":"0.36.0","db":"ok"}
```

Every POST must come from a page of ours (the `Origin` or `Referer` header under `base_domain`), on top of
the cookie's SameSite=Lax. A note is only ever read or changed by the account that owns it: another
account's note is "no such note".

## The JSON API

The same, for scripts and a future app, with the cookie or `Authorization: Bearer <session id>` (the
session id from signing in; `login.<base_domain>/whoami` shows whose it is). A request with a bearer
token needs no `Origin`. Without a session, `/api/...` answers 401 (from nginx too; the pages redirect
to the login instead).

```
GET    /api/notes[?q=words][&notebook=name][&pinned=1][&trash=1]
                                         {"notes":[{note_id,title,notebook,preview,size,pinned,revision,created_at,updated_at}]}
POST   /api/notes                        {"title":"...","body":"...","notebook":"Work","pinned":false} -> 201 and the note
GET    /api/notes/<id>                   the note with its body (the Markdown source)
PUT    /api/notes/<id>                   {"title","body","revision"[,"notebook","pinned"]}; 409 {"error":"stale revision","current":{...}}
                                         (no "notebook" in the body: the note keeps its notebook; "": none)
DELETE /api/notes/<id>                   to the trash
POST   /api/notes/<id>/restore
GET    /api/notebooks                    {"notebooks":[{"name":"Work","notes":3}]}
```

## The verbs

```
hearth notes status | url                  is the daemon answering (version, database), where it is served
hearth notes accounts [--json]             who has notes: how many, how many in the trash, how many notebooks, the last change -- never the content
hearth notes export <email> --to <dir>     every note as a text file (a folder per notebook, trash/ for the trashed), notes.json, and notes.jsonl in the shape `hearth notes import` takes
hearth notes purge                         drop what has sat in the trash longer than trash_days (what the timer runs)
hearth notes shares [<email>] [--json]     the share links: token, whose, which note, created, expires, live|expired|trashed -- never the content
hearth notes unshare <token>               the link stops working now
hearth notes import <email> < notes.jsonl  notes from another system, one JSON object per line, stamps kept (below)
```

## Importing

`sudo hearth notes import <email> [--dry-run] < notes.jsonl` takes the notes another system kept: one JSON
object per line on standard input.

```
{"title":"Shopping","body":"milk\nbutter\n","notebook":"Home","pinned":false,
 "created_at":"2025-01-02T03:04:05Z","updated_at":"2025-01-03T10:00:00Z"}
```

Everything is optional but one of `title` and `body`. The stamps are kept when given (`updated_at`
defaults to `created_at`, both to now; any form Postgres reads, `2025-01-02 03:04:05+00` too -- the app's
own notes take the schema's `now()`); `notebook` missing or null is none; a missing title stays empty, and
the first line of the body stands in for it on the page as for any note. The app's limits hold (title 200
characters, notebook 100, body `features.notes.max_note_kb`). A note with the same title and body already
there (the trash included) is left alone, so the import can be run again. Each line is reported by its
number and never by its content -- `line 2: created #41 (in a notebook, pinned, dated 2025-01-02 03:04)`;
a faulty line goes to stderr and is skipped, and the summary is followed by exit 1 if any was. Writing the
exporter for the old system is that system's job; this is the format it writes.

## Where the notes are

Schema `notes` on the suite's database (`schema/notes/*.sql`, applied by `hearth enable notes` before the
daemon starts and on every `hearth apply`): `notes.notes` (title, body, notebook, pinned, revision, the
trash stamp, the search vector) and `notes.shares` (token, note, expiry), both owned by the account
(`ON DELETE CASCADE` from `identity.accounts`, so `hearth account deprovision` takes the notes and the links
with it, and `hearth account check-schema` proves it). The nightly backup's database dump has them. A second
node running `notes` against the same database serves the same notes. `hearth forget notes` leaves them in
the database (`hearth forget db --data` is what drops the database).

## Not yet

Sharing with a named account (a share link is the only sharing), attachments, and Markdown beyond the subset
above. The old `homelab-notes` data is `copy-at-cutover`.

## Metrics it exposes
The **`hearth`** job (`docs/metrics-exposed.md`): the daemon answers `/metrics` -- requests by method and status
class, a latency histogram, requests in flight, `hearth_build_info` with the hearthd it runs -- and nginx serves it
to `fleet.metrics` alone as `/_hearth/metrics/notes/` on the node's default server (by address, any Host), no login.
