# notes -- one person's notes, behind the login

`hearth enable notes` (needs `identity`, `login` and `web` enabled) runs Hearth's notes app,
`hearth-notes.service`, a small Mojolicious daemon listening on `127.0.0.1:8082` (user `hearth-notes`,
group `hearth`) and fronted by the web feature at `notes.<base_domain>` as a site **behind the login**:
nginx asks the login service who the visitor is before anything reaches the app (`docs/web.md`, `auth`),
and the app reads the session cookie itself on top of that. A stranger is sent to
`login.<base_domain>/login` and comes back to the page they asked for. The login's account page links to
Notes when it is enabled. The one door that is open to everyone is `/s/<token>`, the share links (below).

A note is a **title and a body** in one of four **formats** (Markdown, plain text, HTML, wiki -- below),
in at most one **notebook**, and in at most one **folder** of it. Notes can be **pinned** (they sort
first), **searched** (Postgres full text over title and body, language-neutral, plus a title containing the
words as typed), **linked to each other** (`[[Title]]`), **shared by a public read-only link**, and moved
to the **trash**, where they stay until the daily `hearth-notes-purge.timer` drops those older than
`features.notes.trash_days` (30), or until "Delete for good" / "Empty the trash". Every save that changes
the title, the body or the format keeps the earlier **version**. Every note can be read as plain text, and
**Export** hands over every note (trash included) as one JSON file. The first line of the body stands in
for a missing title (without its `#` or `=` marks, if it is a heading).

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
    versions_kept: 20               # earlier versions kept per note
```

## Finding your way: the pane

Every page of the app but the public share page carries **the pane** on the left: a search box on top,
then the notebooks as tabs (**All**, **Pinned**, each notebook with its count), the folders of the open
notebook as a small tree, then the notes of what is open -- pinned first, then the last edited, each with
its first words, its stamp, and its notebook (in All), folder or format when they are worth saying. The
note on the page is marked in that list. **Opening a note never loses the list**: the note shows on the
right, the list stays, and the next note is one click away. The pane's foot has the Trash (with its count)
and Export.

The list's **context** -- which notebook, folder, search or Pinned was open -- travels in the query string
(`?notebook=Work`, `&folder=Taxes/2025`, `?pinned=1`, `?q=words`; `?notebook=` empty says All), so a note
opened from a list keeps that list beside it, and so do its Edit, Cancel and Back links. A note opened
without one (from the search app, a bookmark) shows its own notebook.

**On a phone** (under 860px) the list page *is* the pane, full width; a note's page shows the note with two
buttons on top: **Notebooks** opens the pane as a drawer over the note (a tap beside it, or Esc, closes
it), **Notes** goes back to the list it came from. No script is needed for either.

**Keys**, anywhere but in a text field: `Esc` back to the list (closes the drawer first; the editor keeps
its text), `j` / `k` the next / previous note of the list, `/` the search box, `n` a new note (in the open
notebook and folder), `e` edit the open note.

## Formats

Every note has a `format`, chosen in the editor (the select next to the notebook and folder) and kept by
the import: **markdown** (the default, and what every note made before the formats existed is), **text**, **html** and
**wiki**. The body is stored as typed, whatever the format; the page shows it rendered, the editor, the
plain-text view, the export and the API carry the source untouched. In the pane a note that is not Markdown
says its format after the stamp.

- **markdown** -- Hearth's own renderer (`Hearth::Markdown`, next section). Nothing of the source reaches
  the page as markup.
- **text** -- shown as typed in a `<pre>`, escaped, line breaks kept; bare `http(s)://` URLs become links.
- **html** -- the tags you wrote, through **one gate**, `Hearth::Notes::Clean`: an allowlist on Mojo::DOM.
  Text and structure tags stay (`p`, headings, `b`/`i`/`em`/`strong`, lists, tables, `pre`/`code`, `a`,
  `img`, `blockquote`, `details`, `span`, `div`, ...); `script`, `style`, `iframe`, `object`, `embed`,
  `form` and its controls, `svg`, `math`, `meta`, `link`, `base` and the like go **with everything inside
  them**; an unknown tag is stripped and its text kept; comments and processing instructions go. An
  attribute stays only when its tag may have that one and its value passes: `href` must be `http:`,
  `https:`, `mailto:`, a `#fragment` or a `/path` on this site (control characters and spaces are ignored
  for the test, so `java\tscript:` is read as what it is); an image `src` must be `http(s):`; no `style`,
  no `id`, no `on*` handler, no `data:` URL, no `class` but the code language and the note-link ones. A web
  link gets `rel="noopener noreferrer"`, an image `loading="lazy"`; a checkbox stays as a task box that
  cannot be changed. `t/60-notes-render.t` holds the list of things that must never come through.
- **wiki** -- MediaWiki markup, the subset a note needs (`Hearth::Notes::Wikitext`): `== headings ==`
  (one to six `=`), paragraphs (single newlines join), `'''bold'''` / `''italic''`, `*` and `#` lists
  nested by repeating the marker, `;` / `:` definition lists and `:` indents, `----` rules, `[[links]]` to
  notes (`File:`/`Category:` links dropped), `[https://... text]` and bare URLs, `{| |}` tables (`|+`
  caption, `|-` rows, `!` header cells, `||` / `!!` on one line), leading-space preformatted lines, `<pre>`
  and `<nowiki>` verbatim; templates `{{...}}`, `<ref>`, signatures and magic words are dropped. HTML typed
  into a wiki note passes through the same gate as an html note.

The exporter of the old system sends the format (`contrib/homelab-export.pl notes`), and `hearth notes
import` keeps it (`md`, `txt`, `plain`, `htm`, `wikitext`, `mediawiki` are read as the four names).

## Links between notes

`[[Title]]` and `[[Title|shown as]]` in a **markdown** or **wiki** body link to the note with that title
(case ignored, spaces squeezed): the body's own notebook first, then the last edited one with that title,
among the account's live notes only. The link is drawn with a dashed underline (`a.wikilink`). A title no
note has is drawn muted and dotted (`a.wikilink--missing`) and leads to the editor with that title, in the
linking note's notebook and folder: **make this note**. On a public share page a `[[link]]` is plain text:
nothing of the owner's is reachable from outside. An html note has no `[[links]]`; `[[...]]` inside a code
span is code.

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
  `http://` and `https://` URLs in running text, `[[Title]]` links to notes (above)
- backslash escapes (`\*` is a star)

**Nothing of the source reaches the page as markup.** Every character is HTML-escaped as it is emitted:
`<script>`, `<img onerror=...>`, `<iframe>`, comments and any other HTML in a note show on the page as the
text that was typed, and entities (`&amp;`, `&lt;`) are shown as typed, never decoded. A link keeps its
`href` only when the URL is `http:`, `https:` or `mailto:` -- `javascript:`, `data:`, `vbscript:`,
relative paths and anything else are rendered as the literal `[text](url)` -- and images (`![alt](url)`)
are rendered as the text that was written. Tables are GitHub's pipe tables (a header row, a row of dashes with
colons for the alignment, then rows). Not supported, on purpose: raw HTML, reference-style links, footnotes.
`t/28-markdown.t` is the contract.

## Notebooks and folders

A notebook is a name on the note (`notes.notes.notebook`, NULL for none); there is no notebooks table. A
notebook exists while a note names it: the editor offers the names already in use (a datalist, free text
otherwise), the pane's tabs list **All**, **Pinned** and each notebook with its count, and
`?notebook=<name>` opens one (search works within it). From a notebook's page, **Rename** moves every
note of that name (the trash too) to the new name in one update, and **Remove notebook** takes them out of
any notebook (and out of their folders); the notes stay.

A **folder** is the same idea inside a notebook: a path on the note (`notes.notes.folder`, `Taxes/2025`;
NULL for the notebook's root), typed in the editor's Folder field (a datalist offers the notebook's
folders; slashes nest, doubled or outer slashes are dropped, 200 characters at most). A folder exists
while a note names it; a parent named only as part of a path shows in the tree all the same. The pane
draws the open notebook's folders as an indented tree under the tabs, with **All of <notebook>** on top;
opening a folder (`?notebook=<name>&folder=<path>`) lists the notes in it **and under it**. From a
folder's page, **Rename** moves every note in it and under it to the new path (`Taxes` -> `Tax` takes
`Taxes/2025` to `Tax/2025`), **Remove folder** puts them at the notebook's root. A folder needs a notebook:
a note without one has none, and the editor says so if you name a folder and no notebook. Export and the
JSON API carry `notebook` and `folder` (null when none); a `PUT` that does not mention one keeps the note's.

## Versions

A save that changes the title, the body or the format first copies what was there into `notes.versions`
(with the revision it had); the last `features.notes.versions_kept` (20) stay per note, older ones go. A
save that changes none of the three (the same text saved again) keeps nothing, nor does a save that is
refused as stale. The note's page says how many earlier versions it has and links **/n/<id>/versions**:
a table (saved when, revision, title, format, size), each with **Show**, which renders the old text in its
old format, and **Restore this version**: the version's title, body and format become the note's by an
ordinary save, so what was current is kept as a version in its turn and nothing is lost by restoring. The
versions go with the note when it is deleted for good, and with the account when it is deprovisioned.

## Sharing by link

**Share by link** on a note's page makes a public, read-only link, `https://notes.<base_domain>/s/<token>`
(24 random URL-safe characters), that expires after 1, 7 or 30 days, or never ("until I stop sharing").
Anyone with the link reads the **current** text of the note, rendered in its format, with its title and a
last-updated stamp -- nothing about the owner. Edits show up on the link; **Stop sharing** (or `hearth notes unshare`)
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
GET  /                  the list (?q=words searches, ?notebook=<name>[&folder=<path>], ?pinned=1); every page below carries the pane
GET  /new   POST /new   a new note (title, notebook, folder, format, body) -> /n/<id>; ?notebook=, ?folder=, ?title= prefill
GET  /n/<id>            the note, rendered in its format; the share link and its expiry if it has one
GET  /n/<id>/edit       the editor; POST /n/<id> saves title, notebook, folder, format, body and revision
                        (409 and both texts when the revision is older than the saved one)
GET  /n/<id>/versions   the earlier versions; GET /n/<id>/versions/<vid> one of them, rendered
POST /n/<id>/versions/<vid>/restore   the version's title, body and format become the note's (a save)
POST /n/<id>/pin        on=1|0;   POST /n/<id>/trash, /n/<id>/restore, /n/<id>/destroy (from the trash only)
POST /n/<id>/share      days=0|1|7|30 (0: never expires): a new link, replacing the old one
POST /n/<id>/unshare    the link stops working
GET  /n/<id>/text       the note as text/plain (the source)
POST /notebooks/rename  from=<name> to=<name> (to empty: the notes leave the notebook)
POST /folders/rename    notebook=<name> from=<path> to=<path> (to empty: the notes go to the notebook's root)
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
GET    /api/notes[?q=words][&notebook=name[&folder=path]][&pinned=1][&trash=1]
                                         {"notes":[{note_id,title,format,notebook,folder,preview,size,pinned,revision,created_at,updated_at}]}
                                         (the stamps ISO 8601 UTC, 2026-12-20T10:00:00Z -- here, on a note, a version's saved_at and in the export)
POST   /api/notes                        {"title":"...","body":"...","format":"markdown","notebook":"Work","folder":"Taxes","pinned":false} -> 201 and the note
GET    /api/notes/<id>                   the note with its body (the source)
PUT    /api/notes/<id>                   {"title","body","revision"[,"format","notebook","folder","pinned"]}; 409 {"error":"stale revision","current":{...}}
                                         (no "notebook", "folder" or "format" in the body: the note keeps its; "": none)
DELETE /api/notes/<id>                   to the trash
POST   /api/notes/<id>/restore
GET    /api/notes/<id>/versions          {"versions":[{version_id,revision,title,format,size,saved_at}]} (newest first, no bodies)
GET    /api/notebooks                    {"notebooks":[{"name":"Work","notes":3,"folders":["Taxes","Taxes/2025"]}]}
```

## The verbs

```
hearth notes status | url                  is the daemon answering (version, database), where it is served
hearth notes accounts [--json]             who has notes: how many, how many in the trash, how many notebooks, the last change -- never the content
hearth notes export <email> --to <dir>     every note as a file named by its format (.md .txt .html .wiki; a folder per notebook, the note's folders under it, trash/ for the trashed), notes.json, and notes.jsonl in the shape `hearth notes import` takes
hearth notes purge                         drop what has sat in the trash longer than trash_days (what the timer runs)
hearth notes shares [<email>] [--json]     the share links: token, whose, which note, created, expires, live|expired|trashed -- never the content
hearth notes unshare <token>               the link stops working now
hearth notes import <email> [--replace] < notes.jsonl   notes from another system, one JSON object per line, stamps, format and folder kept (below)
```

## Importing

`sudo hearth notes import <email> [--replace] [--dry-run] < notes.jsonl` takes the notes another system
kept: one JSON object per line on standard input.

```
{"title":"Shopping","body":"milk\nbutter\n","format":"text","notebook":"Home","folder":"Lists/2025","pinned":false,
 "created_at":"2025-01-02T03:04:05Z","updated_at":"2025-01-03T10:00:00Z"}
```

Everything is optional but one of `title` and `body`. The stamps are kept when given (`updated_at`
defaults to `created_at`, both to now; any form Postgres reads, `2025-01-02 03:04:05+00` too -- the app's
own notes take the schema's `now()`); `format` is one of `markdown` (the default), `text`, `html`, `wiki`
(or `md`, `txt`, `plain`, `htm`, `wikitext`, `mediawiki`); `notebook` missing or null is none; `folder` is
a path inside the notebook (`Parent/Child`, cleaned as the editor cleans it) and needs a notebook; a
missing title stays empty, and the first line of the body stands in for it on the page as for any note.
The app's limits hold (title 200 characters, notebook 100, folder 200, body `features.notes.max_note_kb`).

Without `--replace`, a note with the same title and body already there (the trash included) is left
alone, so the import can be run again. **With `--replace`**, a line whose title names a live note in the
line's notebook (the oldest, if several) **overwrites it**: title, body, format, folder, pinned and the
stamps become the line's, the revision moves on, and a version is kept when the title, body or format
changed -- the way to give notes imported before Hearth had formats and folders what the old system's
export carries (the exporter sends both). A line that matches no title is created as without the switch.
Each line is reported by its number and never by its content -- `line 2: created #41 (html, in a folder of
a notebook, pinned, dated 2025-01-02 03:04)`, `line 5: replaced #7 (text, in a notebook, dated now, now
revision 3)`; a faulty line goes to stderr and is skipped, and the summary is followed by exit 1 if any
was. Writing the exporter for the old system is that system's job; this is the format it writes
(`contrib/homelab-export.pl notes --email <email>` writes it, the folder path from the old folders table).

## Where the notes are

Schema `notes` on the suite's database (`schema/notes/*.sql`, applied by `hearth enable notes` before the
daemon starts and on every `hearth apply`): `notes.notes` (title, body, format, notebook, folder, pinned,
revision, the trash stamp, the search vector), `notes.versions` (the earlier title/format/body of a note,
with the revision it had) and `notes.shares` (token, note, expiry), all owned by the account
(`ON DELETE CASCADE` from `identity.accounts`, so `hearth account deprovision` takes the notes, their
versions and the links with it, and `hearth account check-schema` proves it). The nightly backup's database
dump has them. A second node running `notes` against the same database serves the same notes.
`hearth forget notes` leaves them in the database (`hearth forget db --data` is what drops the database).

## Not yet

Sharing with a named account (a share link is the only sharing), attachments, and Markdown beyond the subset
above. The old `homelab-notes` data is `copy-at-cutover`; its notes re-import with `--replace` to get their
formats and folders.

## Metrics it exposes
The **`hearth`** job (`docs/metrics-exposed.md`): the daemon answers `/metrics` -- requests by method and status
class, a latency histogram, requests in flight, `hearth_build_info` with the hearthd it runs -- and nginx serves it
to `fleet.metrics` alone as `/_hearth/metrics/notes/` on the node's default server (by address, any Host), no login.
