# drive -- files, one folder per account

`hearth enable drive` (needs `identity`, `login` and `web` enabled) gives every account a folder at
`drive.<base_domain>`, with two doors to the same files, and a third for people without an account:

- **The page** -- `https://drive.<base_domain>/`, behind the login: a file manager in the browser
  (below): browse, search, upload (several files at once, or dropped on the page), download, folders,
  rename, move, delete (to a trash), several at once (ticked: trash, move, share, download as one zip),
  share by link or with another account (they see it under *Shared with me*, read-only). A small
  Mojolicious daemon of Hearth's own (`hearth-drive.service`, user `hearth-drive`, `127.0.0.1:8083`).
- **WebDAV** -- the `webdav` feature (`docs/webdav.md`): Hearth's own daemon at `https://webdav.<base_domain>/`
  over the same rows and blobs, with **email + password the HTTP way** or a personal API token as the password:
  Windows Explorer ("Map network drive"), macOS Finder ("Connect to Server"), GNOME Files and Dolphin (`davs://`),
  Android and iOS file managers mount it; a DELETE there goes to the trash, locks are shared by the pool. With the
  feature on the node, `https://drive.<base_domain>/dav/` is proxied to the same daemon, so what was mounted before
  keeps working; without it `/dav/` answers `503 WebDAV is served by the webdav feature: sudo hearth enable webdav`.
  nginx's `dav` module served names on the disk and there are none any more (below). The page's "Sync to a device"
  shows the address, or says the feature is not on.
- **A link** -- `https://drive.<base_domain>/s/<token>`: a file or a folder its owner shared, read-only,
  for anyone who has the link (below).

The folder is `<root>/<account id>/` (`/srv/hearth/drive/42/`) -- the id, never the address: it is
stable and safe in a path. **What is in it is bytes under ids**: the names and the tree are rows in the realm's
database, the files' bytes blobs under `blobs/` ("The layout on disk", below). The daemons (`hearth-drive`, and the
webdav feature's `hearth-webdav`) run as `hearth-drive` in group `www-data` and own everything under the root;
nginx (`www-data`) reads the blobs to serve downloads and writes nothing: the root is `2750`, the directories
`2750`, the blobs `0640`, `tmp/` and `lost/` the daemon's alone (`0700`).

```
features:
  drive:
    enabled: true
    listen: http://127.0.0.1:8083   # where the page's daemon listens (loopback; nginx proxies to it)
    root: /srv/hearth/drive          # where the blobs live
    max_file_mb: 2048                # the biggest single upload, either door (nginx's client_max_body_size)
    max_zip_mb: 2048                 # the most a Download of several items (one zip, streamed) may add up to
    max_copy_mb: 2048                # the most one Copy may add up to (it is done while the request waits)
    max_copy_items: 10000            # and how many files and folders it may make
    page_rows: 200                   # the rows of a folder on one page ("Large folders")
    quota: 100G                      # everyone's folder limit: 10G, 500M, 100G (the default), 1T, 0 = unlimited
    trash_days: 30                   # what the page deleted is dropped from the trash after this many days
    upload_part_mb: 32               # a part of an upload in parts (the API's drive-upload-start; "Large files")
    storage: auto                    # local | shared | auto: is the root on storage other nodes share ("Several drive nodes")
    encrypt: false                   # true: files are written encrypted at rest ("Encryption at rest"); recommended for a new realm
```

## The page

The page is laid out like a desktop file manager, on the realm's shared look (`docs/theme.md`: the top
bar with the app launcher and the account menu, dark, nothing fetched from outside the realm), and it
fills the window:

- **Down the left, the folders** as a tree: *My Drive* and its folders, an arrow before every folder
  that has folders of its own. The tree comes open along the path to the folder being looked at; an
  arrow fetches that folder's sub-folders when it is first clicked (`GET /api/tree?id=<folder id>` -- `?dir=<path>` as well -- a small
  JSON answer: `{ "dir": "Work", "folders": [ { "id": 41, "name": "Reports", "rel": "Work/Reports", "children": true } ] }`)
  and then shows and hides them. Without scripts the arrows are plain links to the folder and the whole
  tree is drawn instead (the first 500 folders). Under the tree: **Shared with me** (what others shared
  with this account, with how many), **Sharing** (what this account shares, with whom and by link),
  **Sync to a device**, **Trash** (with how many items are in it) and **Storage** -- a bar and "1.2 GB
  of 10 GB used" (just "1.2 GB used" when there is no quota).
- **On the right, the folder**: a search box at the top, the breadcrumbs (*Home / Work / Reports*), the
  folder's name as the heading, **Upload** and **New folder**, then the table of what is in it --
  sub-folders first, then files, each alphabetical regardless of case -- with the columns **Name**
  (a folder opens, a file downloads), **Size**, **Shared**, **Uploaded** (the file's time), **Type** (a
  word from the name: Folder, Image, Video, Audio, PDF, Document, Spreadsheet, Presentation, Text,
  Archive, Code, or File), a checkbox per row (below), and a menu per row (Download, *Open in a new tab*
  for images, PDFs and text, Rename, Move to a folder, Move to trash). The heading carries the folder's
  count (*Uploads 30,371 items*) and a folder bigger than a page is shown a page at a time ("Large folders").
- **Shared** says *no*, or who the item is shared with, comma-separated: each person's address, then
  the public links as a count -- *bob@example.com, shop@example.com, 2 links*. Click it and the row's
  panel opens (one panel for the whole page, moved into the row you click and filled then, so a row
  stays small; without scripts the link is a page, `GET /share?id=<item id>` (`?path=` as well), with the same panel and the
  item's Rename, Move and Trash under it, and with `Accept: application/json` it answers the panel's
  `{ ok, people, links, summary }`) with two parts. **People**: each address with **Remove**, and a box to type the next
  address and **Share** (the account's own address or one of its aliases; "No account with that
  address" otherwise, and nothing more). **Links**: each to copy or **Revoke**, with **Add a link** (1,
  7, 30 days or no expiry). The page's script does all four without a page load (`POST /grant`,
  `POST /grants/revoke`, `POST /share` and `POST /shares/revoke` answer in JSON when asked with
  `Accept: application/json`: `{ ok, people, links, summary, notice }` -- the item's people and links
  and the column's new text; `ok` is false when nothing changed, and the notice says why). Without
  scripts the same forms work and come back to the folder (`back=<folder>`).
- **Search** (`GET /search?q=`) finds files and folders whose name contains the words, anywhere in the
  account's folder (case-insensitive), folders first, each with where it is (*in Work/Reports*). The walk
  stops at 200 results, breadth first, so the shallow ones come first and a big drive stays quick.
- **Uploads**: the file picker sends at once (a progress bar while it goes); files dropped on the page
  go into the folder being looked at, files dropped on a folder in the tree go into that one. Without
  scripts the picker and its Upload button are a plain form. The notice afterwards ("3 files uploaded.
  Skipped: ...") is the same either way.
- **Folders** can be dropped too (or picked with **Upload folder**, next to Upload, in a browser that
  has a folder picker): the page walks the folder, makes the same folders in the drive (empty ones
  too) and uploads every file into its place -- in requests of at most `max_file_mb` each, one
  progress bar for the lot, and one notice at the end ("212 files uploaded. 9 folders created.").
  Hidden files and folders (a name starting with a dot) and files over `max_file_mb` are left out and
  counted in the notice. On the wire this is `POST /upload` with `tree=1`: every file's name carries
  its path inside the drop (`Trip/Day 1/a.jpg`), `folder=<path>` names a folder to make on its own, and
  a part of a path that will not do (`..`, a dot-name, a file standing where the folder would go) skips
  what is under it and is named once in `skipped`.
- **On a phone** the tree is behind a **Folders** button (no script needed: it is a checkbox), the
  Uploaded and Type columns go, the row menus and share panels open in place, and everything to tap is
  40 px tall.

Names are characters in the rows and text on the page, never part of its addresses ("Addresses", below): a *Café*
folder reads as such and opens at `/f/<its id>`; a path someone typed or bookmarked (`/f/Caf%C3%A9`) is decoded and
resolved to the row. The page's HTML is served to signed-in accounts only; `GET /api/tree` gives a stranger a 401 rather
than a redirect.

## Addresses

**Every address the page makes names an item by its id, never by its name.** A row of `drive.items` has an id from the
moment it is made, and nothing changes it: not a rename, not a move, not a trip through the trash and back. So:

- a file downloads at **`/d/<id>`** (the quick view's bytes are `/d/<id>?inline=1`), a folder opens at **`/f/<id>`** --
  the listing's rows, the breadcrumbs, the folder tree, the pager, the row menu, the *Sharing* page and the search
  results all link that way, and the search page (`docs/search.md`) does the same for its file hits;
- the forms post **`id=`** (one or several: the selection bar's checkboxes carry the rows' ids; `/rename`, `/move`,
  `/delete`, `/zip`, `/share`, `/grant`, the share panel's `/share?id=`, `/api/list?id=`, `/api/item?id=`,
  `/api/tree?id=`, and `id` in place of `dir` on `/upload` and `/mkdir`);
- a link's address stays **`/s/<token>`** (the token is the whole credential; nothing changes for links already
  made), and what is under a shared folder is **`/s/<token>/<id>`** -- a visitor's listing links every file and
  sub-folder by id; a folder shared with a person is `/shared/<grant_id>` and `/shared/<grant_id>/<id>` likewise.
  **An id is confined to the share:** it is served only when the row is the owner's, live, and its parent chain leads
  to the shared folder -- an id outside the shared subtree, a trashed row, another account's or a stranger's number
  all answer the same 404 ("This link is not here", "This is not shared with you"), exactly as a path outside did.

Why: a name may hold any character (a curly apostrophe, `%`, a fullwidth slash, spaces, anything Unicode), and every
one of them has to be encoded to survive a URL and decoded again on the way back -- a wide character in a response
header once answered 502 to a share link. An id is a number. The name goes where it belongs: on the page as text, and
in `Content-Disposition` (an ASCII `filename=` beside the real name in `filename*=`) when the file is sent. The bonus:
**a rename or a move changes no address.** A link to a folder keeps working after the folder is renamed, and so does
the address of every file under it; a bookmark of `/d/<id>` follows the file into another folder.

**The path forms keep answering**, so nothing bookmarked or scripted breaks: `/d/Work/Reports/q3.pdf`, `/f/Work`,
`/d/<path>?inline=1`, `?path=`, `/s/<token>/Sub/a.jpg`, `/shared/<grant_id>/Sub/a.jpg`, `/i/<id>` (the older spelling of
a download by id, which the API's drive-download relays to) -- resolved by the row walk as before, with the same 400 for
a path that will not do and 404 for one that leads nowhere. A bare number in an address is tried as an id first (the
account's own live item; inside a share, a row under the shared folder) and as a name when it is none, so a file called
`2026` at the top still downloads at `/d/2026` unless the account also owns the item of that id -- then the page's own
address, the id, wins. New pages never emit a path form.

## Large folders

A folder is shown **a page at a time**: `features.drive.page_rows` rows (default 200; a whole number of 1 or
more, which `hearth doctor` checks). Under the old one-page-for-everything layout a folder of 30,000 files was a
page of tens of megabytes and its scripts -- the selection bar, the quick view -- ran seconds late or never, so
a click downloaded a file instead of selecting it. Now a page of 200 rows with shares is about 250 KB (it was
over 800 KB, and grew with the folder) and the scripts are there at once.

- **The pager**, above and below the table: *1-200 of 30,371*, **Previous** and **Next** as plain links
  (`?from=<offset>`, 0-based, folders first as always), and **Show all** (`?show=all`) when the folder has at
  most 2,000 entries (*Show pages* gets back). `from` past the end is the last page, nonsense is the first.
  A folder that fits has no pager. It works without scripts. The same goes for a folder shared by link or with
  a person.
- **The quick view steps through the whole folder**, not the 200 on the page: the first time the overlay opens,
  the page fetches `GET /api/list?id=<folder id>&viewable=1` (`?path=<folder>` as well) -- `{ total, truncated, items: [ { id, name, rel, kind,
  size, is_dir, modified } ] }`, in listing order, `kind` one of `image video pdf text` (or null for a file it
  cannot show, `folder` for a folder; `viewable=1` leaves both out: it is the quick view's own filter -- without it
  the list is the whole folder, folders first, what the API's drive-list and hearth-cli's `drive ls` show), at most
  20,000 items (`truncated: true` beyond, and the position
  reads *3 of 20,000+*) -- and Previous/Next, the arrow keys and swipes go through that list (*3 of 6,934*). The
  row underneath follows only when the file is on the current page; a reload (`#view=<name>`) reopens a file on
  another page from the list; every item's bytes are at `/d/<id>`. A list that does not come (an error) leaves the page's own rows to step through. A
  shared folder answers the same on `?list=1` (`rel` inside the share, the bytes at `/s/<token>/<id>`).
- **Select all** is the box in the table's head, and it cycles on a click: *nothing* -> the line through it,
  **every row on this page** -> the check mark, **all 30,371 in this folder** -> nothing. Each state says in its
  hover title (and `aria-label`) what it is and what the next click does (*Selected: the 200 on this page --
  click for all 30,371 in this folder*), and the bar repeats it in words (*200 on this page selected*, *All
  30,371 in this folder selected*). Ticking or clearing one box drops back from the whole folder to the page. In
  the whole-folder state the bar's form carries `all=1&folder=<folder>`, and **Trash**, **Move**, **Download** and
  **Share** (`/delete`, `/move`, `/zip`, `/grant`) act on every entry of that folder, server-side, whatever page
  was ticked (the posted `path`s are then ignored; a Download over `max_zip_mb` is refused with the usual word,
  and the answers carry a `count` instead of every path). A folder that fits on its page has no third state: the
  box is a plain select-all. Without scripts there is no head box (a plain form cannot tick the rows), and the bar
  of a paged folder offers *Download all* and *Trash all* as plain submit buttons.
- **Light rows**: a row's Shared column and its menu are one link each; the one popup of each kind that the page
  has is moved into the row you click and filled then.

## Large files

The page and WebDAV take a file of any size up to `features.drive.max_file_mb` in one request (the drive site allows
bodies of that size); the API's site takes 64 MB in one request, so a phone or a script sends a bigger file **in parts**
(`docs/api.md`, "Drive": `drive-upload-start`, `drive-upload-part`, `drive-upload-finish`, `drive-upload-cancel`,
`drive-upload-status`; hearth-cli's `drive put` does it by itself for a file over 60 MB, and `drive put --resume <upload_id>
<file>` goes on with one that stopped). The daemon's routes behind them: `GET /uploads/<upload_id>` says where an upload
stands (the manifest's name, size, part size, parts and sha256, with `received` and `missing`); `POST /uploads` with
the folder (`dir` or `id`), the file's `name`, its `size` and, when the client knows it, its `sha256` answers 201 with an
`upload_id`, the `part_size` (`features.drive.upload_part_mb`, 32 by default) and how many `parts`; `PUT
/uploads/<upload_id>/<n>` takes the raw bytes of part n -- `part_size` bytes for every part but the last, in any order, a
part sent twice being the same part -- and answers which parts are there and which are missing; `POST
/uploads/<upload_id>/finish` puts the parts together into the file through the same path one upload takes (a row made by
`new_file` with replace, the bytes committed from `tmp/`, the facts read into the index), checking the size and the
SHA-256 on the way (409 names the missing parts, or says the bytes do not match; the upload stays for another try); `DELETE
/uploads/<upload_id>` drops the parts. The parts live in the account's folder under `tmp/uploads/<upload_id>/`
(`manifest.json` and `<n>.part`, the daemon's alone, 0700/0600) for a day: an upload nobody finished by then is dropped by
the daemon's hourly sweep and by `hearth drive purge`. The quota and `max_file_mb` are checked at the start and again at
the finish. The finished file's row carries its `sha256`.

**A name already there.** An upload -- `POST /upload`, `POST /uploads` and its finish -- takes `on_conflict`: `replace`
(the default: the file of that name takes the new bytes and keeps its row and id), `rename` (`Store::free_name`, the
numbering a copy uses: `a (2).jpg`, `(3)` ...) or `fail` (409, nothing written; for `POST /upload` every file is checked
before any is written). The answer's items carry `renamed` and `requested_name`. For an upload in parts the choice is
made at the finish (its `on_conflict`, else the one start was given and the manifest keeps, else replace); `fail` there
keeps the parts for a finish with another choice.

## Finding by name (for the search page)

`GET /api/find?q=<words>[&limit=N][&since=<epoch>][&until=<epoch>]` for the signed-in account (the session
cookie, or `Authorization: Bearer <session id>` as on every `/api` route, or the OAuth access token of the search
daemon (client `hearth-search`, minted for the person's session, two minutes; no other client's token and no other
route accepts it)); a stranger gets a 401. It answers from the rows at once -- the index's haystack holds every
path from the first row on, so nothing has to be swept first -- `{ total, more, truncated, indexed, indexed_at,
hits: [ { id, parent_id, name, rel, is_dir, size, mtime, kind, taken, facts } ] }`: every word must appear (any
case) in the path, folders are hits too, dot names (what a synced device hid) and the trash are left out, newest
first, `limit` hits (default 20, at most 200), `since`/`until` bound the modification time; no words and no
filter answer nothing. The search page's Files source (`docs/search.md`) asks here as the person, because this
daemon owns the rows and the blobs; nothing of a name is on the disk to walk. The filters on what the files say
about themselves are under "Metadata and the index".

## Metadata and the index

The drive keeps its own index of what each account has, and reads what the files say about themselves: a photo's
camera and the day it was taken, a video's length, a PDF's title and author, a zip's contents, the people and the
tags a photo manager wrote into a picture. They are shown on the page, and a search matches them ("turkey" finds
the photo that is keyworded *turkey*, whatever it is called).

**Where it lives.** Schema `drive` (`005_index`, and `007_items_tree` for the tree itself): `drive.items` (one row
per file and folder -- the tree, "The layout on disk" -- with the best "when it was made" `content_created_at`, the
mime type and the extractor version it was read with),
`drive.metadata_keys` (the catalogue: label, value kind text/num/at, `sensitive`), `drive.metadata` (one row per
file and key, exactly one of `value_text`, `value_num`, `value_at`), `drive.people` and `drive.photo_faces` (who is
in an account's photos, one row per name whatever its capitals, and where), `drive.tags` (the tag tree, one row
per file and path: `Places|USA|Utah|Moab`) and `drive.sweeps` (the last sweep per account). Everything carries
`account_id` and cascades from `identity.accounts`, so deprovisioning takes the lot (`hearth account
check-schema` proves it). The search matches words against a lower-cased line kept with each row (`haystack`): the
path, then the words of the text facts (keywords, description, camera, lens, a document's title, author and
subject, artist, album, a zip's members), the tag paths level by level, the people.

**What is read** (`Hearth::Drive::Extract`, pure Perl: Image::ExifTool and Archive::Zip from the stock packages
`libimage-exiftool-perl` and `libarchive-zip-perl`, installed with the feature; no media toolchain): width and
height, duration, bitrate; camera make, model, lens, taken, ISO, aperture, exposure, focal length, keywords,
description; **GPS latitude, longitude and altitude (sensitive)**; a video's codec and frame rate; a song's
artist, album, title and year; a document's title, author, subject, keywords, pages, words, producer; a zip's
member count and list. Faces come from the three standards (MWG regions, Microsoft People Tags, IPTC
PersonInImage), the tag tree from `HierarchicalSubject`. A date without an offset is the camera's wall clock and
is kept as such. The reading is by extension (a name the table does not know, and plain text, are indexed by name
only) and defensive: a ten-second alarm, a size ceiling, a cap on every value, no shell, and a file that will not
parse is a file without metadata, never an error. `EXTRACTOR_VERSION` is bumped when the tag map changes; the next
sweep then reads again only what is below it.

**Sensitive means the owner's.** A photo's place is shown to its owner in the details pane ("Place: lat, lon", marked
*only you see this*), is never part of what a search matches or returns, and never reaches Ask mode: the hit lines
the AI is given are built from the non-sensitive facts only, and the catalogue's flag is checked again there.

**The sweep.** `hearth drive index [--account <email>] [--full] [--status] [--json]`, run nightly by
`hearth-drive-index.timer` (03:30, a random delay up to 45 minutes, low priority). There is nothing to walk -- the
rows are the truth about what exists, and nothing under `blobs/` has a name -- so the sweep is the extractor: every
live file row read with an older extractor version, or never, is read from its blob (`--full`: every file again),
in batches of 200 per transaction, *as the folder's owner* (the verb connects to the database as root, then forks a
child that becomes `hearth-drive` with a connection of its own, made before it drops privileges: on shared storage
only the owner reads the blobs), and the sweep is recorded. One sweeper per account across the pool (a database
advisory lock). The journal gets counts only: `ann@x: 31,204 files and folders in the rows, 15 read` -- never the
name of a file. `--status` lists, per account, files, how many are read, how many wait, and the last sweep. The
first run over a big photo folder takes a while (about a minute per thousand pictures on NFS); it is incremental
from then on. A node with a drive `vip` sweeps only while it holds it. A folder still in the old tree layout has
no rows and is counted, not read, until `hearth drive convert`.

**Between sweeps.** An upload (the page, a dropped folder, a WebDAV PUT) is a new row whose bytes the extractor
reads at once, inline, so a new photo shows its facts the moment it is there; a rename, a move and the trash are
row updates and the facts stay with the row; the quick view and the details pane read a file on demand when the
index has not. A replaced file (a new upload onto the name, a PUT) drops its extractor version and is read again
at the next sweep -- `hearth drive index --account <email>` does it now.

**The page.** *Details* in a row's menu (and the *Details* button or `i` in the quick view) opens a panel on the
right with the file's name, size, type, modified time and its facts (camera, taken, dimensions, ISO, aperture,
lens, keywords, place for the owner, people, tags, a document's author and pages ...). The quick view's top bar
says "taken 2026-08-03 · Camera" for a photo. The same, as JSON: `GET /api/item?id=<id>` (or `path=<rel>`) ->
`{ id, parent_id, path, name, is_dir, kind, size, mtime, modified, created, mime, indexed, taken, bar, rows: [ {
label, text, sensitive } ], people, tags }` (the signed-in account's own files; a stranger gets 401).

**Search.** `GET /api/find` takes, besides `q`, `limit`, `since` and `until` (the file's modified time): `kind=image|video|audio|pdf|doc|archive`,
`taken_from` and `taken_to` (epochs: the photo's own date, else the file's modified time), `camera=<words>` (make
or model), `person=<name>` and `tag=<a tag, or one level of a path>`. The rows answer (instant on 30,000 files;
`indexed: true`, `indexed_at` the last sweep, and per hit `kind`, `taken`, `taken_epoch`, `facts`); words are
matched against the haystack above, so they also find what a file says once the extractor has reached it, and a
camera, person or tag filter finds nothing before that. The search page (`docs/search.md`) passes all of these.

**The doctor** notes an account whose files the extractor has never read and a sweep that is more than three days
old, and reports a sweep that failed as a problem (counts, never a name).

## Viewing

With the page's script, the list behaves like a desktop file manager and a file opens in a **quick
view**, an overlay over the dimmed page:

- **A click selects.** One click on a row (its name too) selects just that row; **Shift**+click selects the
  range from the last click (with Ctrl/Cmd also, adding it to what is selected); **Ctrl/Cmd**+click toggles
  one. The checkboxes and the bar over the table (Move, Share, Download, Trash) are the same selection:
  a click ticks the row's box, a ticked box shows in the row, and shift on a box extends from the last
  one. A folder shared with you, or by a link, has the same selecting (no boxes, so nothing to act on).
- **A double click opens** (a pager link is outside the table and is never taken for a row click). A folder is entered; a file the quick view knows opens in it; any other
  file downloads, as its link always did. Enter on a focused name does the same at once.
- **The quick view** shows an **image** fitted to the window, a **video** in a player with controls, a
  **PDF** in the browser's own viewer and **text** (`.txt`, `.md`, `.log`, `.csv`, `.json`, `.yml` ...)
  plain, the first 256 KB of it. On top: the file's name, its size, where it is in the folder
  (*3 of 12*), **Download** and **close**. **Left and right arrows** (the keys, the chevrons at the
  sides, or a swipe on a touch screen) go to the previous and next viewable file *of that list*, in list
  order, skipping folders and files it cannot show; the row underneath follows. **Escape**, the close
  button, a click on the dimmed area around the file, or a long swipe down closes it. The address carries
  `#view=<name>` while it is open, so a reload (or a pasted address) opens the same file; a browser that
  cannot show a picture or video (a `.heic` in most) says so and offers the download.
- **On a phone** (a touch screen) a tap opens at once -- there is no double click and no shift key -- and
  the checkboxes are how to select; the quick view is the whole screen and the arrows are swipes.
- **Without scripts** nothing changes: a name is a link that opens a folder or downloads a file, and the
  row's menu has *Open in a new tab* for the kinds below.

What it can show is one table in the code, by extension (`Hearth::Drive::App::viewable`):
`image` (jpg, jpeg, png, gif, webp, svg, bmp, ico, avif, heic, heif), `video` (mp4, m4v, webm, mov, ogv),
`pdf` and `text` (txt, text, md, markdown, log, nfo, rst, srt, vtt, csv, tsv, json, yaml, yml, ini, conf).
Each viewable row carries `data-view="<kind>"` and `data-name`. The bytes come from the download route
with **`?inline=1`**: `GET /d/<id>?inline=1` (and the same on a link's `/s/<token>/<id>` and a person's
`/shared/<grant_id>/<id>`; the path forms too) answers with `Content-Disposition: inline` and the kind's `Content-Type` (text is always
`text/plain; charset=utf-8`, never markup), and `X-Content-Type-Options: nosniff`; an image, video or text also carries
`Content-Security-Policy: sandbox; default-src 'none'; ...` so an SVG opened on its own address runs nothing. For
any other name `?inline=1` is ignored: a `.html` or `.zip` is always an attachment. The route answers
`Range` requests itself (`206`, `Accept-Ranges: bytes`), which is what lets a video start playing and seek
before it has all arrived; nginx passes the header through, there is nothing to set.

## Several at once

Every row of a folder (and of the search results) has a **checkbox**, with one in the table's head to tick
them all. Once something is ticked a bar appears above the table -- *3 selected · Move or copy · Share · Download ·
Trash · Clear* -- and acts on all of it:

- **Trash** moves each ticked file or folder to the trash, as the row's own *Move to trash* does
  (`POST /delete` with several `id`s -- `path`s as well). Each item goes on its own: one that is not there any more, or a
  path that will not do, is named in the notice (*2 items moved to the trash. Could not: nope (no such file
  or folder).*) and the rest go all the same.
- **Move** takes a folder -- typed, or picked from the list of the drive's folders the box offers; `/` is
  *My Drive* -- and moves every ticked item into it (`POST /move`: the `id`s and `to`), each by one
  row update, so an item is moved whole or not at all. A name already in that folder, a folder moved into
  itself, an item that is there already: named in the notice, the rest move. The row menu has the same
  *Move* for one item. A link or a grant names its row, so it follows the move, and so does every address by id.
- **Copy** sits beside Move in the same box (and in the row menu): every ticked item is copied into the folder
  typed (`POST /copy`), the folder it is in allowed -- see "Copy and move" below.
- **Share** takes an address and shares every ticked item with that person (`POST /grant` with several
  `id`s; each row's Shared column updates). The address is judged once, with the one answer a single
  share gives (*No account with that address*), and what was shared with them already counts as done, not
  as a failure. **A link is per item** -- its own address, expiry and count -- so the bar does not make
  links; each item's Shared column does.
- **Download** sends the ticked items as **one zip** (`POST /zip`), named after the folder and the day
  (`Reports-2026-12-12.zip`; `Drive-...` from the search results, where the entries carry their whole
  path). Folders go in whole, as the page shows them (dot entries and symlinks left out; an empty folder
  stays a folder). The zip is **streamed as it is made** -- nothing is written to disk and no file is read
  whole, so the daemon's memory stays flat whatever the size, and the browser is not told the size up
  front. Images, video, audio and archives are stored as they are (compressed already), the rest is
  deflated, names are UTF-8 and flagged so. One file alone is simply the file. A selection adding up to
  more than `features.drive.max_zip_mb` (2048, as uploads are capped) is refused with a word, and so is
  one whose item is not there any more: nothing is half sent.
- **Clear** unticks everything.

Without scripts the same works as a plain form: the bar is always there, every checkbox belongs to it
(`form="sel"`), each button posts to its own endpoint, and the notice comes back in the folder. With the
page's script the bar shows once something is ticked and announces the count (`aria-live="polite"`);
Trash, Move, Copy and Share then change the page in place (a copy into the folder on screen reloads it) (asked with `Accept: application/json`, the endpoints
answer `{ ok, done, failed: [ { path, why } ], notice, ids }` -- `ids` the rows that were done, `trashed` for the badge, and for Share
`items`, each row's people and links with its `id`), Download is left to the browser. Each checkbox is labelled by its
item (*Select plan.pdf*), the one in the head *Select everything here*.

## Copy and move

**Move** is a new parent: the row's `parent_id` (and `rel`) change, nothing else -- the same id, the same blob, the
same links and grants (`POST /move`, the API's `drive-move`). **Copy** makes new things: a new row per file and folder
and **a new blob per file** under a new uuid (`POST /copy`, the API's `drive-copy`, and WebDAV's `COPY`: all three are
`Hearth::Drive::Store::copy`, one implementation).

- **The folder**: `to` (a path; `/` or empty is *My Drive*) or `to_id` (its id; wins when both are given). A `to_id`
  that is not one of your live folders is a 404.
- **A name already there.** A copy never overwrites: when the name is taken in that folder -- always so in the
  item's own folder -- the copy takes the next free one, `chart-090 (2).png`, `chart-090 (3).png` ... (the rule the
  trash's Restore uses: the number goes before the last extension, `Reports (2)` for a folder; a name that ends in
  `(2)` already gets another, `a (2) (2).png`). A move refuses the item ("there is already something called a.jpg
  there") unless `on_conflict=rename`, which gives it the same numbering. The answer's `items` say `renamed: true`
  for each that took another name.
- **What a copy is.** The bytes are read and written again by the daemon (`hearth-drive`), streamed (no file is
  read whole): never a hard link or a reflink -- the blob store is not content-addressed or reference-counted, so two
  rows never share a blob. Where the drive encrypts (`features.drive.encrypt`, "Encryption at rest") the bytes are
  decrypted with the original's key and encrypted again under the copy's (a blob's key is derived from its own uuid);
  where it does not, an encrypted original is copied plain, as an upload would be stored. **A file keeps its
  modified time**; a folder the copy makes is modified now; `created` is now for all. **Nothing else comes along**:
  no links, no grants, no locks, no place in the trash; the metadata index reads a copied file's facts at once (a
  folder's files at the nightly sweep). A folder is copied **whole or not at all**: everything under it (dot names
  included, the trash not), and when anything fails half way what was made is destroyed again.
- **Weighed first.** Before anything is copied, what was asked for is summed (`subtree_size`: every live file under
  each item): over the account's quota is **507** (*the copy (2.3 MB) would take you over your quota of 1 GB: 1.2 MB
  left*), over `features.drive.max_copy_mb` (2048) or `max_copy_items` (10,000 files and folders) is **413** (*copy the
  folders inside it one at a time*); nothing is copied either way. The cap is there because a copy is done **while the
  request waits** (the API's relay gives it the long timeout, 600 s): there is no queued copy job in v1.
- **Each item on its own**, as Move: one that cannot be copied -- a folder into itself or under itself (409 alone),
  the top folder, gone meanwhile -- is in `failed` with why, the rest go. The answer (JSON) is `{ ok, done (the
  originals' paths), ids (the copies'), source_ids, count, failed, notice, items, to, to_id, files, bytes }`, each of
  `items` the copy's row as `drive-list` spells it (`id`, `parent_id`, `name`, `path`, `rel`, `kind`, `size`,
  `is_dir`, `modified`, `created`) with `renamed` and `source_id`. Move's answer gained `items` (the moved rows with
  `renamed`), `to` and `to_id`; its other keys are as they were.
- **WebDAV's COPY** keeps RFC 4918's rules (the Destination names the copy; `Overwrite: T` trashes what is there,
  `F` answers 412), and is weighed against the quota first too (507).

## Sharing by link

In the folder, an item's **Shared** column offers **Add a link**, with an expiry (1 day, 7 days, 30 days, or never). That
makes a link `https://drive.<base_domain>/s/<token>` -- 24 characters of randomness, the whole credential:
whoever has it needs no account. A file link streams the file (as a download, with its type and size); a
folder link shows a plain listing of the folder and what is under it, every file a download at
`/s/<token>/<id>` and every sub-folder a listing at the same kind of address ("Addresses", above), and nothing
outside the shared folder is reachable from it: an id is served only when its row hangs under the shared folder,
a path only when the walk from the shared folder by name finds it. **Sharing** (`/shares`) lists
the owner's links with the address to copy, when each expires, how often it was fetched, and a
**Revoke** for each (and, above them, the people the owner shares with -- below); the item's Shared
column counts the links (and revokes them too). An expired, revoked or unknown link, or one whose owner's
account is not active, is a plain 404 page ("This link is not here"). A shared file that is moved to the
trash is not served until it is restored. Renaming or moving it changes nothing: the link names the row, not
the name, and so does every address under a shared folder -- a folder link keeps working through any renaming
of what is in it.

The links are `drive.shares` (migration 002, owned by the account: `ON DELETE CASCADE`, so
`hearth account deprovision --purge` takes them with the account row -- nothing to do). On the site,
`/s/` is the one location without `auth_request`: nginx proxies it with the same headers as the rest
and **empties the identity headers** (`X-Hearth-Account`, `X-Hearth-Email`, `X-Hearth-Roles`,
`X-Remote-User`), so a visitor cannot forge one -- and the public handlers never look at them, nor at the
session, anyway. Public answers carry `X-Robots-Tag: noindex, nofollow`.

```
sudo hearth drive shares [<email>] [--json]    every link: whose, what path, made, expires, fetched, token
sudo hearth drive unshare <token>              take one back (it stops working at once)
```

## Sharing with people

In the folder, an item's **Shared** column has a box for an address and **Share**: the file or folder is
then shared, read-only, with the account that address belongs to -- its own address, or one of its
aliases that is not paused (an alias names its account; nothing else is looked at). The account must be
active and not the owner's own. Any other address gets one answer, *No account with that address*, so the
page never says whether an address exists, is an alias, or whose. What the owner typed is what the
column and the panel show, and the same account named by two of its addresses is two entries: the owner
is never told that two addresses are one person.

On the other side, **Shared with me** (`/shared`, under the folder tree, with a count) lists what others
shared with this account -- name, who shared it, kind, since when -- newest first. A folder opens at
`/shared/<grant_id>`, read-only (the listing, sub-folders, every file a download; no upload, rename or
delete into someone else's folder), with the owner named above it; a shared file is the download itself.
What is under it is addressed by id (`/shared/<grant_id>/<id>`; a path under it as well) and confined to the
shared folder exactly as a link's is: an id is served only when its row hangs under the shared folder, nothing
in the owner's trash, nothing outside. **Only the account it was shared with gets anything there**: the owner,
another account or a guessed grant id all get a 404 page ("This is not shared with you"); a stranger is sent to
sign in. A rename or a move by the owner changes nothing for the other side (the grant names the row, the
addresses the ids). What the owner has moved to the trash is not there any more -- the list says so instead of
linking it, and opening it is a 404 -- and is back once restored, like a link. An owner whose account is not
active shares nothing.

The grants are `drive.grants` (migration 004: the owner, the path, the kind, the account it is shared
with, the address the owner named, since when; **both account columns cascade**, so deprovisioning either
end takes the row). `hearth drive grants` lists them for the operator (the address as named; `--json`
also carries the account behind it); `hearth drive ungrant <id>` takes one back.

```
sudo hearth drive grants [<email>] [--json]    what is shared with whom: ACCOUNT PATH KIND WITH SINCE ID
sudo hearth drive ungrant <id>                 take one back (the other account sees it no more, at once)
```

## The trash

**Delete** on the page moves the file or folder to the trash: its row gets `deleted_at` and remembers the folder
it was in (`deleted_from`), and it leaves the listings (a trashed folder takes what is under it along). **Trash**
(`/trash`) shows what is in it, where it came from and when it was deleted, with **Restore** (back into the folder
it came from if that still exists, else the top folder; ` (2)` after the name when it is taken meanwhile -- the
notice says what it is called now), **Delete for good**, and **Empty the trash**. Two items of one name may sit in
the trash together: the page's forms and the API name the item by its `id`; a name the trash holds once still
works. What has sat there longer than `trash_days` (30) is dropped by `hearth-drive-purge.timer`, daily (`hearth
drive purge`, with `--dry-run` to see what would go): the rows and their blobs, as the folder's owner. What is in
the trash **still counts** towards the quota; it is hidden from the page's listings, from its paths (`/f/.Trash`
is refused) and from the search. A WebDAV `DELETE` (`docs/webdav.md`) goes to the same trash.

## Quotas

`features.drive.quota` is everyone's limit (100 GB, `100G`, unless set -- the same default as a mailbox's; a terabyte before, see below); `hearth drive quota <email> <size>` sets one account's
(`10G`, `500M`, `1T`, `0` for unlimited -- K M G T P E, a B after is fine; `default` goes back to the common one), stored in `drive.quotas`
(schema `drive`, migration 001, owned by the account). It holds for **both doors**: the page refuses
an upload that would take the folder over (and says so; the others in the same batch still go), and the
webdav daemon refuses a `PUT` that would not fit with **507 Insufficient Storage** before its bytes are kept
(`docs/webdav.md`). Replacing a file counts its old size first. The page shows "Using 1.2 GB of 10 GB".

**The default was a terabyte; it is 100 GB now, and nothing shrank.** Schema migration drive 009 (once per realm, the
first drive node's `hearth apply` after the upgrade) writes the old terabyte as the own limit of every account that
exists then and has none, when the realm's recorded default (`drive.settings` `default_quota_mb`) is still the old
`1048576` MB -- the same rule as the mailbox's (`docs/mail.md`, "Quotas"). Accounts made after it get 100 GB.
`sudo hearth drive quota <email> default` moves one of the old accounts to the new default; `features.drive.quota: 1T`
keeps a terabyte for everyone.

```
sudo hearth drive quota ann@example.com          ann@example.com: limit 10 GB (the default), used 1.2 GB in 312 files
sudo hearth drive quota ann@example.com 50G      raise one account
sudo hearth drive quota ann@example.com default  back to the common limit
```

**From the admin page.** `login.<base_domain>/admin` shows every account's drive use and limit beside the mailbox's,
with an edit per row (a size, `0`, or `default`; `docs/login.md`, "Limits"). The login runs on nodes without the drive and
writes `drive.quotas` straight in the realm's database; the daemon reads the table on every request, so the new limit
holds at once. For the page to know the default, every drive node records its effective `features.drive.quota` in
`drive.settings` (`default_quota_mb`) at each `hearth apply` (migration 006); the use it shows is the rows' sum below.

## What a folder uses

What each folder holds is **the sum of its file rows**, the trash included (`Hearth::Drive::Store::usage`;
`Hearth::Quotas::usage_source` for the login nodes and the API), read wherever the use is shown -- the page's
Storage bar, `hearth drive accounts|quota`, the doctor, the admin page, `GET /api/v1/account` -- so every reader
agrees and nothing has to be kept in step: the page and the webdav daemon write rows, and the sum follows. A
`PUT` under a quota is checked against the same sum. (`drive.usage`, migration 003, was the old tree layout's
running total; it is read only for a folder a realm upgraded from 0.98 has not converted yet, and nothing writes it.)

```
sudo hearth drive accounts            ACCOUNT  FILES  SIZE  QUOTA  TRASH  LAYOUT  STATUS -- from the rows, never a name
```

A `root` other than the default gets a systemd drop-in (`hearth-drive.service.d/hearth-root.conf`,
`ReadWritePaths=`), because the unit is `ProtectSystem=strict`. Put the root on the volume with the room
(the mailboxes' volume, say); the backup feature archives it (`backup_paths`), and
`hearth account deprovision --purge` removes the account's folder (its quota, links, grants -- what it shared
and what was shared with it -- and usage rows go with the account row by cascade). `hearth forget drive` leaves the files alone unless `--data`. The
files are on this node unless the root is shared storage ("Several drive nodes", below).

## Several drive nodes

The drive is **multi-active on shared storage**: every node writes distinct blobs (a new upload is a new uuid,
a write goes through `tmp/` and is renamed into place when whole), and what the nodes must agree on -- the names
and the tree, how much each folder uses, the quotas, the links, the grants, the WebDAV locks -- is in the realm's
database already, where the unique index settles two writes of one name from two nodes. So two or three drive nodes behind the edge all serve
`drive.<base_domain>` at once, provided they all see the same `root`. Hearth never mounts anything: the admin
provides the mount (fstab, a systemd mount unit, the container's mount point on its host); Hearth checks it
(`docs/redundancy.md`, storage).

`features.drive.storage` says how the root is treated (`Hearth::Storage`):

- **`auto`** (the default): shared when what is mounted at the root is a network or cluster filesystem
  (`findmnt -T <root>` says nfs, nfs4, cifs, smb3, fuse.sshfs, ceph, glusterfs, ocfs2 or gfs2), local otherwise. A
  root on the root filesystem -- one server, today's case -- changes nothing at all.
- **`shared`** forces it (DRBD, a cluster filesystem that looks local). The root must then be a mount of its own:
  with nothing mounted there `hearth apply` refuses (*storage: /srv/hearth/drive is to be shared but sits on the
  root filesystem (nothing is mounted there)*) rather than start the daemon into an empty mountpoint, and
  `hearth doctor` says the same.
- **`local`** forces it off.

Shared storage changes two things. **The unit waits for the mount:** a drop-in
`/etc/systemd/system/hearth-drive.service.d/hearth-storage.conf` carries `RequiresMountsFor=<root>`, so a mount
that fails at boot keeps the daemon down instead of letting it fill the root filesystem (the drop-in goes when the
storage is local again, and with `hearth forget drive`). **One owner everywhere:** the files are
`hearth-drive:www-data`, and `hearth-drive` is made with uid **5003** on every node (`www-data` is the distro's 33),
so a file written on one node is the daemon's on the next; the doctor reports a root owned by another uid, with the
fix (`usermod -u` there, or `chown -R`). A node installed before the uids were pinned keeps the uid it had --
`id hearth-drive` on each node before sharing. The purge timer runs on every node unless the feature has a `vip:`
(then on the node that holds it); its work is idempotent, so two nodes emptying the same trash is harmless.

To add a node: mount the shared root there, at the same path (`findmnt -T /srv/hearth/drive` shows it);
`hearth export | ssh new sudo hearth import` (the realm's database, secrets and CA come along);
`sudo hearth enable drive` there (`storage: auto` sees the mount; `hearth doctor` there notes *is on nfs4, treated
as shared*); put the node in the edge's `features.edge.nodes`, so the site is served from both. The database rows
are the same from either node: `hearth drive accounts` shows the same totals on both.

**Who owns the shared root.** The daemons write as `hearth-drive` and nginx (`www-data`) reads the blobs to serve
downloads, so the root (and every directory under it) is `hearth-drive:www-data`, mode `2750`, the blobs `0640`.
On a local disk Hearth sets that itself. On a network share bind-mounted into an unprivileged container it cannot
change the owner: the container's root is an ordinary uid on the storage server and may not change an owner it does
not have. Set it on the storage side before enabling drive -- owner `hearth-drive` (uid 5003 plus the container's
uid offset, 105003 with the default 100000), group `www-data` (33 plus the offset, 100033), mode `2750`. Until then
`hearth apply` says it could not change the owner and `hearth doctor` names the group and mode to set; uploads
answer 500. A root that is owned right but still `2770` from the tree layout is tightened by `hearth apply` -- as
the owner where root cannot (a share that squashes it) -- and said once; `hearth drive fsck --fix` tightens what is
under the account folders.


## The layout on disk

The database is the truth about what an account has and how it is arranged; the disk holds bytes under ids. Every
file and folder is a row of `drive.items` (schema `drive`, migration 007): `parent_id` is the folder it sits in
(NULL for the account's one root row, made on first use), `name` its name, `blob` the uuid of its bytes, `deleted_at`
and `deleted_from` the trash. The bytes are at

```
<root>/<account id>/.hearth-layout          "blobs-v1": the marker (beside the key layout:<id> in drive.settings)
<root>/<account id>/blobs/<ab>/<uuid>       the bytes; ab = the uuid's first two hex characters (256 buckets, so a
                                            million-file account never makes one directory of a million entries)
<root>/<account id>/tmp/<uuid>              a write in progress (an upload, a PUT, an import), renamed into blobs/ when
                                            whole -- the same filesystem, so the rename is atomic and a crash leaves only tmp/
<root>/<account id>/lost/                   what fsck set aside: an orphan blob, a symlink the conversion found
```

No folders on the disk, no `.Trash/`, no name anywhere on the NAS or in the borg archives of the store. A rename or a
move is a row update; names are unique within a folder without regard to case (what Finder and Explorer assume) and
stored in Unicode NFC, so a `Café` a Mac writes decomposed is the same `Café` typed on the page; a dot name (`._*`,
`.DS_Store`, anything a synced device hid) is stored, served by its exact path and left out of the listings unless
`?all=1` asks; blobs are immutable (a new upload onto a name is a new blob, the row repointed, the old one unlinked).
WebDAV locks are rows too (`drive.locks`), shared by every node of the pool. `Hearth::Drive::Store` is the one API
over all of it (`root_of`, `child`, `children`, `resolve`, `path_to`, `make_folder`, `new_file` + `commit_blob`,
`rename`, `move`, `trash`, `restore`, `destroy`, `copy`, `blob_path`, `usage`, `find`, the locks, `layout_of`); the
page, the webdav daemon and the API go through it, and every item they answer carries its `id` and `parent_id`
(`docs/api.md`). `rel` (`Work/Reports/q3.pdf`) stays a column the Store maintains on every rename, move, trash and
restore: the search's haystack, the shares and the facts read it.

**Downloads are nginx's.** The daemon answers `/d/<id>` (and `/d/<path>`, `/i/<id>`) and a link's `/s/<token>` with the headers --
`Content-Disposition` with the real name, the type from the name, `ETag "<uuid>-<mtime>"`, the quick view's policy for
an inline picture or text -- and `X-Accel-Redirect` to the one internal location `/_hearth/blob/` over the root,
which nginx serves itself (sendfile, ranges); the webdav daemon's GET does the same, and both sites render the same
block (`Hearth::Drive::Store::blob_location`). The drive site tells the daemon the request came through nginx
(`X-Hearth-Accel: 1`); a daemon reached without nginx (a test) streams the blob itself with the same headers. An
**encrypted** blob ("Encryption at rest", below) is never handed to nginx -- it cannot decrypt -- and the daemon streams
it, ranges and all.

**Shares and grants name their row** (`item_id`), so a link or a grant follows a rename or a move and dies with the
item. **Modes:** the directories are `2750` (the setgid bit comes down from the root, so the group stays `www-data`),
the blobs `0640`, `tmp/` and `lost/` `0700` -- the daemon's, readable by nginx, writable by nobody else.

**The old tree layout** is what every folder had before 0.97.0: the names on the disk, `Work/Reports/q3.pdf` at
`<root>/42/Work/Reports/q3.pdf`, the page's trash under `.Trash/`. Nothing serves it any more. A folder that is still
in it -- a realm upgraded from 0.98 that never ran the conversion -- is answered **503 "this folder has not been
converted yet: sudo hearth drive convert"** by the page, the API's drive abilities and the webdav daemon alike, and
`hearth doctor`, `hearth drive status` and `hearth drive accounts` (`LAYOUT tree`) say so. A folder that does not exist
yet is born in blobs-v1 (the daemon makes it, with the marker and the key, on the account's first visit or PUT), so a
new account never has a tree to convert. Which layout a folder is in is decided from the database first (the key
`layout:<account id>` in `drive.settings`, so a verb run as root on a shared store it cannot read still knows), then the
marker file, then: a folder that exists without either is a tree.

**Converting -- once, when upgrading a realm from 0.98.** One explicit verb, never a side effect of an upgrade
(33 nodes upgrading must not rearrange the NAS):

```
sudo hearth drive maintenance on                       the page, WebDAV and the API answer 503 "Drive is being upgraded, back in a few minutes" (Retry-After 120)
sudo hearth drive convert --dry-run                    the report, nothing moved
sudo hearth drive convert [--account <email>]          the tree layout -> blobs-v1, one account at a time, as the folder's owner
sudo hearth drive fsck                                 every file row has its blob and the size matches, every blob has a row, the modes are right
sudo hearth drive maintenance off
```

Run it once, on one drive node (the store is shared). It takes one PostgreSQL advisory lock
(`hearth.drive.convert`) for the run, so a second node's `convert` waits `features.db.lock_wait_seconds` and then
says who holds it. Per account: the root row; a walk of the tree, folder by folder -- a directory becomes an `is_dir`
row, a file a row with a fresh uuid, its size and mtime from `stat`, and a `rename()` of the file into `blobs/`
(same filesystem: instant; 37,459 files on NFS took seven minutes), its mode set to `0640`; **the rows the index wrote
before (0.84.0) are matched by path and kept**, so the facts, people, faces and tags survive and nothing is read again;
`.Trash/` entries become trashed rows with the time and the folder from the record; the links and the grants get
their `item_id` (one whose path is gone is dropped and counted); the empty directories go; the modes under the
folder are tightened; the marker and the key are written last. Two names in one folder that differ only by case
(allowed on Linux, refused by the row model) -- the second is renamed `name (2)` and **listed**, the one name the
report ever prints. A symlink or anything that is not a file or a folder is set aside under `lost/` and counted; a
person's folder named `blobs`, `tmp` or `lost` at the top is renamed `blobs (2)` first. The report per account:
folders, files, bytes, trash entries, renames, seconds. **Resumable**: the rows of a folder are written and committed
before its files are moved, so a run cut short (a kill, a lost connection) leaves rows whose blobs are not there yet
and files still in the tree -- the next run finds the files, matches the rows (a renamed case twin to the same name
it got), moves the bytes and goes on from there; nothing is moved twice, nothing is orphaned. `Hearth::Drive::Convert`
is the one place that still reads a tree. There is no way back and none is needed: `hearth drive export` gives the
files back as files.

**Export.** `hearth drive export <email> <dir>` writes an account's files as files under `<dir>` with their names
from the rows, the trash under `Trash/` -- "I want my files as files", a move away, a restore read back.

**fsck.** `sudo hearth drive fsck [--fix] [--account <email>] [--json]`: for every account, every file row has its
blob and the size matches (`--fix` sets the row's size right and has the facts read again); every blob has a row (an
orphan is **moved to `lost/`** with `--fix`, never deleted); a write in `tmp/` older than a day is removed with
`--fix`; an entry under the account's folder that is none of the store's is counted as a stray; a mode that is not
the store's (a folder converted before 0.99.0 is `2770`/`0660` from the tree layout) is counted and tightened with
`--fix`. Counts only, exit 1 when something is wrong; a folder still in the tree layout is passed over (and says so
when asked for by `--account`). The counts of a whole run feed `hearth_drive_orphans` and the doctor.

**Backups and a restore.** The store is archived as before (one archive a night by one member of the pool,
`docs/backup.md`) and the database dump runs nightly. **A drive restore needs the database and the store from the
same night; the store alone is bytes without names.** `hearth drive export` on the restored pair gives the files
back as files.

## Encryption at rest

With `features.drive.encrypt: true` the bytes of every file written from then on are **encrypted before they reach
the disk**, and `hearth drive encrypt` turns the files already there over. What it covers: the live store on the NAS
(anyone who can read the share, or a copy of it, sees `HEARTHBLOB1` and noise) and the hypervisor's vzdump copies of a
container whose store is local. What it does not need to cover: **borg already encrypts its repositories**
(`docs/backup.md`), so the nightly backups were never the gap -- the live share and the hypervisor's copies were.
The names were never on the disk (they are rows); now the bytes are not readable there either.

**The keys.** One realm key, `/etc/hearth/secrets/drive.key` -- 32 random bytes written as 64 hexadecimal characters,
`0640 root:hearth-drive` (the group the drive and webdav daemons' user `hearth-drive` is in; no other daemon reads it).
The first `hearth apply` with `encrypt: true` makes it on a node where the realm has none yet; **it is never made where
the realm's database already holds account keys** (a new key would open nothing -- the apply says so and leaves it
missing). `hearth export | hearth import` carries it like the login secret, so every drive and webdav node of the pool
holds the same key; the nightly borg of `/etc/hearth` carries it too. Under it, one key per account (32 random bytes,
made on first need), kept in `drive.keys` (schema `drive` 008) **wrapped** by the realm key with AES-256-GCM, the
account id as the associated data -- the database alone opens nothing, and rotating the realm key means re-wrapping
these rows, never touching a blob. Under that, a key per blob derived with HKDF-SHA256 from the account key and the
blob's uuid, never stored.

**Losing the realm key loses every encrypted file. There is no way back without it: not for the operator, not for
Hearth.** Keep a copy where you keep the borg passphrase: on a drive node, `sudo hearth export` (the bundle carries the
key among the realm's secrets) into the password manager, or `sudo cat /etc/hearth/secrets/drive.key` into a secure
note. A node whose key is missing or is not the realm's: the doctor says it as a problem ("the encrypted files cannot
be read until the key is back -- hearth export | hearth import from a node of the realm, or the backup of /etc/hearth"),
the page and WebDAV answer 500 for an encrypted file, and nothing is written encrypted.

**The format.** A blob is a 23-byte header -- `HEARTHBLOB1`, the account key's id (4 bytes, big-endian), the chunk size
(4 bytes, 65536), a random 4-byte nonce prefix -- then the file in 64 KiB chunks, each encrypted with AES-256-GCM and
followed by its 16-byte tag; a chunk's nonce is the prefix and its index (8 bytes, big-endian), its associated data the
header and its index, so a chunk cannot be moved, swapped or taken from another blob unnoticed. The row keeps the
plaintext's size; the blob is `23 + size + 16 x ceil(size / 65536)` bytes, and that arithmetic with the magic is how a
reader tells an encrypted blob from a plain one (a plain file that happens to begin with `HEARTHBLOB1` is the row's
size exactly). A Range request is chunk arithmetic: the chunk of the first byte is decrypted and the bytes asked are
delivered. A tag that fails is an error that names the blob (its uuid) -- **never a wrong byte**: a 500 before the first
byte goes out, a connection cut short after (the client sees the download fail).

**Where it is read and written.** Every write goes through the Store and is encrypted as the bytes arrive: the page's
upload, a WebDAV PUT (the body is encrypted into `tmp/` as it streams in), an upload in parts at its finish (the parts
put together and encrypted in one pass), `hearth drive import`, a copy. Every read goes through `open_blob`: the page's
download, a link, the quick view and the zip (the daemon decrypts and streams in 256 KiB pieces as the client drains
them; no X-Accel-Redirect, which stays for plain blobs), a WebDAV GET (the same), `hearth drive export` (writes plain
files: the readable copy). The metadata index hands ExifTool a decrypted copy under the account's `tmp/` (`0600`) and
removes it when the extraction is done. Plain and encrypted blobs are served side by side, so a realm half way through
`hearth drive encrypt` works the whole time.

**Turning it on for a realm that has files:**

```
features.drive.encrypt: true  in /etc/hearth/config.d/drive-encrypt.yml on every drive and webdav node
sudo hearth apply                              on the first drive node: the key is made; then hearth export | hearth import (or the
                                               config + apply) on the others, so they hold the same key -- new files are encrypted from here
sudo hearth drive maintenance on               the page, WebDAV and the API answer 503 while the files are turned over
sudo hearth drive encrypt --dry-run            how many files, how much
sudo hearth drive encrypt [--account <email>]  every blob: encrypted into tmp/, fsynced, renamed over the plain one (the mtime and the mode kept)
sudo hearth drive fsck --verify                every byte read back and the sha256 compared where one is kept
sudo hearth drive maintenance off
```

`hearth drive encrypt` refuses outside maintenance (a dry run excepted) and while the feature is off; it holds the
advisory lock `hearth.drive.encrypt` for the run (a second node's run waits, then says who holds it), works one account
at a time as the folder's owner, prints a line per account (and progress every ten seconds on a big one), and is
**resumable**: a blob that already carries the header is left alone, so a run cut short is finished by the next. An
account whose every blob is encrypted is marked `encrypted:<account id>` in `drive.settings` (beside `layout:<id>`); a
new account is born encrypted when the feature is on. A blob it cannot read (damaged) is named by its uuid and the run
goes on; the account is not marked until it is dealt with. **`--back`** decrypts the same way (and unmarks the account)
-- reversible by design; turn the feature off first, or what is written afterwards is encrypted again.
`hearth drive status` says whether encryption is on, how many accounts are encrypted and have keys, and the last
fsck's count of encrypted and plain blobs. `fsck` checks an encrypted blob by its header and the size arithmetic;
`fsck --verify` decrypts every blob whole (every tag checked) and compares the row's sha256 where one is stored,
naming any blob that fails.

**What it costs.** nginx's sendfile cannot serve an encrypted blob, so the daemon streams the plaintext: one core per
download at a few hundred MB/s (AES instructions; more than a gigabit link), memory flat. The metadata sweep reads at
the same speed.

## Importing

`sudo hearth drive import <email> <dir> [--into <subfolder>] [--replace] [--dry-run]` copies a directory
tree that is already on this node (rsync it over first) into the account's drive -- its top, or
`--into "Old files"`, made if missing -- as rows and blobs, as an upload would (every folder a row, every file a
row and a blob copied through `tmp/` and committed, the file's own modification time kept), as the folder's owner.
Symlinks are neither followed nor copied (a link may lead anywhere), names starting with `.Trash` are the old
page's trash and are skipped, a name the rows refuse (a dot name, a backslash) is skipped and said, and a file that
is there already is left alone unless `--replace`, so an import can be run again after a partial one. Every skipped
or left-alone item is reported (`--verbose` lists the copied ones too), then a summary line, then the account's use
against its quota -- an import is not refused for going over, but it says so (uploads are, until room is made or
the quota raised). Exit 1 when something was skipped. The account must exist (active or disabled); a folder still in
the old tree layout takes nothing until it is converted.

```
sudo hearth drive import ann@example.com /mnt/old/ann --into "Old files"
skipped Photos/link (a symlink: not followed)
copied 312 files (248.3 MB) and 18 folders from /mnt/old/ann into ann@example.com's drive (Old files), 1 skipped
ann@example.com: now using 248.3 MB of 10 GB in 312 files
```

## The verbs

```
hearth drive status | url                     is the page's daemon answering (and the index: files, read, last sweep; how many folders are converted, the last fsck); where it is served
hearth drive accounts [--json]                who has files: how many, how much, the limit, the trash, the layout -- never a name
hearth drive quota <email> [<size>|default]   one account's limit and use
hearth drive shares [<email>] [--json]        every public link
hearth drive unshare <token>                  take a public link back
hearth drive grants [<email>] [--json]        what is shared with whom
hearth drive ungrant <id>                     take back what was shared with a person
hearth drive purge                            drop what has sat in the trash longer than trash_days, expired links, and uploads in parts left unfinished for a day (the timer)
hearth drive index [--account <email>] [--full] [--status] [--json]   the sweep (above): the extractor over the rows it has not reached; --status: what is read, per account
hearth drive import <email> <dir> [--into <subfolder>] [--replace]   copy a directory tree into the drive, as rows and blobs (above)
hearth drive convert [--account <email>] [--dry-run]   a folder still in the old tree layout (a realm upgraded from 0.98) -> blobs-v1, once
hearth drive maintenance on|off|status        while on, the page, WebDAV and the API answer 503 "Drive is being upgraded, back in a few minutes"
hearth drive fsck [--fix] [--verify] [--account <email>] [--json]   the blobs against the rows and the modes (an encrypted blob by its header and the size arithmetic); --fix sets orphans aside under lost/, drops stale tmp writes, tightens the modes; --verify reads every byte back
hearth drive encrypt [--account <email>] [--back] [--dry-run]   every blob encrypted with the realm's key (--back: decrypted), in place, resumable, under maintenance ("Encryption at rest")
hearth drive export <email> <dir>             the account's files as files, with their names, the trash under Trash/
```

**Deleting an account** (`hearth account deprovision <email> --purge`, or Delete on the admin page): the folder
`<root>/<account_id>` goes, and its quota, links, grants and usage rows with the account row (by cascade). The admin page
deletes the account row first and queues `drive.purge-account { email, account_id }` for the drive nodes (`docs/fleet.md`,
"Admin requests"); the folder is named by the id, so the node that takes the request removes it although the row is gone
(a request for a gone account that carries no id fails, saying so). On a shared store the daemon's user does the looking
and the removing (`runuser -u hearth-drive`): root in an unprivileged container cannot read the share. Only a path that
is exactly `<root>/<id>` is ever removed.

## What hearth writes

The site `drive.<base_domain>`: the page behind the login, the one internal `/_hearth/blob/` location over the
root (downloads by `X-Accel-Redirect`; the site passes `X-Hearth-Accel: 1` to the daemon; the webdav site carries
the same block), `/dav/` proxied to the webdav daemon when that feature is on the node and a 503 with the words
when it is not, and the public `/s/` location (`auth_request off`, the identity headers emptied); the root
`hearth-drive:www-data 2750`; the group `hearth-drive` (the daemons' user is in it) and, with `encrypt: true`, the key
`/etc/hearth/secrets/drive.key` (`0640 root:hearth-drive`); a drop-in `hearth-drive.service.d/hearth-root.conf` for a root that is not the default;
and the schema `drive` (quotas, shares, grants, the file index, the settings, the tree and the locks, the account keys). An account's
folder is made by the daemon on its first use: `.hearth-layout`, `blobs/`, `tmp/` (with `uploads/` for the parts of an upload
under way, "Large files"), `lost/`. The nginx snippet
`/etc/nginx/conf.d/hearth-drive.conf` that 0.98 and before wrote for nginx's dav module is removed on apply (nginx
reloaded once). Units: `hearth-drive.service`, `hearth-drive-purge.timer`, `hearth-drive-index.timer`. Packages:
`libmojolicious-perl`, `libimage-exiftool-perl`, `libarchive-zip-perl`.

## Not yet

Previews; a password on a link; an upload link (write access for a visitor); writing into a folder someone
shared with you. The old `homelab-drive`
metadata is `copy-at-cutover`; its files live on NFS. The search across the files is the `search`
feature's (`docs/search.md`).

## Metrics it exposes
The **`hearth`** job (`docs/metrics-exposed.md`): the daemon answers `/metrics` -- requests by method and status
class, a latency histogram, requests in flight, `hearth_build_info` with the hearthd it runs -- and nginx serves it
to `fleet.metrics` alone as `/_hearth/metrics/drive/` on the node's default server (by address, any Host), no login.
Its own gauges, from the last `hearth drive fsck` of the whole realm (its counts are kept in `drive.settings`; 0 until
it has run once -- the doctor notes a converted account with no fsck yet): `hearth_drive_orphans` (blobs without a
row), `hearth_drive_tmp_stale` (writes in progress older than a day) and `hearth_drive_fsck_timestamp_seconds` (when
it ran). `--fix` sets the orphans aside and drops the stale writes, and the counts it records say so.
