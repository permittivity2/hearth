# drive -- files, one folder per account

`hearth enable drive` (needs `identity`, `login` and `web` enabled) gives every account a folder at
`drive.<base_domain>`, with two doors to the same files, and a third for people without an account:

- **The page** -- `https://drive.<base_domain>/`, behind the login: a file manager in the browser
  (below): browse, search, upload (several files at once, or dropped on the page), download, folders,
  rename, move, delete (to a trash), several at once (ticked: trash, move, share, download as one zip),
  share by link or with another account (they see it under *Shared with me*, read-only). A small
  Mojolicious daemon of Hearth's own (`hearth-drive.service`, user `hearth-drive`, `127.0.0.1:8083`).
- **WebDAV** -- `https://drive.<base_domain>/dav/`, with **email + password the HTTP way**: Windows Explorer
  ("Map network drive"), macOS Finder ("Connect to Server"), GNOME Files and Dolphin (`davs://`), Android and
  iOS file managers mount it. **With the `webdav` feature enabled on the node** (`docs/webdav.md`) the share is
  Hearth's own daemon at `https://webdav.<base_domain>/` over the drive's rows and blobs -- a personal API token
  works as the password, a DELETE goes to the trash, locks are shared by the pool -- and `/dav/` here is
  proxied to it, so what was mounted before keeps working. Without it, as before: **nginx itself** (its `dav`
  module plus `dav-ext` for PROPFIND and locks) asks the login service (`/auth`, `docs/web.md` `auth: basic`)
  and serves `<root>/<account id>/` as the share (`features.drive.nginx_dav: true` keeps nginx's module on a
  node for a release even with webdav enabled). The page's "Sync to a device" shows the address.
- **A link** -- `https://drive.<base_domain>/s/<token>`: a file or a folder its owner shared, read-only,
  for anyone who has the link (below).

The folder is `<root>/<account id>/` (`/srv/hearth/drive/42/`) -- the id, never the address: it is
stable and safe in a path. The daemon runs in group `www-data`, the root is setgid and group-writable
(`2770`), files are group-writable (`0660`), so what one door writes the other reads and changes.
Symlinks are neither shown nor followed by the page.

```
features:
  drive:
    enabled: true
    listen: http://127.0.0.1:8083   # where the page's daemon listens (loopback; nginx proxies to it)
    root: /srv/hearth/drive          # where the files live
    max_file_mb: 2048                # the biggest single upload, either door (nginx's client_max_body_size)
    max_zip_mb: 2048                 # the most a Download of several items (one zip, streamed) may add up to
    page_rows: 200                   # the rows of a folder on one page ("Large folders")
    quota: 1T                        # everyone's folder limit: 10G, 500M, 1T (the default), 0 = unlimited
    trash_days: 30                   # what the page deleted is dropped from the trash after this many days
    storage: auto                    # local | shared | auto: is the root on storage other nodes share ("Several drive nodes")
```

## The page

The page is laid out like a desktop file manager, on the suite's shared look (`docs/theme.md`: the top
bar with the app launcher and the account menu, dark, nothing fetched from outside the suite), and it
fills the window:

- **Down the left, the folders** as a tree: *My Drive* and its folders, an arrow before every folder
  that has folders of its own. The tree comes open along the path to the folder being looked at; an
  arrow fetches that folder's sub-folders when it is first clicked (`GET /api/tree?dir=<path>`, a small
  JSON answer: `{ "dir": "Work", "folders": [ { "name": "Reports", "rel": "Work/Reports", "children": true } ] }`)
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
  stays small; without scripts the link is a page, `GET /share?path=<item>`, with the same panel and the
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

Names on disk are UTF-8 bytes; the page decodes them to show them and encodes them again in its links
(`/f/Caf%C3%A9`), so a *Café* folder reads as such, and the trash's record (`.Trash/.meta.json`) is UTF-8
JSON. The page's HTML is served to signed-in accounts only; `GET /api/tree` gives a stranger a 401 rather
than a redirect.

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
  the page fetches `GET /api/list?path=<folder>&viewable=1` -- `{ total, truncated, items: [ { name, rel, kind,
  size, is_dir, modified } ] }`, in listing order, `kind` one of `image video pdf text` (or null for a file it
  cannot show, `folder` for a folder; `viewable=1` leaves both out: it is the quick view's own filter -- without it
  the list is the whole folder, folders first, what the API's drive-list and hearth-cli's `drive ls` show), at most
  20,000 items (`truncated: true` beyond, and the position
  reads *3 of 20,000+*) -- and Previous/Next, the arrow keys and swipes go through that list (*3 of 6,934*). The
  row underneath follows only when the file is on the current page; a reload (`#view=<name>`) reopens a file on
  another page from the list. A list that does not come (an error) leaves the page's own rows to step through. A
  shared folder answers the same on `?list=1` (`rel` inside the share).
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

## Finding by name (for the search page)

(Once an account has been swept, `/api/find` answers from the index instead of walking and also matches what
the files say about themselves, with more filters: see "Metadata and the index" below. What follows is the
walk, which still answers for an account that has never been swept.)

`GET /api/find?q=<words>[&limit=N][&since=<epoch>][&until=<epoch>]` for the signed-in account (the session
cookie, or `Authorization: Bearer <session id>` as on every `/api` route, or the OAuth access token of the search
daemon (client `hearth-search`, minted for the person's session, two minutes; no other client's token and no other
route accepts it)); a stranger gets a 401. It answers `{ total, more, truncated, hits: [ { name, rel, is_dir, size, mtime } ] }`: every word must appear
(any case) in the path under the account's folder, folders are hits too, dot entries (the trash) are skipped,
symlinks are not followed, newest first, `limit` hits (default 20, at most 200), `since`/`until` bound the
modification time, and a tree of more than 50 000 entries is searched that far (`truncated`). The search page's
Files source (`docs/search.md`) asks here as the person, because this daemon owns the folders: a shared root's
storage server (`manage-gids`) ignores another user's groups (`docs/backup.md`, "Shared storage").

## Metadata and the index

The drive keeps its own index of what each account has, and reads what the files say about themselves: a photo's
camera and the day it was taken, a video's length, a PDF's title and author, a zip's contents, the people and the
tags a photo manager wrote into a picture. They are shown on the page, and a search matches them ("turkey" finds
the photo that is keyworded *turkey*, whatever it is called).

**Where it lives.** Schema `drive` (`005_index`): `drive.items` (one row per file and folder: path, size, mtime,
the best "when it was made" `content_created_at`, mime type, the extractor version it was read with, `gone_at`),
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
`hearth-drive-index.timer` (03:30, a random delay up to 45 minutes, low priority). It walks every account's folder
*as the folder's owner* (the verb connects to the database as root, then forks a child that becomes `hearth-drive`
with a connection of its own, made before it drops privileges: on shared storage only the owner reads the folder), upserts what is new or changed
(size or mtime), marks what left as gone (the row is dropped after 30 days; a file that comes back is not gone),
reads the facts of what changed and of what is below the current extractor version (`--full`: every file again),
in batches of 200 per transaction, and records the sweep. One sweeper per account across the pool (a database
advisory lock). The journal gets counts only: `ann@x: 31,204 files and folders seen, 12 new, 3 changed, 1 gone, 15
read` -- never the name of a file. `--status` lists, per account, files, how many are read, how many wait, gone, and
the last sweep. The first sweep of a big photo folder takes a while (about a minute per thousand pictures on NFS);
it is incremental from then on. A node with a drive `vip` sweeps only while it holds it.

**Between sweeps.** An upload (the page, one file or a dropped folder) is read at once, inline, so a new photo
shows its facts the moment it is there; the page's rename, move and trash move or drop the rows at once; the
quick view and the details pane read a file on demand when the index has not. What changes behind the page's back
(a WebDAV client, an import, the trash's restore) shows at the next sweep -- `hearth drive index --account <email>`
does it now.

**The page.** *Details* in a row's menu (and the *Details* button or `i` in the quick view) opens a panel on the
right with the file's name, size, type, modified time and its facts (camera, taken, dimensions, ISO, aperture,
lens, keywords, place for the owner, people, tags, a document's author and pages ...). The quick view's top bar
says "taken 2026-08-03 · Camera" for a photo. The same, as JSON: `GET /api/item?path=<rel>` ->
`{ path, name, is_dir, kind, size, mtime, mime, indexed, taken, bar, rows: [ { label, text, sensitive } ], people,
tags }` (the signed-in account's own files; a stranger gets 401).

**Search.** `GET /api/find` takes, besides `q`, `limit`, `since` and `until` (the file's modified time): `kind=image|video|audio|pdf|doc|archive`,
`taken_from` and `taken_to` (epochs: the photo's own date, else the file's modified time), `camera=<words>` (make
or model), `person=<name>` and `tag=<a tag, or one level of a path>`. With the account swept, the index answers
(instant on 30,000 files; `indexed: true`, `indexed_at`, and per hit `kind`, `taken`, `taken_epoch`, `facts`),
minus any file no longer on disk (each hit is checked and a missing one is marked gone). Words are matched as
before (every word, any case) but against the haystack above, so they also find what a file says. Never swept: the
walk answers by names and `kind`/`taken_*` (as modified time), says `indexed: false`, and a camera, person or tag
filter answers nothing with `needs_index: true`. The search page (`docs/search.md`) passes all of these.

**The doctor** notes an account whose files have never been indexed and a sweep that is more than three days old, and
reports a sweep that failed as a problem (counts, never a name).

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
with **`?inline=1`**: `GET /d/<path>?inline=1` (and the same on a link's `/s/<token>/<path>` and a person's
`/shared/<id>/<path>`) answers with `Content-Disposition: inline` and the kind's `Content-Type` (text is always
`text/plain; charset=utf-8`, never markup), and `X-Content-Type-Options: nosniff`; an image, video or text also carries
`Content-Security-Policy: sandbox; default-src 'none'; ...` so an SVG opened on its own address runs nothing. For
any other name `?inline=1` is ignored: a `.html` or `.zip` is always an attachment. The route answers
`Range` requests itself (`206`, `Accept-Ranges: bytes`), which is what lets a video start playing and seek
before it has all arrived; nginx passes the header through, there is nothing to set.

## Several at once

Every row of a folder (and of the search results) has a **checkbox**, with one in the table's head to tick
them all. Once something is ticked a bar appears above the table -- *3 selected · Move · Share · Download ·
Trash · Clear* -- and acts on all of it:

- **Trash** moves each ticked file or folder to the trash, as the row's own *Move to trash* does
  (`POST /delete` with several `path`s). Each item goes on its own: one that is not there any more, or a
  path that will not do, is named in the notice (*2 items moved to the trash. Could not: nope (no such file
  or folder).*) and the rest go all the same.
- **Move** takes a folder -- typed, or picked from the list of the drive's folders the box offers; `/` is
  *My Drive* -- and moves every ticked item into it (`POST /move`: the `path`s and `to`), each by one
  rename, so an item is moved whole or not at all. A name already in that folder, a folder moved into
  itself, an item that is there already: named in the notice, the rest move. The row menu has the same
  *Move* for one item. As after a rename, a link or a grant on a moved item points at its old path.
- **Share** takes an address and shares every ticked item with that person (`POST /grant` with several
  `path`s; each row's Shared column updates). The address is judged once, with the one answer a single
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
Trash, Move and Share then change the page in place (asked with `Accept: application/json`, the endpoints
answer `{ ok, done, failed: [ { path, why } ], notice }` -- plus `trashed` for the badge, and for Share
`items`, each row's people and links), Download is left to the browser. Each checkbox is labelled by its
item (*Select plan.pdf*), the one in the head *Select everything here*.

## Sharing by link

In the folder, an item's **Shared** column offers **Add a link**, with an expiry (1 day, 7 days, 30 days, or never). That
makes a link `https://drive.<base_domain>/s/<token>` -- 24 characters of randomness, the whole credential:
whoever has it needs no account. A file link streams the file (as a download, with its type and size); a
folder link shows a plain listing of the folder and what is under it, every file a download, and nothing
outside the shared folder is reachable from it (paths are confined the way the page's are: no `..`, and
the real path must stay inside the folder, so a symlink cannot lead out). **Sharing** (`/shares`) lists
the owner's links with the address to copy, when each expires, how often it was fetched, and a
**Revoke** for each (and, above them, the people the owner shares with -- below); the item's Shared
column counts the links (and revokes them too). An expired, revoked or unknown link, or one whose owner's
account is not active, is a plain 404 page ("This link is not here"). A shared file that is moved to the
trash is not served until it is restored; renaming or moving it leaves the link pointing at the old name.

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
Paths under it (`/shared/<grant_id>/<path>`) are confined to the shared folder exactly as a link's are: no
`..`, the real path must stay inside it, nothing in the owner's trash, no symlink leads out. **Only the
account it was shared with gets anything there**: the owner, another account or a guessed id all get a
404 page ("This is not shared with you"); a stranger is sent to sign in. What the owner has since renamed
or moved to the trash is not there any more -- the list says so instead of linking it, and opening it is a
404 -- and is back once restored under its name, like a link. An owner whose account is not active shares
nothing.

The grants are `drive.grants` (migration 004: the owner, the path, the kind, the account it is shared
with, the address the owner named, since when; **both account columns cascade**, so deprovisioning either
end takes the row). `hearth drive grants` lists them for the operator (the address as named; `--json`
also carries the account behind it); `hearth drive ungrant <id>` takes one back.

```
sudo hearth drive grants [<email>] [--json]    what is shared with whom: ACCOUNT PATH KIND WITH SINCE ID
sudo hearth drive ungrant <id>                 take one back (the other account sees it no more, at once)
```

## The trash

**Delete** on the page moves the file or folder into the account's `.Trash/` folder (a name already
there gets a ` (2)`), and **Trash** (`/trash`) shows what is in it, where it came from and when it was
deleted, with **Restore** (back into the folder it came from if that still exists, else the top folder,
under its original name), **Delete for good**, and **Empty the trash**. What has sat there longer than
`trash_days` (30) is dropped by `hearth-drive-purge.timer`, daily (`hearth drive purge`, with `--dry-run`
to see what would go). Where an item came from and when is kept beside it in `.Trash/.meta.json`; an item
with no record (a client moved it there itself) goes back to the top folder and is dated by its ctime.
What is in the trash is **still on disk and still counts** towards the quota (the record file itself does
not); it is hidden from the page's listings, from its paths (`/f/.Trash` is refused) and from the search
feature's walk of the folder (dot entries are skipped).

**The trash is the page's.** WebDAV clients see `.Trash` as a folder like any other (though nginx's
PROPFIND hides dot entries, so a mounted drive does not show it) and a WebDAV `DELETE` is for good, at
once -- a file deleted from a synced device is gone, as it would be on any network drive. (For an account in the
blobs-v1 layout, "The layout on disk" below, the trash is rows with `deleted_at` and the purge drops the old ones
with their blobs; there is no `.Trash/` on the disk.)

## Quotas

`features.drive.quota` is everyone's limit (a terabyte, `1T`, unless set -- the same default as a mailbox's); `hearth drive quota <email> <size>` sets one account's
(`10G`, `500M`, `1T`, `0` for unlimited -- K M G T P E, a B after is fine; `default` goes back to the common one), stored in `drive.quotas`
(schema `drive`, migration 001, owned by the account). It holds for **both doors**: the page refuses
an upload that would take the folder over (and says so; the others in the same batch still go), and
every WebDAV request is checked by the daemon first -- nginx's `auth_request` goes to the daemon's
`/dav-auth`, which asks the login service who it is and, for a `PUT`, whether the bytes fit; over the
limit the client gets **507 Insufficient Storage** (only that: any other 403 under `/dav/` stays a 403).
Replacing a file counts its old size first. A client that streams an upload without saying its size
(chunked) is let in while the folder has room and refused once it is full, so one such upload can
overshoot the quota by its own size. The page shows "Using 1.2 GB of 10 GB".

```
sudo hearth drive quota ann@example.com          ann@example.com: limit 10 GB (the default), used 1.2 GB in 312 files
sudo hearth drive quota ann@example.com 50G      raise one account
sudo hearth drive quota ann@example.com default  back to the common limit
```

**From the admin page.** `login.<base_domain>/admin` shows every account's drive use and limit beside the mailbox's,
with an edit per row (a size, `0`, or `default`; `docs/login.md`, "Limits"). The login runs on nodes without the drive and
writes `drive.quotas` straight in the suite's database; the daemon reads the table on every request, so the new limit
holds at once. For the page to know the default, every drive node records its effective `features.drive.quota` in
`drive.settings` (`default_quota_mb`) at each `hearth apply` (migration 006); the use it shows is the running total of
`drive.usage` below.

## What a folder uses: a running total

(A folder in the blobs-v1 layout -- "The layout on disk" below -- has no running total: its rows are summed wherever
the use is read, and nothing below applies to it. What follows is the tree layout's.)

What each folder holds is **`drive.usage`** (migration 003: bytes, files, when it was counted, owned by the
account), a running total rather than a walk of the folder on every request -- a folder with hundreds of
thousands of files would make every WebDAV `PUT` slow. The daemon **adds and subtracts what it knows**: the
page's uploads, what the trash drops for good, a WebDAV `PUT` with a `Content-Length` (less the size of
the file it replaces). What it cannot know -- a WebDAV `DELETE`, `MOVE` or `COPY`, a `PUT` of unknown
size -- **marks the row stale**, and the next request that needs the total (a `PUT` under a quota, the
page) recounts the folder **once**, writes the row, and the deltas resume. A row older than six hours is
recounted the same way. So someone who deletes files over WebDAV to make room is not blocked: the next
upload sees the room after one walk. A `PUT` the daemon let through that never landed (the client gave up)
leaves the total high until the next stale mark or six hours pass; `hearth drive recount` sets it right
now. The table is shared across nodes like the rest of the database; the files are on this node, or on the storage
the drive nodes share ("Several drive nodes").

```
sudo hearth drive accounts            ACCOUNT  FILES  SIZE  QUOTA  TRASH  COUNTED  STATUS -- from the table, never a name
sudo hearth drive recount [<email>]   count the folders again (one account, or everyone with a folder)
```

A `root` other than the default gets a systemd drop-in (`hearth-drive.service.d/hearth-root.conf`,
`ReadWritePaths=`), because the unit is `ProtectSystem=strict`. Put the root on the volume with the room
(the mailboxes' volume, say); the backup feature archives it (`backup_paths`), and
`hearth account deprovision --purge` removes the account's folder (its quota, links, grants -- what it shared
and what was shared with it -- and usage rows go with the account row by cascade). `hearth forget drive` leaves the files alone unless `--data`. The
files are on this node unless the root is shared storage ("Several drive nodes", below).

## Several drive nodes

The drive is **multi-active on shared storage**: every node writes distinct files (each account's folder is one
tree, every file its own), and what the nodes must agree on -- how much each folder uses, the quotas, the links,
the grants -- is in the suite's database already. So two or three drive nodes behind the edge all serve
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
`hearth export | ssh new sudo hearth import` (the suite's database, secrets and CA come along);
`sudo hearth enable drive` there (`storage: auto` sees the mount; `hearth doctor` there notes *is on nfs4, treated
as shared*); put the node in the edge's `features.edge.nodes`, so the site is served from both. The database rows
are the same from either node: `hearth drive accounts` shows the same totals on both.

**Who owns the shared root.** nginx writes WebDAV uploads as `www-data` and the daemon as `hearth-drive`, so
the root (and every folder under it) is `hearth-drive:www-data`, mode `2770`. On a local disk Hearth sets that
itself. On a network share bind-mounted into an unprivileged container it cannot: the container's root is an
ordinary uid on the storage server and may not change an owner it does not have. Set it on the storage side
before enabling drive -- owner `hearth-drive` (uid 5003 plus the container's uid offset, 105003 with the default
100000), group `www-data` (33 plus the offset, 100033), mode `2770`. Until then `hearth apply` says it could not
change the owner and `hearth doctor` names the group and mode to set; uploads answer 500.


## The layout on disk

An account's folder is in one of two layouts. The suite's database says which first (`drive.settings`, the key
`layout:<account id>`, written together with a marker file `<root>/<account id>/.hearth-layout` holding `blobs-v1`
-- the database so that a verb run as root on a shared store it cannot read still knows, the marker so that a look at
the disk agrees); no key and no marker is the tree layout. A folder that does not exist yet is made in **the suite's
layout**: `tree` until a full `hearth drive convert` records `blobs-v1` (the key `layout`), so an account made after
the conversion is born converted and never has a tree to convert; a full `--back` records `tree` again.

**The tree layout** (no marker) is what every folder had before 0.97.0 and keeps until it is converted: the names
on the disk are the names, `Work/Reports/q3.pdf` is at `<root>/42/Work/Reports/q3.pdf`, the trash is `.Trash/`
with its record, and `drive.items` is an index of it (above). Nothing of it changes when hearthd is upgraded.

**The blobs-v1 layout**: the database is the truth about what an account has and how it is arranged, and the
disk holds bytes under ids. Every file and folder is a row of `drive.items` (schema `drive`, migration 007):
`parent_id` is the folder it sits in (NULL for the account's one root row), `name` its name, `blob` the uuid of
its bytes, `deleted_at` and `deleted_from` the trash. The bytes are at
`<root>/<account id>/blobs/<ab>/<uuid>` -- `ab` the uuid's first two hex characters, 256 buckets, so a
million-file account never makes one directory of a million entries; a write in progress goes to
`<root>/<account id>/tmp/<uuid>` and is renamed into `blobs/` when whole (the same filesystem: the rename is
atomic, a crash leaves only `tmp/`). No folders on the disk, no `.Trash/`, no name anywhere on the NAS or in the
borg archives of the store. A rename or a move is a row update; names are unique within a folder without regard to
case (what Finder and Explorer assume) and stored in Unicode NFC, so a `Café` a Mac writes decomposed is the same
`Café` typed on the page; the trash is rows with `deleted_at`, a trashed folder's children staying attached to it;
Restore puts an item back into `deleted_from` if that folder still lives, else at the top, with ` (2)` after the name
when it is taken. WebDAV locks are rows too (`drive.locks`), shared by every node of the pool. `Hearth::Drive::Store`
is the one API over all of it (`root_of`, `child`, `children`, `resolve`, `path_to`, `make_folder`, `new_file` +
`commit_blob`, `rename`, `move`, `trash`, `restore`, `destroy`, `copy`, `blob_path`, `usage`, `find`, the locks,
`layout_of`); the page, WebDAV and the API go through it. `rel` stays a column on `drive.items` for one release
(the search, the shares and the facts read it) and the Store keeps it in step -- a trashed item's rel is
`.Trash/<item_id>/<name>`, out of every live path's way; it goes in release 3.

**The page serves both layouts.** Every handler of the page (`Hearth::Drive::App`) keeps its tree code and hands a
converted account to `Hearth::Drive::Rows` -- the marker decides, per account, on every request -- so a suite may hold
converted and unconverted folders side by side for the release. Over the rows: the listings come from `children`
(folders first, then files, each by name regardless of case), the breadcrumbs from the parent chain, the tree's
arrows from the folder rows, search and `/api/find` from the rows (`find`, the index's haystack: no sweep needed, the
rows are the truth), the Storage bar from the rows' sum; an upload is a new row whose bytes go to `tmp/` and are
renamed into `blobs/` when whole, the extractor reading them at once; New folder, Rename, Move, Trash, Restore, Delete
for good and Empty are row updates; the zip streams the blobs under the rows' names. **A download is nginx's**: the
daemon answers `/d/<path>`, `/i/<id>` and a link's `/s/<token>` with the headers -- `Content-Disposition` with the real
name, the type from the name, `ETag "<uuid>-<mtime>"`, the quick view's policy for an inline picture or text -- and
`X-Accel-Redirect` to the internal location `/_hearth/drive_blob/` over the root, which nginx serves itself (sendfile,
ranges); the drive site tells the daemon the request came through nginx (`X-Hearth-Accel: 1`), and a daemon reached
without nginx (a test) streams the blob itself with the same headers. **Shares and grants name their row** (`item_id`),
so a link or a grant made on a converted account follows a rename or a move and dies with the item (a link of a path
that was never matched at the conversion resolves by path, as before). **Ids everywhere**: every JSON answer carries
the item's `id` and `parent_id`, and every door takes `id=` beside `path=` -- also on a folder still in the tree layout,
where the id is the index's row id (null until the index has seen the entry); `/i/<id>` downloads by id. **Dot names**
(`._*`, `.DS_Store`, anything a synced device hid) are stored, found by their exact path and served, and left out of
the listings unless `?all=1` asks. **The trash** is rows: Restore and Delete for good take the item's id (two
`report.pdf` may sit in the trash together; a name the trash holds once still works), and `GET /trash` says `id`,
`deleted_at`, `deleted_from`. **What a converted folder uses is its rows** (the sum of the file rows, the trash
included), read by the page, `hearth drive accounts|quota|recount`, the doctor, the admin page and the API alike
(`Hearth::Quotas::usage_source`): a WebDAV daemon writing through the Store never has to keep the running total in
step; `drive.usage` is the tree layout's mechanism alone.

**WebDAV on a converted account, this release.** nginx's dav module serves names on the disk, and a converted folder
has none, so `/dav-auth` answers 403 with `X-Hearth-Dav: off` and the words "WebDAV for this account comes back with
the webdav feature" for an account in blobs-v1: a mounted drive sees 403 Forbidden until the `webdav` feature (the
next release) serves `drive.<bd>/dav/` and `webdav.<bd>/` from the rows. The page's **Sync to a device** says so; a
folder still in the tree layout keeps its door. The API's account answer already names the address a device will
mount (`drive.webdav_url`: `https://webdav.<bd>/`).

**Converting.** One explicit verb per suite, never a side effect of an upgrade (33 nodes upgrading must not
rearrange the NAS):

```
sudo hearth drive maintenance on                       the page and the API answer 503 "Drive is being upgraded, back in a few minutes" (Retry-After 120)
sudo hearth drive convert --dry-run                    the report, nothing moved
sudo hearth drive convert [--account <email>]          the tree layout -> blobs-v1, one account at a time, as the folder's owner
sudo hearth drive fsck                                 every file row has its blob and the size matches, every blob has a row
sudo hearth drive maintenance off
```

Run it once, on one drive node (the store is shared). It takes one PostgreSQL advisory lock
(`hearth.drive.convert`) for the run, so a second node's `convert` waits `features.db.lock_wait_seconds` and then
says who holds it. Per account: the root row; a walk of the tree, folder by folder -- a directory becomes an `is_dir`
row, a file a row with a fresh uuid, its size and mtime from `stat`, and a `rename()` of the file into `blobs/`
(same filesystem: instant; 37,459 files on NFS, a few minutes); **the rows the index wrote (0.84.0) are matched by
path and kept**, so the facts, people, faces and tags survive and nothing is read again; `.Trash/` entries become
trashed rows with the time and the folder from the record; the links and the grants get their `item_id` (a share
follows a rename from now on; one whose path is gone is dropped and counted); the empty directories go; the marker
is written last. Two names in one folder that differ only by case (allowed on Linux, refused by the row model) --
the second is renamed `name (2)` and **listed**, the one name the report ever prints. A symlink or anything that is
not a file or a folder is set aside under `<root>/<id>/lost/` and counted; a person's folder named `blobs`, `tmp`
or `lost` at the top is renamed `blobs (2)` first. The report per account: folders, files, bytes, trash entries,
renames, seconds. **Resumable**: the rows of a folder are written and committed before its files are moved, so a run
cut short (a kill, a lost connection) leaves rows whose blobs are not there yet and files still in the tree -- the
next run finds the files, matches the rows, moves the bytes and goes on from there; nothing is moved twice, nothing
is orphaned.

**Back.** `sudo hearth drive convert --back [--account <email>]` is the inverse: the tree rebuilt from the rows by
`rename()` of every blob to its path, `.Trash/` and its record from the trashed rows, the marker removed, the live
rows left as the index's rows (facts kept). Both directions take `--dry-run`. **`hearth drive export <email>
<dir>`** writes an account's files as files under `<dir>` with their names from the rows, the trash under `Trash/`
-- "I want my files as files", a move away, and the rollback that needs no `--back` (for a tree account it is a
plain copy).

**fsck.** `sudo hearth drive fsck [--fix] [--account <email>] [--json]`: for every account in blobs-v1, every
file row has its blob and the size matches (`--fix` sets the row's size right and has the facts read again); every
blob has a row (an orphan is **moved to `lost/`** with `--fix`, never deleted); a write in `tmp/` older than a day is
removed with `--fix`; an entry under the account's folder that is none of the store's is counted as a stray. Counts
only, exit 1 when something is wrong. A tree account says "nothing to check".

**The sweep on a converted account** (`hearth drive index`, the nightly timer) walks nothing -- there is no tree to
walk, and the walk must never run over `blobs/` -- and reads the facts of the file rows below the current extractor
version from their blobs. The search's file source answers from the rows alone.

**Backups and a restore.** The store is archived as before (one archive a night by one member of the pool) and the
database dump runs nightly. **A drive restore needs the database and the store from the same night; the store
alone is bytes without names.** `hearth drive export` on the restored pair gives the files back as files.

## Importing

`sudo hearth drive import <email> <dir> [--into <subfolder>] [--replace] [--dry-run]` copies a directory
tree that is already on this node (rsync it over first) into the account's folder -- its top, or
`--into "Old files"`, made if missing -- keeping relative paths and modification times, and making owner
and modes what the daemon would have made (`hearth-drive:www-data`, folders `2770`, files `0660`), so
both doors read and write what came over. Symlinks are neither followed nor copied (a link may lead
anywhere), names starting with `.Trash` are the page's and are skipped, and a file that is there already
is left alone unless `--replace`, so an import can be run again after a partial one. Every skipped or
left-alone item is reported (`--verbose` lists the copied ones too), then a summary line, then the
account's usage counted afresh against its quota -- an import is not refused for going over, but it says
so (uploads are, until room is made or the quota raised). Exit 1 when something was skipped. The account
must exist (active or disabled).

```
sudo hearth drive import ann@example.com /mnt/old/ann --into "Old files"
skipped Photos/link (a symlink: not followed)
copied 312 files (248.3 MB) and 18 folders from /mnt/old/ann into ann@example.com's folder (Old files), 1 skipped
ann@example.com: now using 248.3 MB of 10 GB in 312 files
```

## The verbs

```
hearth drive status | url                     is the page's daemon answering (and the index: files, read, last sweep; how many accounts are in each layout, the last fsck); where it is served
hearth drive accounts [--json]                who has files: how many, how much, the limit, the trash (the rows of a converted account), when counted, the layout (--json) -- never a name
hearth drive quota <email> [<size>|default]   one account's limit and use
hearth drive recount [<email>]                count the folders again
hearth drive shares [<email>] [--json]        every public link
hearth drive unshare <token>                  take a public link back
hearth drive grants [<email>] [--json]        what is shared with whom
hearth drive ungrant <id>                     take back what was shared with a person
hearth drive purge                            drop what has sat in the trash longer than trash_days, and expired links (the timer)
hearth drive index [--account <email>] [--full] [--status] [--json]   the sweep (above); --status: what is indexed and read, per account
hearth drive import <email> <dir> [--into <subfolder>] [--replace]   copy a directory tree into the folder (above)
hearth drive convert [--account <email>] [--dry-run] [--back]   the tree layout -> blobs-v1 (or back): bytes under ids on the disk, the names in the rows
hearth drive maintenance on|off|status        while on, the page and the API answer 503 "Drive is being upgraded, back in a few minutes"
hearth drive fsck [--fix] [--account <email>] [--json]   the blobs against the rows; --fix sets orphans aside under lost/, drops stale tmp writes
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

`/etc/nginx/conf.d/hearth-drive.conf` (the WebDAV lock table, `dav_ext_lock_zone`; nginx is reloaded
when it changes), the site `drive.<base_domain>` with the `/dav/` location (`dav_methods PUT DELETE
MKCOL COPY MOVE`, `dav_ext_methods PROPFIND OPTIONS LOCK UNLOCK`, `alias <root>/$hearth_account/`,
`create_full_put_path`, `autoindex` for a browser's look), the internal `/_hearth/drive_blob/` location over the root
(a converted account's downloads, by `X-Accel-Redirect`; the site passes `X-Hearth-Accel: 1` to the daemon) and the
public `/s/` location (`auth_request off`, the identity headers emptied), every active account's folder on apply (so a client finds something
to mount before the first visit to the page), and the schema `drive` (quotas, shares, usage, grants, the file index,
the tree and the locks). Under the account folders of a converted account: `.hearth-layout`, `blobs/`, `tmp/`, `lost/`.
Units: `hearth-drive.service`, `hearth-drive-purge.timer`, `hearth-drive-index.timer`. Packages:
`libnginx-mod-http-dav-ext`, `libmojolicious-perl`, `libimage-exiftool-perl`, `libarchive-zip-perl`.

## Not yet

Previews; a password on a link; an upload link (write access for a visitor); writing into a folder someone
shared with you. The old `homelab-drive`
metadata is `copy-at-cutover`; its files live on NFS. The search across the files is the `search`
feature's (`docs/search.md`).

## Metrics it exposes
The **`hearth`** job (`docs/metrics-exposed.md`): the daemon answers `/metrics` -- requests by method and status
class, a latency histogram, requests in flight, `hearth_build_info` with the hearthd it runs -- and nginx serves it
to `fleet.metrics` alone as `/_hearth/metrics/drive/` on the node's default server (by address, any Host), no login.
Its own gauges, from the last `hearth drive fsck` of the whole suite (its counts are kept in `drive.settings`; 0 until
it has run once -- the doctor notes a converted account with no fsck yet): `hearth_drive_orphans` (blobs without a
row), `hearth_drive_tmp_stale` (writes in progress older than a day) and `hearth_drive_fsck_timestamp_seconds` (when
it ran). `--fix` sets the orphans aside and drops the stale writes, and the counts it records say so.
