# webdav -- the drive's files as a share, served by Hearth

`hearth enable webdav` (needs `drive` enabled on the node; it runs where the drive runs) serves every
account's files as a **WebDAV share at `https://webdav.<base_domain>/`**: what Windows Explorer, macOS
Finder, GNOME Files, KDE Dolphin and the file managers on Android and iOS mount, with the account's address
and **an app password, the account password or a personal API token** as the password (an account with a
second factor: an app password, `docs/login.md` "App passwords" -- its main password stops working here after a grace). It is Hearth's own daemon
(`hearth-webdav.service`, a small Mojolicious application, user `hearth-drive`, `127.0.0.1:8088`) over the
drive's row model: the names and the tree are the rows in the realm's database, the bytes are blobs under
`<root>/<account id>/` (`docs/drive.md`, "The layout on disk"). Nothing of it is nginx's `dav` module any
more; the old address `https://drive.<base_domain>/dav/` keeps answering, proxied to the same daemon, so what
people mounted before keeps working.

```
features:
  webdav:
    enabled: true
    listen: http://127.0.0.1:8088   # where the daemon listens (loopback; nginx proxies to it)
```

The drive's settings are the share's: `features.drive.root` (where the blobs are), `max_file_mb` (the biggest
file a PUT may send, nginx's `client_max_body_size` on the site), `quota` and `drive.quotas` (what an account
may hold; a PUT that would go over is refused with `507 Insufficient Storage` before its bytes are kept, and
Finder's free-space figure comes from the same numbers), `trash_days` (what a DELETE over WebDAV sits in the
trash for, like the page's).

## Mounting it

The address is `https://webdav.<base_domain>/`, the user name the account's address, the password an **app password**
of scope files (the account page, *App passwords*: one for each device, shown once, revocable on its own, never a
sign-in; required of an account with a second factor once the grace is over), the account password where no app
passwords are required, or a personal API token (the account page, *Tokens*: a token of its own for each device means the
device never holds the password, can be revoked on its own, and a `read` token mounts **read-only** -- writes
answer `403 this token may only read`).

- **Windows** -- File Explorer, *This PC*, *Map network drive*, the address above; or `net use Z:
  https://webdav.<base_domain>/ /user:you@<base_domain>` and the password at the prompt. Windows asks `OPTIONS`
  and `PROPFIND` without credentials first and sends them after the 401; it locks a file before it writes it
  (a `LOCK` on a name that does not exist yet makes an empty file, which its `PUT` then fills).
- **macOS** -- Finder, *Go*, *Connect to Server*, the address above. Finder writes `._name` and `.DS_Store`
  files beside yours; the share keeps and lists them (the page and the API hide them), and composed and
  decomposed spellings of an accented name are one name (Finder sends decomposed UTF-8).
- **GNOME Files, KDE Dolphin** -- *Other Locations*, `davs://webdav.<base_domain>/`.
- **Linux, as a file system** -- `davfs2` (`sudo apt install davfs2`; `dnf install davfs2` on Fedora/RHEL), a mount
  point, then `sudo mount -t davfs https://webdav.<base_domain>/ /mnt/<name> -o uid=$(id -u),gid=$(id -g)` (the
  `uid`/`gid` make the files yours, not root's); the mount asks for the user name and password, or reads them from
  `/etc/davfs2/secrets` (mode 0600), never from the command line. The drive's "Sync to a device" page shows these
  lines with the realm's own address filled in.
- **Android** -- a file manager with WebDAV (Solid Explorer, Cx File Explorer, Material Files, ...), the
  address above. **iOS** -- the Files app has no WebDAV of its own; Documents by Readdle, FE File Explorer and
  the like mount it.
- **A script** -- `curl -n -X PROPFIND -H 'Depth: 1' https://webdav.<base_domain>/Work/` with `~/.netrc`
  (mode 0600), or `cadaver https://webdav.<base_domain>/`. For anything more than copying files, the API's
  drive abilities and hearth-cli (`docs/api.md`) are the better door: they know ids, shares and the trash.

The page's *Sync to a device* (`drive.<base_domain>/sync`) shows the address and these steps.

## What it speaks

RFC 4918 class 1 and 2 (`DAV: 1, 2`, `MS-Author-Via: DAV`), everything an ordinary client uses:

- **PROPFIND** at depth 0 and 1 (`Depth: infinity`, and a request without a Depth, is refused with 403 and
  `propfind-finite-depth`, as nginx did: a whole tree at once is what a sync client does one folder at a
  time). `allprop`, `propname` and named properties; an unknown property comes back in a second `propstat`
  with 404. The properties: `displayname`, `resourcetype`, `getcontentlength`, `getlastmodified` (RFC 1123),
  `getetag` = `"<blob uuid>-<mtime>"` (a new upload is a new blob, so the tag changes whenever the bytes do),
  `getcontenttype`, `creationdate`, `supportedlock`, `lockdiscovery`, and on the collection asked about
  `quota-used-bytes` and `quota-available-bytes` (RFC 4331; `available` is left out when the account has no
  limit). Everything the account has is listed, dot names included.
- **PROPPATCH** answers 207 with every property accepted and **stores nothing** -- Finder and Windows set
  their own timestamps and attributes and are content with the answer.
- **MKCOL** (405 on a name that is taken, 409 when the folder above is missing, 415 with a body).
- **GET and HEAD**: the daemon decides and names the file (`Content-Type`, `ETag`, `Last-Modified`,
  `Content-Disposition: inline`) and hands nginx the blob with `X-Accel-Redirect` to the site's internal
  `/_hearth/blob/` location over the root, so **ranges, resumes and sendfile are nginx's**; the `ETag` stays the
  daemon's, the one PROPFIND gave. An **encrypted** blob (`features.drive.encrypt`, `docs/drive.md` "Encryption at
  rest") is streamed by the daemon instead, decrypted as it goes, ranges by the chunks. A GET on a folder is a plain
  HTML listing.
- **PUT** streams the body into the store's `tmp/` as it arrives (encrypted on the way when the drive encrypts) and
  renames it into place when it is whole;
  `Content-Length` is checked against the quota first (507) and against `max_file_mb` (413); 201 for a new
  name, 204 for a replaced one, 405 on a folder, 409 into a folder that is not there.
- **DELETE goes to the trash** (the page's *Trash* shows it, *Restore* brings it back; it is gone for good
  after `trash_days`). nginx's door deleted for good; a Finder mis-drag is recoverable now.
- **COPY** (a new row and a real copy of the bytes; `Depth: 0` copies a folder without its contents) and
  **MOVE** (a row update: instant, whatever the size), both with `Overwrite: T|F` (412 when F and something
  is there), 409 when the destination's folder is missing, 403 into itself or onto itself. The destination
  is always inside the same account: a credential opens one share.
- **LOCK and UNLOCK**: exclusive write locks (a shared lock is answered 403), `Depth: 0` or `infinity`, kept
  in the database and so **shared by every node of a drive pool** (nginx's lock table was per node: a file
  locked on one node was free on the next). The timeout asked for is honoured up to 3600 seconds, 600 when
  none is asked; a `LOCK` without a body and the token in `If:` refreshes. The lock token comes back in
  `Lock-Token` and in the `lockdiscovery` body as `opaquelocktoken:<uuid>`. A write to a locked resource --
  PUT, DELETE, MOVE, PROPPATCH, a COPY onto it, a MKCOL or PUT inside a locked folder -- needs the token in
  the `If:` header, `(<opaquelocktoken:...>)` or the tagged form `<https://.../path> (<...>)`; without it the
  answer is 423. An `If:` header whose conditions all fail (a token that is no lock here, an etag that
  differs) is 412. An `UNLOCK` with a token that is not held on that resource is 409.

Names are percent-decoded, UTF-8 and **normalised to NFC** on the way in; `..`, `.`, control characters and
names over 1,024 characters are refused (400); names in a folder are unique without regard to case, the way
Finder and Explorer assume. Every error answer is a short plain-text line.

## Who is asking

Every request carries HTTP Basic (the clients send it every time), and the daemon decides itself -- the site
has no `auth_request`:

1. If the password is shaped like an API token (`docs/api.md`, "Tokens"), the identity store resolves it:
   a personal token, a sign-in token or an admin token of an active account opens that account's share;
   a `read` token makes it read-only. `Authorization: Bearer <token>` works too.
2. Else the address and password go to the login service's `/auth`, exactly as nginx's door did: the login
   checks the password (its ten-minute check cache), **throttles** failures per account and per client (a
   throttled sign-in is passed on as 429 with `Retry-After`) and audits.

The answer is **cached for 60 seconds per client address and credential**, keyed by a SHA-256 of the two --
the credential itself is never kept -- so Finder's PROPFIND storm is not a sign-in storm. A credential that
opens nothing is answered `401` with `WWW-Authenticate: Basic realm="<base_domain>"` and one journal line,
`webdav sign-in failed for <address> from <client>` (what was typed is one word; the client's address is the
last word), which the badips feature counts: **20 in 10 minutes bans the client for an hour**
(`hearth-webdav-failed`, `docs/badips.md`). A suspended account stops at the next cache miss, within a minute.
nginx keeps a request-rate limit on the site (`hearth_webdav`: 50 a second per client with a burst of 200;
`docs/web.md`, "Rate limits"), answered 429 before the daemon sees the call.

## The old door

With `webdav` enabled on a node, the drive site's `/dav/` location is proxied to the daemon (nginx tells it
with `X-Hearth-Prefix: /dav`, so every href it writes carries the prefix, and a `Destination` or a tagged
`If:` under `/dav/` is understood). A mount made against `https://drive.<base_domain>/dav/` keeps working,
with the trash and the shared locks of this door. Without the feature on the node, `/dav/` answers
`503 WebDAV is served by the webdav feature: sudo hearth enable webdav`: nginx's `dav` module, which served the
names on the disk until 0.98, is gone with the names (`docs/drive.md`, "The layout on disk"), and
`libnginx-mod-http-dav-ext` is no longer among the drive's packages.

An account whose folder is still in the old tree layout (a realm upgraded from 0.98 that never ran `hearth drive
convert`) is answered `503 this account's files have not been converted yet` with `Retry-After: 600` -- the page
and the API say the same of it; `hearth webdav status` and the doctor count such accounts.

## The verbs and the doctor

`hearth webdav status | url` (`Hearth::Daemon`'s two): is the daemon answering, which hearthd, is its database
there, and how many accounts are not converted. `hearth doctor` reports: the drive or web feature missing on
the node (a problem); accounts in the old layout (a note).
`GET /healthz` on the daemon answers `{ ok, hearthd, db, root, unconverted }`.

## What hearth writes

The site `webdav.<base_domain>` (`docs/web.md`: every method proxied to `127.0.0.1:8088`, `client_max_body_size`
from the drive's `max_file_mb`, `proxy_request_buffering off`, the request limit, and the one internal location
`/_hearth/blob/` with `alias <root>/`, `etag off` and the daemon's `ETag` added back -- the same block the drive
site carries, rendered by `Hearth::Drive::Store::blob_location`), the `/dav/` location on the drive site, a drop-in
`/etc/systemd/system/hearth-webdav.service.d/hearth-root.conf` when `features.drive.root` is not the default (the
unit runs with `ProtectSystem=strict` and may write under the root alone), `RequiresMountsFor=` on shared storage,
and the badips rule. The daemon runs as `hearth-drive` in group `www-data`, like the drive's, so both daemons read
and write the same blobs (the directories `2750`, the blobs `0640`: nginx reads them, nobody but the daemons writes).

## Metrics it exposes

`/metrics` on the daemon, through nginx for the metrics node alone (`docs/metrics-exposed.md`): the request
counters every Hearth daemon has (`hearth_http_requests_total{app="webdav",method=...}` -- PROPFIND, MKCOL,
MOVE and COPY are labelled as themselves), plus `hearth_webdav_signin_failed_total` and
`hearth_webdav_locks_total`.

## Not yet

Shared locks (every real client takes exclusive ones); `Depth: infinity` PROPFIND; properties set by PROPPATCH
being stored; a per-account switch to turn the share off. The bare daemon does not answer `Expect: 100-continue`
itself (Mojolicious does not); nginx, which always fronts it, answers the `100 Continue` and never passes the
header on -- so only a tool aimed straight at `127.0.0.1:8088` sees the difference (litmus' `http` suite).
