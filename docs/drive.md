# drive -- files, one folder per account

`hearth enable drive` (needs `identity`, `login` and `web` enabled) gives every account a folder at
`drive.<base_domain>`, with two doors to the same files:

- **The page** -- `https://drive.<base_domain>/`, behind the login: browse, upload (several files at
  once), download, folders, rename, delete. A small Mojolicious daemon of Hearth's own
  (`hearth-drive.service`, user `hearth-drive`, `127.0.0.1:8083`).
- **WebDAV** -- `https://drive.<base_domain>/dav/`, served by **nginx itself** (its `dav` module plus
  `dav-ext` for PROPFIND and locks), with **email + password the HTTP way**: Windows Explorer ("Map
  network drive"), macOS Finder ("Connect to Server"), GNOME Files and Dolphin (`davs://`), Android and
  iOS file managers mount it. nginx asks the login service (`/auth`, `docs/web.md` `auth: basic`) and
  serves `<root>/<account id>/` as the share; nothing but nginx and the login service sees the password.
  The page's "Sync to a device" shows the address.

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
    quota: 0                         # everyone's folder limit: 10G, 500M, 0 = unlimited (the default)
```

## Quotas

`features.drive.quota` is everyone's limit; `hearth drive quota <email> <size>` sets one account's
(`10G`, `500M`, `0` for unlimited; `default` goes back to the common one), stored in `drive.quotas`
(schema `drive`, migration 001, owned by the account). It holds for **both doors**: the page refuses
an upload that would take the folder over (and says so; the others in the same batch still go), and
every WebDAV request is checked by the daemon first -- nginx's `auth_request` goes to the daemon's
`/dav-auth`, which asks the login service who it is and, for a `PUT`, whether the bytes fit; over the
limit the client gets **507 Insufficient Storage** (only that: any other 403 under `/dav/` stays a 403).
Replacing a file counts its old size first. A client that streams an upload without saying its size
(chunked) is let in while the folder has room and refused once it is full, so one such upload can
overshoot the quota by its own size. What a folder uses is a walk of it, remembered for a minute and
bumped by what is written meanwhile, so the check is cheap; a folder with hundreds of thousands of
files makes that walk, and the page, slow. The page shows "Using 1.2 GB of 10 GB".

```
sudo hearth drive quota ann@example.com          ann@example.com: limit 10 GB (the default), used 1.2 GB in 312 files
sudo hearth drive quota ann@example.com 50G      raise one account
sudo hearth drive quota ann@example.com default  back to the common limit
```

A `root` other than the default gets a systemd drop-in (`hearth-drive.service.d/hearth-root.conf`,
`ReadWritePaths=`), because the unit is `ProtectSystem=strict`. Put the root on the volume with the room
(the mailboxes' volume, say); the backup feature archives it (`backup_paths`), and
`hearth account deprovision --purge` removes the account's folder. `hearth forget drive` leaves the
files alone unless `--data`. Like the calendar, the files are on this node: run `drive` on one node.

## The verbs

```
hearth drive status | url          is the page's daemon answering; where it is served
hearth drive accounts [--json]     who has files: how many, how much, the limit, per account -- never a name
hearth drive quota <email> [<size>|default]   one account's limit and use
```

## What hearth writes

`/etc/nginx/conf.d/hearth-drive.conf` (the WebDAV lock table, `dav_ext_lock_zone`; nginx is reloaded
when it changes), the site `drive.<base_domain>` with the `/dav/` location (`dav_methods PUT DELETE
MKCOL COPY MOVE`, `dav_ext_methods PROPFIND OPTIONS LOCK UNLOCK`, `alias <root>/$hearth_account/`,
`create_full_put_path`, `autoindex` for a browser's look), and every active account's folder on apply
(so a client finds something to mount before the first visit to the page). Packages:
`libnginx-mod-http-dav-ext`, `libmojolicious-perl`.

## Not yet

A trash, sharing a file or folder by link, previews, a search across the files (REWRITE-PLAN §H: `search` is rebuilt on
the new side). The old `homelab-drive` metadata is `copy-at-cutover`; its files live on NFS.
