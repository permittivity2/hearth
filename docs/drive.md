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
```

A `root` other than the default gets a systemd drop-in (`hearth-drive.service.d/hearth-root.conf`,
`ReadWritePaths=`), because the unit is `ProtectSystem=strict`. Put the root on the volume with the room
(the mailboxes' volume, say); the backup feature archives it (`backup_paths`), and
`hearth account deprovision --purge` removes the account's folder. `hearth forget drive` leaves the
files alone unless `--data`. Like the calendar, the files are on this node: run `drive` on one node.

## The verbs

```
hearth drive status | url          is the page's daemon answering; where it is served
hearth drive accounts [--json]     who has files: how many, how much, per account -- never a name
```

## What hearth writes

`/etc/nginx/conf.d/hearth-drive.conf` (the WebDAV lock table, `dav_ext_lock_zone`; nginx is reloaded
when it changes), the site `drive.<base_domain>` with the `/dav/` location (`dav_methods PUT DELETE
MKCOL COPY MOVE`, `dav_ext_methods PROPFIND OPTIONS LOCK UNLOCK`, `alias <root>/$hearth_account/`,
`create_full_put_path`, `autoindex` for a browser's look), and every active account's folder on apply
(so a client finds something to mount before the first visit to the page). Packages:
`libnginx-mod-http-dav-ext`, `libmojolicious-perl`.

## Not yet

Quotas (nothing stops a folder from filling the volume but `max_file_mb` per file), a trash, sharing a
file or folder by link, previews, a search across the files (REWRITE-PLAN §H: `search` is rebuilt on
the new side). The old `homelab-drive` metadata is `copy-at-cutover`; its files live on NFS.
