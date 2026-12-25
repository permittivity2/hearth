# backup -- nightly borg backups of the suite

`hearth enable backup` installs borg, makes a passphrase (`/etc/hearth/secrets/backup.passphrase`),
initialises the repository, and ties `hearth-backup.timer` to `hearth.target`: every night at 03:00
(plus up to 30 minutes of jitter) `hearth backup run` dumps the suite's database, sends the dump,
`/etc/hearth` (config, secrets, TLS and DKIM keys) and what the enabled features keep outside the database
(the **stores**: the mailboxes, the drive, the calendars and address books -- a feature's `backup_paths()`) to
the repository, prunes to the keep policy and compacts. On a pool of nodes sharing one storage (a mail pool with
`features.mail.vip`, `docs/mail.md`), the shared data is archived by the node that holds the pool's vip alone --
one filesystem, one copy; the other members archive `/etc/hearth` and the database dump as every node does. A
shared store with no vip to say who is live (the drive pool is multi-active) is archived by **whichever member
runs first that night**: the store itself carries the claim (below, "One archive a night").

**One archive per run, and one per store root cannot read.** The **root archive** `<host>-<stamp>`
(`node1-2026-12-19T03-04-11`) holds `/etc/hearth`, the stage with the database dump, the extra `paths` and
every store root reads itself -- on a single node, everything. A store on shared storage that root cannot
open (below) is archived on its own as `<host>-<store>-<stamp>` -- `node1-mail-2026-12-19T03-04-11`,
`node1-drive-...`, `node1-calendar-...` (the store is named after its feature) -- by borg running as the
store's owner. One repository holds every series; `prune` runs per series with borg's archive glob
(`-a 'node1-mail-*'`, the root series by its date pattern), `compact` once. The state and the doctor know
each series: a store whose archive failed is a problem that names it (`the last backup of the mail store (read
as vmail) failed ...`), and the run itself reports one line per archive (`archive node1-mail-2026-... read as
vmail (12.3 MB new)`); a store that fails does not stop the others, the run ends non-zero if any did.

**Keep a copy of the passphrase somewhere else.** Without it the repository cannot be read.

```yaml
features:
  backup:
    enabled: true
    repository: /var/backups/hearth/borg      # a local path, or ssh://backup@host:22/./hearth
    keep: { daily: 14, weekly: 8, monthly: 12 }
    paths: [/srv/wiki]                        # extra paths; /etc/hearth, the mailboxes (on the vip holder of a mail pool) and the calendars are always included
    schedule: "*-*-* 03:00:00"                # systemd OnCalendar (a drop-in on the shipped timer)
    compression: zstd
```

**A remote repository is where backups belong:** a local path on the same disk protects against mistakes, not
against losing the machine. Another Hearth node with the **backupserver** feature receives them with no hand
work (`docs/backupserver.md`): `sudo hearth backup key` here prints the node's ssh public key (made if
missing); `sudo hearth backupserver add <this node>` there, with that line on stdin, prints the URL for
`repository:`; then `sudo hearth apply` initialises it and `sudo hearth backup run` fills it. borg goes over
ssh as root with hearth's own identity, `/etc/hearth/backup/id_ed25519` (root-owned, 0600, used with `-i` and
`IdentitiesOnly=yes`), and hearth's own `/etc/hearth/backup/known_hosts` (`BORG_RSH` carries `-o BatchMode=yes
-o StrictHostKeyChecking=accept-new`): the first contact pins the server's host key, a changed key is refused.
Both live under `/etc/hearth` on purpose: they are in the config backup, and the fleet listener that answers
`hearth fleet status|doctor` cannot see root's home (`ProtectHome=yes`) -- a key in `/root/.ssh` made every
node's row say "no ssh key" while the nightly backup worked. **Nodes wired before 0.67** used root's own
`/root/.ssh/id_ed25519`: the next `hearth apply` (or `hearth backup key`) copies it and its `.pub` to the new
place and says so once; root's files are copied, never moved or edited, and the backup server needs nothing --
it knows that key already. Any other ssh target works too: it needs borg installed and the node's key in the
account's `authorized_keys`. Hearth never edits a person's `~/.ssh/authorized_keys`.

The passphrase reaches borg through its environment, never a command line. The database is dumped with
`pg_dump -Fc` as the postgres superuser on a local cluster, or over the network with the suite's
credentials for a remote one (the suite's role is a member of `pg_read_all_data` since 0.62.1, so the dump
reads the schemas other roles own -- `pdns`, `badips` -- too; before, a remote dump failed on them).
`postgresql-client` comes with the feature, so a node without PostgreSQL of its own (the suite's database
on a Patroni trio, reached through a `database:` block) dumps it too; before, the nightly run failed there
with "Can't exec pg_dump".

## Shared storage

On a pool the data sits on a share bind-mounted into unprivileged containers (`docs/redundancy.md`), and
there the container's root is an ordinary foreign user to the storage server: `/var/mail/vhosts` (vmail,
2770, and Dovecot makes its per-domain directories under it **2700**), `/srv/hearth/drive` (hearth-drive:www-data 2750,
group www-data, 2770) and `/var/lib/radicale/collections` (radicale, 0770) are closed to it, and a plain
`borg create` as root ends in `Permission denied`. **Groups do not help:** a storage server exporting with
`manage-gids` (the usual NFS setting) ignores the supplementary groups a client sends and honours only the
uid and the primary gid of the request, and Dovecot's 2700 domain directories shut even the primary group
out. The one credential that always reads a store is **its owner's uid** -- that is how the daemon itself
reads it. So the backup probes each store as root (its root and the first directory below it) and, for a
store root cannot open, runs `borg create` **as the store's owner**: its uid and primary gid, no other groups
(`setpriv --reuid <uid> --regid <gid> --clear-groups`), the pinned users of `docs/redundancy.md` -- vmail
5000, radicale 5002, hearth-drive 5003 with group www-data -- into an archive of that store's own,
`<host>-<store>-<stamp>`. A store root reads goes into the root archive as always.

What the owner-run borg gets, with no secret on any command line: the passphrase through the environment as
for root; `BORG_RSH` pointing ssh (`-i`, `IdentitiesOnly=yes`, `UserKnownHostsFile`) at **per-run copies** of
`/etc/hearth/backup/id_ed25519` and `known_hosts` in a fresh 0700 directory of that user's,
`/run/hearth/backup/<uid>/` (tmpfs; removed after the run, failure or not -- `/etc/hearth/backup` itself stays
root's, 0700); and borg's cache and config directories **per uid and kept between runs**:
`/var/cache/hearth/backup/<uid>` (the files and chunks cache -- a fresh cache every night would re-read every
mailbox) and `/var/lib/hearth/backup/borg-<uid>` (borg's security record of the repository), both 0700, that
user's. A store read as its owner needs an **ssh repository**: a local repository is root's alone and borg as
another user could not write it -- the doctor says so as a problem, and the run records it as that store's
failure while the root archive is still made. `hearth doctor` (as root) also probes each such store **as its
owner** (its root and one level below) and notes one that does not open: `cannot read /var/mail/vhosts as its
owner vmail: ...` -- then the owner or mode on the storage side is not what the feature expects. `hearth backup
run --dry-run` prints what would be archived as whom.

### One archive a night

Three members of a drive pool mount the same share, and left alone each would archive it -- three copies of
the same files on the backup server every night, and a 64 GB backup server full of them inside a week (the
production suite's first Hearth night: 36.5 + 14.7 + 11.0 GB of one 36 GB store before the disk ran out). So
a shared store carries its own claim: `<store>/.hearth-backup`, one line of JSON written **as the store's
owner** (the pinned uid is the same on every member, so every member can read and write it), saying which
host started the archive and when it finished. Before archiving a shared store a member reads the claim: another
host's finish inside the last 44 hours, or another host's start inside the last 4 hours with no end, and this
member leaves the store alone -- its series is recorded as `skipped` with the reason (`drive store: archived by
node57 3 h ago (node57-drive-2026-...) -- not archived here`), which the doctor and `hearth backup check` count as
done, and `hearth backup status` shows as `drive (by node57)`. Its own claim never stops it (a re-run), a claim
that says `failed` stops nobody, and a claim older than the window (the usual archiver missed a night) means
the first member of the next night takes over: a dead member costs one night. The window is longer than a day
on purpose: the member that archived the store last night keeps it tonight whatever the timers' jitter says,
so the store's history stays in ONE repository -- each member has its own, and a different winner each night
would mean a full copy of the store in each of them. `features.backup.shared_once: false`
archives on every member regardless (for a pool whose members do not in fact share the store, `storage: local`
is the right setting instead). A store with a vip (the mail pool) is offered for backup by the holder alone,
so the claim is belt and braces there.

## Verbs

```
sudo hearth backup run      back up now (one line per archive: "archive node1-2026-... (3.1 MB new)", "archive node1-mail-2026-... read as vmail (12.3 MB new)")
sudo hearth backup list     the archives: ARCHIVE, STORE (root, mail, drive, calendar; `-` for an archive this host did not make), WHEN
sudo hearth backup check    last run recent and successful, every series? plus `borg check --repository-only`
sudo hearth backup info     repository size, paths, the stores read as their owners, keep policy, schedule, last run
sudo hearth backup key      this node's ssh public key for a backup server (hearth backupserver add <this node> there takes it on stdin)
```

`hearth status` shows the last backup ("last backup 5 h ago (host-2026-12-07T03-04 + mail)") and flags a
failed run (any series) or one older than two days as a problem.

**On the admin page.** `login.<base_domain>/admin/features/backups` (`docs/login.md`) shows, per node that runs the
feature, what the node's `hearth fleet requests run` recorded a minute ago (`docs/fleet.md`, "Admin requests"): the last
run -- when, the root archive's name, whether every series succeeded (and the error when not), how many bytes were new
-- the repository, how many archives it held after the last prune (counted by one `borg list` at the end of each run and
kept in the state since 0.89.0), and when `hearth-backup.timer` fires next. All of it comes from the state file
`hearth backup run` writes (`/var/lib/hearth/backup.yml`) and systemd; the facts never run borg, so a backup server
across the network is asked nothing every minute. **Back up now** queues a `backup.run` request for that node alone;
its next worker run does what `hearth backup run` does and records the report -- or the lines and the errors, when a
series failed -- as the request's result.

## Restoring

Hearth restores **into a directory**, never over the live system:

```
sudo hearth backup extract latest --to /srv/restore          # the newest root archive; or any archive name from `hearth backup list`
sudo hearth backup extract node1-mail-2026-12-19T03-04-11 --to /srv/restore-mail    # a store's archive, by name
sudo hearth backup drill                                     # the restore drill (below)
```
`extract` puts the archive's files under the directory with their original paths
(`/srv/restore/etc/hearth/...`, `/srv/restore/var/backups/hearth/stage/hearth.pgdump`; a store archive:
`/srv/restore-mail/var/mail/vhosts/...`). `latest` is the newest **root** archive -- the one with the config
and the database dump; a store archived on its own is extracted by its name. From there:

- **Config and secrets:** copy what you need from `etc/hearth` back into `/etc/hearth`, then `sudo hearth apply`.
- **Mailboxes:** stop Dovecot, copy `var/mail/vhosts/<domain>/<user>` into place (owner `vmail`), start it.
- **The database:** `sudo -u postgres pg_restore --clean --if-exists -d hearth <dir>/var/backups/hearth/stage/hearth.pgdump`
  (on the database node, with the suite's daemons stopped), then `sudo hearth apply`.
- **The drive:** the store is bytes under ids and the names are rows (`docs/drive.md`, "The layout on disk"), so a
  drive restore needs **the database and the store from the same night**: restore the dump, copy
  `srv/hearth/drive/<account id>/` into place (owner `hearth-drive:www-data`, `2750`, the blobs `0640`), then
  `sudo hearth drive fsck` says whether every row has its blob; `sudo hearth drive export <email> <dir>` gives the
  files back as files from the restored pair. The store alone is bytes without names.

**The drill** -- backups nobody has read back are a hope, not a plan. `hearth backup drill` extracts the
newest root archive into a scratch directory under the stage, runs `pg_restore --list` on the database dump (it
must be readable and list its objects), counts the config files, removes the scratch directory, and records
the result (`hearth backup check` notes a missing or failed drill). Run it after the first backup and now and
then; it needs free disk for one copy of the archive.
