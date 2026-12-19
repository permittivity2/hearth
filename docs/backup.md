# backup -- nightly borg backups of the suite

`hearth enable backup` installs borg, makes a passphrase (`/etc/hearth/secrets/backup.passphrase`),
initialises the repository, and ties `hearth-backup.timer` to `hearth.target`: every night at 03:00
(plus up to 30 minutes of jitter) `hearth backup run` dumps the suite's database, sends the dump,
`/etc/hearth` (config, secrets, TLS and DKIM keys) and what the enabled features keep outside the database
(the mailboxes, the calendars and address books -- a feature's `backup_paths()`) to the repository, prunes
to the keep policy and compacts. On a pool of nodes sharing one storage (a mail pool with `features.mail.vip`,
`docs/mail.md`), the shared data is archived by the node that holds the pool's vip alone -- one filesystem, one
copy; the other members archive `/etc/hearth` and the database dump as every node does.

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
2770), `/srv/hearth/drive` (hearth-drive, group www-data, 2770) and `/var/lib/radicale/collections`
(radicale) open to their group alone, and a plain `borg create` as root ends in `Permission denied`. So the
backup looks at who owns each path it archives and runs borg with those groups added for that one call
(the run's report says "read with the groups vmail, www-data"); group read covers what the services make --
Dovecot 0770/0660 under the mailbox root, the drive 2770/0660, Radicale 0750/0640 (and `hearth calendar import`
writes the same 0750/0640, so imported items read too). `hearth doctor` (as
root) notes a backed-up directory the backup still cannot open, naming it: then the directory's group or
mode on the storage side is not what the feature expects.

## Verbs

```
sudo hearth backup run      back up now
sudo hearth backup list     the archives
sudo hearth backup check    last run recent and successful? plus `borg check --repository-only`
sudo hearth backup info     repository size, paths, keep policy, schedule, last run
sudo hearth backup key      this node's ssh public key for a backup server (hearth backupserver add <this node> there takes it on stdin)
```

`hearth status` shows the last backup ("last backup 5 h ago (host-2026-12-07T03-04)") and flags a failed
run or one older than two days as a problem.

## Restoring

Hearth restores **into a directory**, never over the live system:

```
sudo hearth backup extract latest --to /srv/restore          # or an archive name from `hearth backup list`
sudo hearth backup drill                                     # the restore drill (below)
```
`extract` puts the archive's files under the directory with their original paths
(`/srv/restore/etc/hearth/...`, `/srv/restore/var/mail/vhosts/...`, `/srv/restore/var/backups/hearth/stage/hearth.pgdump`).
From there:

- **Config and secrets:** copy what you need from `etc/hearth` back into `/etc/hearth`, then `sudo hearth apply`.
- **Mailboxes:** stop Dovecot, copy `var/mail/vhosts/<domain>/<user>` into place (owner `vmail`), start it.
- **The database:** `sudo -u postgres pg_restore --clean --if-exists -d hearth <dir>/var/backups/hearth/stage/hearth.pgdump`
  (on the database node, with the suite's daemons stopped), then `sudo hearth apply`.

**The drill** -- backups nobody has read back are a hope, not a plan. `hearth backup drill` extracts the
latest archive into a scratch directory under the stage, runs `pg_restore --list` on the database dump (it
must be readable and list its objects), counts the config files, removes the scratch directory, and records
the result (`hearth backup check` notes a missing or failed drill). Run it after the first backup and now and
then; it needs free disk for one copy of the archive.
