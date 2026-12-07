# backup -- nightly borg backups of the suite

`hearth enable backup` installs borg, makes a passphrase (`/etc/hearth/secrets/backup.passphrase`),
initialises the repository, and ties `hearth-backup.timer` to `hearth.target`: every night at 03:00
(plus up to 30 minutes of jitter) `hearth backup run` dumps the suite's database, sends the dump,
`/etc/hearth` (config, secrets, TLS and DKIM keys) and the mailboxes to the repository, prunes to the keep
policy and compacts.

**Keep a copy of the passphrase somewhere else.** Without it the repository cannot be read.

```yaml
features:
  backup:
    enabled: true
    repository: /var/backups/hearth/borg      # a local path, or ssh://backup@host:22/./hearth
    keep: { daily: 14, weekly: 8, monthly: 12 }
    paths: [/srv/wiki]                        # extra paths; /etc/hearth and the mailboxes are always included
    schedule: "*-*-* 03:00:00"                # systemd OnCalendar (a drop-in on the shipped timer)
    compression: zstd
```

For an `ssh://` repository, root's SSH key must be accepted by the target (`BORG_RSH='ssh -o
BatchMode=yes'`); the target needs borg installed. A local path on the same disk protects against mistakes,
not against losing the machine: put the repository on another host or a mounted volume.

The passphrase reaches borg through its environment, never a command line. The database is dumped with
`pg_dump -Fc` as the postgres superuser on a local cluster, or over the network with the suite's
credentials for a remote one.

## Verbs

```
sudo hearth backup run      back up now
sudo hearth backup list     the archives
sudo hearth backup check    last run recent and successful? plus `borg check --repository-only`
sudo hearth backup info     repository size, paths, keep policy, schedule, last run
```

`hearth status` shows the last backup ("last backup 5 h ago (host-2026-12-07T03-04)") and flags a failed
run or one older than two days as a problem.

## Restoring

Hearth does not restore for you yet. With the passphrase in `BORG_PASSPHRASE`:
`borg list <repository>`, `borg extract <repository>::<archive> etc/hearth var/mail/vhosts`, and
`pg_restore -d hearth <stage>/hearth.pgdump` for the database.
