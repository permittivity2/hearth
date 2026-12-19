# backupserver -- the machine the fleet's backups go to

`hearth enable backupserver` makes this machine receive the other nodes' backups: borg is installed,
a system account (`hearth-backups`, no password -- the nodes' ssh keys sign in) is made, and one borg
repository per node lives under `/srv/hearth/backups/<node>`. The nodes push with the backup feature
as before (`docs/backup.md`); this is the receiving half that used to be done by hand ("root's key
must be accepted; borg installed").

sshd is the system's: hearth writes the account's `authorized_keys` and nothing else.

## One key, one repository

`authorized_keys` is written whole by hearth from its record of the nodes
(`/etc/hearth/backupserver/nodes.yml`, so it is in the config backup), one line per node:

```
command="borg serve --restrict-to-repository /srv/hearth/backups/node-a",restrict ssh-ed25519 AAAA... node-a
```

`command=` means the key can only ever run that one program: borg's server half, told to serve one
repository and to refuse any other path. `restrict` turns off everything else ssh could offer -- no
shell, no port forwarding, no agent, no pty. So the key a node holds reaches that node's repository and
nothing else: an attacker who takes a node can spoil that node's own backups, but cannot read, alter or
delete another node's. The passphrase that encrypts a repository stays on the node that owns it (keep
a copy elsewhere, as `docs/backup.md` says): this machine stores what it cannot read.

An edited `authorized_keys` is a problem for `hearth status` and `hearth doctor`; `hearth apply`
rewrites it from the record.

## Config

```yaml
features:
  backupserver:
    enabled: true
    root: /srv/hearth/backups      # one directory per node under it; the account's home
    user: hearth-backups           # the account the nodes ssh in as
    keep_free_mb: 2048             # status and doctor warn under this much free space
    host: 203.0.113.9              # the address in the URLs `add` prints (default: this node's fleet address -- its fleet.nodes entry -- else its first global address)
    allow: [203.0.113.0/24]        # who may ssh in for borg (default: every address in fleet.nodes); 22/tcp opens to them in the firewall
    storage: auto                  # local | shared | auto: is root on storage other machines share (below)
```

Put `root` on the disk meant for backups (a mounted volume, another pool). It must be the real path,
not a symlink: borg compares the repository path literally with the one in `authorized_keys`.

`storage: local | shared | auto` (default `auto`) says whether `root` is on storage other machines share
(`Hearth::Storage`, `docs/redundancy.md`): `auto` looks at what is mounted there (a network or cluster filesystem
counts), `shared` forces it, `local` forces it off. sshd serves the repositories -- there is no unit of Hearth's to
hang a `RequiresMountsFor=` on -- so the guard is the doctor's: `storage: shared` with nothing mounted at `root` is a
problem (*is to be shared but sits on the root filesystem*), and `hearth apply` refuses to make the root there; on
shared storage the account must own the repositories with one uid on every machine (`hearth-backups` is made with
uid **5004** where that is free; the doctor says when the root is owned by another, with the fix). A pool of backup
servers on one shared root is then a matter of the nodes' `features.backup.repository` URLs: one receiving machine
at a time per repository, as borg wants.

borg arrives over ssh as the node's root (with hearth's own key, `/etc/hearth/backup/id_ed25519` since 0.67; a
node wired with root's `~/.ssh` key before copies it there on its next apply and keeps working), so the firewall
feature opens **22/tcp to the nodes that back up here**:
the networks in `allow` when set, else every address in `fleet.nodes` -- on top of its own ssh rule for the admin
networks. Without either, nothing extra: the admin networks reach ssh already (a one-node suite).

## A new node, in three steps

On the node (backup enabled there; `sudo hearth enable backup` if not):

```
sudo hearth backup key                     # the node's ssh public key (/etc/hearth/backup/id_ed25519), made if missing; one line on stdout
```

Here, with that line on stdin:

```
sudo hearth backupserver add node-a        # makes the empty repository directory and the key line; prints the URL
```

On the node again, in `/etc/hearth/config.d/backup.yml`, then apply and run:

```yaml
features:
  backup:
    repository: ssh://hearth-backups@203.0.113.9/./node-a
```
```
sudo hearth apply                          # initialises the repository over ssh, with the node's passphrase
sudo hearth backup run
```

From a third machine the first two steps are one pipe:
`ssh node-a 'sudo hearth backup key' | ssh backups 'sudo hearth backupserver add node-a'`.

The node's first contact pins this machine's host key in its `/etc/hearth/backup/known_hosts`; a
changed host key is refused from then on (a rebuilt backup server: remove its line there). A
reinstalled node has a new key: `hearth backupserver add node-a` again replaces the key and keeps the
repository.

The nodes must reach port 22 here. With the firewall feature on this machine, that means their
addresses are in `features.firewall.trusted_nets` or `admin_nets`.

## Verbs

```
sudo hearth backupserver status [--json]        nodes, each repository's size and last backup, free space (exit 1 on a problem)
hearth backupserver nodes [--json]              the nodes allowed to push and their key fingerprints
sudo hearth backupserver add <node>             the node's public key on stdin; prints the repository URL
sudo hearth backupserver remove <node> [--data] the key goes at once; the repository stays unless --data
sudo hearth backupserver check                  borg check --repository-only on every repository, as the backups user
```

`hearth status` shows "2 nodes, 3.0 GB, 20.0 GB free; newest backup 5 h ago". For `hearth doctor`,
free space under `keep_free_mb` and a drifted `authorized_keys` are problems, and so are sshd
settings that would keep the nodes out (`AllowUsers` without the account, `PubkeyAuthentication no`);
a node whose repository has not changed in two days is a note ("no backup from node-a for 3 days" --
the node's own doctor says why its backup failed).

Freshness is read from the repository's files (borg writes a new `index.N` at every transaction),
never from `borg info`: that needs the passphrase, which this machine does not have.

## Restoring from here

The repositories are ordinary borg repositories. While the node exists, restore from it as usual
(`hearth backup extract|drill` there; `docs/backup.md`). When the node is gone, either

- **give its replacement the same name:** `hearth backupserver add node-a` with the new machine's key
  replaces the key and keeps the repository; put the old passphrase (the copy you kept) in the new
  machine's `/etc/hearth/secrets/backup.passphrase`, point `features.backup.repository` at the URL,
  `sudo hearth apply`, then `sudo hearth backup extract latest --to /srv/restore` there; or
- **read the repository here**, as the backups user so no root-owned file is left in it:
  ```
  sudo install -d -o hearth-backups /srv/restore && cd /srv/restore
  sudo -u hearth-backups -H borg list /srv/hearth/backups/node-a               # asks for the node's passphrase
  sudo -u hearth-backups -H borg extract /srv/hearth/backups/node-a::<archive>  # into the current directory
  ```
  and carry on with "Restoring" in `docs/backup.md`.

## What is not backed up

A backup server does not back itself up: the repositories *are* the backups, and the module has no
`backup_paths`, so even with the backup feature enabled here (for other features on this machine) the
repositories under `root` are not archived again; the nodes record is, with the rest of `/etc/hearth`.
For a second copy of the repositories, sync `root` to another machine (rsync while no node is pushing,
say at midday); borg repositories are plain files.

## Off, forget

`hearth disable backupserver` removes `authorized_keys`: nothing can push; the repositories and the record
stay, and enabling again writes it back. `hearth forget backupserver` also removes the record
(`/etc/hearth/backupserver/`); the repositories stay under `root` unless `--data`, which removes them and
the account.
