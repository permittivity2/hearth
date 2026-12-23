# db -- PostgreSQL for the suite

`hearth enable db` installs PostgreSQL, gates its unit under `hearth.target`, and -- once the
cluster is online -- provisions what the suite needs: a `hearth` role with a random password
(stored in `/etc/hearth/secrets/db.password`, root-only), a password for the cluster's superuser
(`/etc/hearth/secrets/db.superuser.password`; "Roles of the features on a shared database", below), a `hearth` database, the
`schema_migrations` bookkeeping table, and every module's pending schema migrations. It then
writes the connection block every other module uses:

```yaml
# /etc/hearth/config.d/database.yml
database:
  host: 127.0.0.1
  port: 5432
  name: hearth
  user: hearth
  password_file: /etc/hearth/secrets/db.password
```

Point that block at a remote cluster or a pgbouncer by hand when the data lives elsewhere; the
local `db` feature then stays off.

## Managers

`features.db.manager` picks who owns postgres on this node:

- **systemd** (default): the distribution's `postgresql` package and `postgresql.service`; the
  cluster's instance unit (`postgresql@18-main.service`) is `PartOf` it, so stopping the one stops
  the other. Hearth provisions the role and database here. One node, the pool of one: nothing below
  applies, and nothing below is installed.
- **patroni**: a member of a database cluster of two to seven nodes. Patroni runs postgres on every
  member and keeps its state in an etcd cluster of the same members; one member is the leader
  (read-write), the others stream from it; a leader that goes away is replaced within the ttl (30 s).
  Only the leader ever holds the cluster's **vip**, so every client of the suite keeps one address
  (`database.host`); between leaders nobody holds it and a client's connection waits rather than
  landing on a replica. The stock `postgresql.service` and `postgresql@<ver>-<name>.service` are masked:
  Patroni starts postgres, nobody else.

```yaml
features:
  db:
    enabled: true
    manager: patroni
    cluster:
      name: main                                            # the Debian cluster name (/var/lib/postgresql/<ver>/main)
      vip: 203.0.113.30                                     # the leader's address, a free one on the fleet network
      members: [203.0.113.11, 203.0.113.12, 203.0.113.13]   # every member's fleet address, this node among them
```

The member list is written out -- the one pool in Hearth with a list rather than "the fleet nodes
that run the feature": etcd needs its whole initial membership the moment it starts, before anything
else runs, and every member must agree on it. `hearth status` checks the block: a short lower-case
name, two to seven IPv4 members with this node among them (one or two are allowed and noted: no
failover with one, no fault tolerance with two), a vip that is not a member's address (recommended,
noted when missing); a cluster block under manager systemd is a problem.

### Standing a cluster up

1. **The secrets first.** Every member must know the same three passwords: the suite's role
   (`db.password`), the cluster's superuser (`db.superuser.password`) and replication
   (`db.replication.password`). `hearth export | hearth import` carries them (together with the CA,
   the DKIM keys, the fleet). On a fresh suite enable the first member alone, then export from it to
   the others **before** enabling db there; in a suite that exists already, join every node the usual
   way first. A member that finds no secrets makes its own -- fine for the first one, wrong for the
   others.
2. **`hearth enable db` on each member**, the same `cluster` block on all. On each:
   - `postgresql`, `patroni`, `etcd-server`, `etcd-client` and `python3-etcd` are installed (stock
     Ubuntu), with `postgresql.service` masked and postgresql-common told not to create a `main`
     cluster of its own (`/etc/postgresql-common/createcluster.d/hearth.conf`) -- Patroni creates the
     cluster. A `main` cluster that is already there is dropped when it is empty (the package made it)
     and refused when it holds databases: dump it, `pg_dropcluster --stop <ver> main`, apply again,
     restore on the leader.
   - `/etc/default/etcd`: this member (named by its address) with peer and client URLs on its fleet
     address, the initial cluster from the members, its data in `/var/lib/etcd/hearth`, v2 off,
     revision-bounded auto-compaction. `etcd.service` is gated under `hearth.target` and started
     without waiting for it (Patroni's unit, ordered after it, likewise): an etcd member is not ready
     before a majority of the members is up, so the first `enable` returns at once and etcd waits
     (five minutes) for the second member; until then `hearth status` shows both units activating.
   - `/etc/patroni/<ver>-main.yml` (root, group postgres, 0640): Debian's layout -- scope
     `<ver>-main` (the Debian helpers `pg_createcluster_patroni` / `pg_clonecluster_patroni` derive
     version and cluster from it), data in `/var/lib/postgresql/<ver>/main`, config in
     `/etc/postgresql/<ver>/main` --, the etcd3 hosts, the REST API on `0.0.0.0:8008` (the loopback
     for the leader check, the fleet address for the other members), the passwords from the secrets,
     `pg_hba` for the socket (peer), the loopback, the fleet network (the suite's role, and
     `features.db.allow` if set) and replication from each member, `use_pg_rewind`, slots, and
     `bootstrap.post_init: /usr/libexec/hearth/hearth-db-post-init`. The unit is the package's
     template, `patroni@<ver>-main.service`, gated under `hearth.target`, with a drop-in that orders
     it after etcd and makes it restart on failure.
   - Patroni says `waiting on etcd` until **every** etcd member is up, not just a majority: etcd
     decides the cluster's version only when it knows all its members, and Patroni reads that version
     first. So enable the members within the same while, and expect the leader race only after the
     last `enable`; the vip appears only once there is a leader.
   - On the member that bootstraps the cluster (the first to win the leader race), Patroni runs
     `initdb` through Debian's helper and then `hearth-db-post-init`, which makes the `hearth` role,
     the `hearth` database (UTF-8 from template0), the `hearth` role's `pg_read_all_data` grant (a
     backup taken from another node dumps as that role and must read every schema, the ones `pdns` and
     `badips` own too) and the `prometheus` role with `pg_monitor` -- no
     password in it, it runs as postgres and cannot read root's secrets. The other members clone
     from the leader (`pg_basebackup` through the clone helper).
   - `database:` is written on every member: the vip (or the member's own address while there is
     none), port 5432, user `hearth`, `password_file` `db.password`. A node joined with `hearth
     import` had the exporting node's database here; the cluster's vip replaces it.
   - On the **leader only** (Patroni's `/leader` answers 200 there) the role's password is set from
     the secret and the schema migrations are applied, over the leader's own loopback. `hearth apply`
     or `hearth db init` on a replica writes the `database:` block and says that the rest is the
     leader's; `hearth db migrate` on a replica refuses. So after the three enables, **`sudo hearth
     db init` on the leader** (or `hearth fleet apply`, which reaches it) finishes the job -- until then
     `hearth db status` says its probe cannot authenticate as `hearth` (the role has no password yet).
3. **The vip.** `cluster.vip` is floated by keepalived (the vip feature, `docs/redundancy.md`) with a
   track script that asks `http://127.0.0.1:8008/leader`: only the leader answers 200, so the leader
   holds the address and `patronictl switchover` moves both. With a vip postgres listens on every
   address (the vip arrives after postgres started); without one, on the fleet address and the
   loopback.

The firewall feature opens 5432 to the fleet network (and the allow list), and 2379, 2380 and 8008 to
the members alone. Without it the fleet network is the trust boundary, as for etcd itself.

### Reading the cluster

```
sudo hearth db status                 the members (what `patronictl list` shows: role, state, timeline, lag),
                                      this node's role and the leader, pg_lsclusters, the probe through the vip
hearth status --json                  the db row carries `cluster: { scope, leader, role, state, members: [...] }`
                                      (the fleet screen reads it); `hearth db status --json` too
sudo patronictl -c /etc/patroni/18-main.yml list        Patroni's own view
sudo patronictl -c /etc/patroni/18-main.yml switchover  a planned move of the leader (and the vip)
sudo patronictl -c /etc/patroni/18-main.yml edit-config the cluster's shared settings (ttl, parameters): kept in
                                                        etcd after the bootstrap, not in the file Hearth writes
etcdctl endpoint health; etcdctl member list             the DCS
```

The doctor (`hearth status`, `hearth doctor`, the monitor) says: etcd not healthy on this node;
Patroni not answering; postgres not running under it; the cluster has no leader; this replica more
than 16 MB (or an unknown amount) behind; `database.host` not the vip (a note). Two more from the race of a
fresh trio: on the **leader**, when the probe as `hearth` fails to authenticate while the superuser opens the
socket, *the hearth role's password in the database is not the one in /etc/hearth/secrets/db.password: hearth
apply resets it* (members enabled with secrets of their own, aligned by `export | import` afterwards, look like
this: the role kept the first password and every node's `hearth db status` says `NOT CONNECTED: password
authentication failed`) -- a replica reports the plain failure and a note pointing at the leader; and a member
sitting at `creating replica`, `stopped` or `start failed` for more than two minutes gets the last `ERROR` line
of Patroni's journal appended (`journalctl -u patroni@18-main.service`), with the fix when it is the clone that
fails every loop: *the replication password must be the leader's: hearth export from the leader | hearth import
here, then hearth apply*. `hearth db status` prints both: the role's password under the probe line, the stuck
member's last error (and the fix) under the member table. The postgres exporter
works as on a single node: the `prometheus` role comes from post_init, the DSN is over the socket.

### Where the data is, and what forget does

Each member holds its copy of the cluster in `/var/lib/postgresql/<ver>/main`, etcd's state in
`/var/lib/etcd/hearth`, the three passwords in `/etc/hearth/secrets`. `hearth forget db` takes
Hearth's files off a member (Patroni's YAML, etcd's environment, the drop-ins, the createcluster.d
file, the masks) and keeps all of that; `--data` drops this member's copy, etcd's data and the
secrets. Retiring a member for good is also `etcdctl member remove <id>` on a remaining one and the
member gone from `cluster.members` everywhere. A change of membership of a running cluster is the same
by hand (`etcdctl member add` first); Hearth re-renders the files and does not restart etcd for them.
A node that ran a systemd-managed cluster and is to join a Patroni cluster moves its data by dump and
restore (`pg_dumpall` before, restore on the leader after): Patroni creates the cluster itself.

## Roles of the features on a shared database

Four features bring a database role of their own, each with a password of its own in
`/etc/hearth/secrets`: `pdns` (dns, `dns.password`), `badips` (badips, `badips.password`), `mail` (mail,
`mail.password`) and `roundcube` (webmail, `webmail.password`, with a `roundcube` database of its own). On
the node that runs the cluster they are made over the socket, as the `hearth` role is. On a node whose
`database:` points elsewhere -- a Patroni cluster behind its vip, or another node's db feature -- hearth
acts as the cluster's superuser **over the network**: `psql -h <host> -U postgres`, the password from
`/etc/hearth/secrets/db.superuser.password` in that one child's environment, never on a command line and
never in a message. A Patroni member has that file from its setup; a systemd-managed cluster writes it on
its first reconcile (`ALTER ROLE postgres PASSWORD`; the socket keeps peer authentication, nothing on the
node itself needs it); **`hearth export | hearth import` carries it** to every other node of the suite, and
the cluster's `pg_hba` admits the fleet network (`features.db.allow` on a single node) with scram. `psql`
comes with each of the four features (`postgresql-client` is among their packages).

**The rule for a role's password: it is the suite's, not the node's.** Every node that uses a role carries
the same secret file -- `export | import` carries the four -- and only the node that hosts the cluster sets
passwords: there a file that was just made sets the role's password (as always), and the other nodes import
from it. A node that does not host the cluster **never changes a role's password**. When the role exists
already it tries its file against the role instead, and a file that does not open it stops the apply:
`the badips role exists on 203.0.113.30 with another password than /etc/hearth/secrets/badips.password has:
hearth import from a node that has it` (two edges that each made a `badips.password` of their own were the
case in point: the second now says so instead of locking the first out). When the role is missing it is
made there with this node's file, as it would be locally.

Without the superuser's password a node can still tell: the role must exist and open with the file, else the
apply stops with `the pdns role cannot connect to the database on 203.0.113.30:5432 (FATAL: password
authentication failed for user "pdns"); this node cannot make or fix it: no password for the superuser of the
database on 203.0.113.30 here: hearth import from a node of the suite brings
/etc/hearth/secrets/db.superuser.password`; the schema, grants or database are then said to be the business
of the node that made the role (`remote database: ... must exist already ...; not checked from here`). The
doctor of each of the four features (`hearth status`, `hearth doctor`, the monitor) tries its role against a
database elsewhere: `the pdns role cannot connect to the database on <host>:5432 (<postgres' words>)`, with
`: sudo hearth apply makes the role, or says that it exists with another password` when the superuser's
password is here and `; this node cannot make it: hearth import ..., then sudo hearth apply` when it is not.
On the node of the cluster the db feature's own doctor speaks instead.

`sudo hearth db psql --superuser` opens the same connection by hand: the local cluster over the socket, or
the configured database as postgres over the network.

**Two nodes applying at once** (a pool's members, `hearth fleet apply`) run their GRANT and role statements on the one
database at the same moment, and PostgreSQL refuses the loser of a race on a catalog row with `tuple concurrently
updated`. Such a statement is not wrong, only early: hearth runs it again after a short wait (0.5 s, 1 s, ...), up to four
times, before it is an error -- and the error then says so (`another node was changing the same catalog row at the same
moment, 4 retries; run hearth apply again`). Nothing else is retried.

## Verbs

```
sudo hearth db status            clusters on this machine + a live connection probe (exit 1 if it fails)
sudo hearth db psql [args]       psql as the suite's role (password from the secret file, never on argv)
sudo hearth db psql --superuser  psql as postgres: the local cluster, or the configured database over the network
sudo hearth db init              what enable does: role, database, config block, migrations (idempotent)
sudo hearth db migrate [module]  apply pending schema migrations
```

## Schema migrations

A module ships `/usr/share/hearth/schema/<module>/NNN_<slug>.sql` (001, 002, ...). Each file is
applied once, in order, in its own transaction, and recorded in `schema_migrations (module,
version, name, applied_at)`. Never edit an applied file -- add the next number. `hearth apply`
and `hearth db migrate` apply what is pending; a failure stops at the last good version and names
the file. Modules are applied with `identity` first, then the rest in name order: every other schema
may reference `identity.accounts` (the §K rule), so on a fresh database it has to be there already.
The schemas today: `identity` (accounts, roles, credentials, sessions, aliases, tokens, OAuth clients),
`mail` (quotas, block links), `notes`, `drive` (quotas, shares, grants) -- what belongs to an account
cascades from it -- and `fleet` (the one row of the fleet overview, `docs/fleet.md`: suite state, nobody's).
A module on a node without the db feature (pointed at a remote cluster) applies its own pending
migrations on `hearth apply` too, so a node that joins the suite later brings what it needs.

## Footprint

Declared 256 MB RAM / 300 MB disk. `hearth enable db` refuses on a machine that cannot fit the
enabled features' total (override with `--force`).

## Metrics it exposes
The **`postgres`** job on `:9187` (`docs/metrics-exposed.md`): `prometheus-postgres-exporter`, installed and gated
with the feature while metrics are wanted. It runs as the OS user `prometheus` and connects over the cluster's
socket, where `pg_hba`'s `local all all peer` admits an OS user as the role of the same name -- so hearth makes a
role `prometheus` with `pg_monitor` (read-only statistics) and there is no password anywhere; the connection
string is in `/etc/hearth/metrics/postgres-exporter.env`, read by a drop-in on the exporter's unit. On a Patroni
member the role comes from `hearth-db-post-init` at the cluster's bootstrap (the leader makes it good if missing);
every member's exporter reads its own postgres over the socket.
