# deploying -- a realm behind two edges, from zero

This is the order that worked for a thirteen-node realm built in one night and proven on the internet the
next morning (nameservers, Let's Encrypt, mail both ways with Gmail, every failover). Each feature's own page
has the details; this page is the sequence and the lessons. One server is simpler: `hearth enable` the
features you want and skip everything about pools, edges and planes (`docs/redundancy.md`, "the pool of
one").

## The shape

```
 internet ──► 203.0.113.11  edge01 ── 10.11.0.1  ─┐   gateway vip 10.11.0.254 (keepalived; the holder NATs the
          ──► 203.0.113.12  edge02 ── 10.11.0.2  ─┤   data plane out of its own public address: mail, apt and
                                                  │   Let's Encrypt leave as .11 or .12)
   db11-13      Patroni trio, vip 10.11.0.230     │   every node: default route 10.11.0.254, public resolvers
   mail21-23    mail pool, vip 10.11.0.241, mailboxes on a shared directory
   web31-33     web pool (login, notes, drive, calendar, contacts, search, webmail), vips .240 web / .242 calendar
   ops41        dns, metrics server, monitor, the fleet master
   backup42     backupserver (repositories local or on a share; its keys always local)
   admin97      the operator's box (optional): hearthd + fleet only, where you type `hearth`; a master, not a member
```

Three networks per node: an **admin** one carrying ssh only (no default route, nothing of Hearth listens there),
the **data plane** (everything Hearth does, the default route through the gateway vip), and for the edges alone a
**public** one. Isolation is then a fact you can check: `ip route` on a node shows one default via the gateway,
`ss -ltn` nothing on the admin address, and a packet to another network leaves through the edge to the internet.

## The order

1. **A template.** Stock OS image, ssh, a sudo user, the Hearth apt source. Nothing else -- no mail transport,
   no site agent, no proxy of another fleet. Every node is a clone of it with its two (or three) addresses.
2. **The edges first**, because they are the fleet's internet. Config before enabling anything:
   `base_domain`, `fleet.nodes` (every data-plane address, the node's own included -- that address is what
   Hearth binds listeners and exporters to), `fleet.edges`, `fleet.dns`, `fleet.metrics`,
   `features.edge.listen: [<public address>]`, `features.edge.gateway: 10.11.0.254`,
   `features.firewall.admin_nets`, `trusted_nets: [10.11.0.0/24]`. **An edge has one default route, the public
   one** -- a clone that kept the template's route into the data plane would NAT the fleet's outbound back into it
   (the doctor names two default routes as a problem). Then, in this order,
   `hearth enable firewall certificates fleet edge badips metrics`: fleet needs certificates, and a node
   with no database block shares the CA with `hearth cert ca export | import` right after `certificates`
   (the first edge makes the CA, the second imports it). Check the gateway from a scratch node: `curl
   https://api.ipify.org` says .11; stop keepalived on edge01, it says .12 within seconds.
3. **The database trio**: `features.db.manager: patroni` with `cluster {name, vip, members}`; `hearth enable
   firewall certificates fleet db` on the **first** member (CA import after certificates), wait for `hearth db status`
   to say it is the leader, then the second and third join with **`hearth export` from the first `| hearth import`**
   before their `enable db`: the bundle carries the role passwords, the replication password among them. Three
   members enabled with secrets of their own race for the lock, and the two losers fail to clone the winner forever
   ("password authentication failed for user replicator" in the leader's log; `pg_clonecluster_patroni exited with
   code=1` in theirs) -- the fix is the same export | import, then `hearth apply`. The vip follows the leader.
4. **The master node** (`ops41` here): `hearth export` from a db node `| hearth import` brings the database
   block, then `identity web login dns metrics monitor` with `features.metrics.server: true`, `features.dns.listen:
   [<its data address>]` (PowerDNS would otherwise take the first address, the admin one), `public_ip: [.11, .12]`,
   `nameservers: [ns1, ns2]`. `hearth fleet key` makes its master key -- since 0.69 it allows itself; before,
   `hearth fleet allow "<its line>" --from <its address>` by hand, or it shows UNREACHABLE "unknown key" to
   itself. **Put the logo -- and the landing page, if you have one -- on this node now** -- `install -D -m 644
   logo.svg /etc/hearth/theme/default/logo.svg` (and a `theme:` block if you want one, `docs/theme.md`); the
   landing page's files (`index.html`, `css/`, images) under `/etc/hearth/theme/landing/` (`docs/web.md`, "The
   landing page") -- because from now on **every other node joins with `hearth export` from this node `| hearth
   import`**: that carries the database block, the secrets, the CA, the trust of every master and the look (every
   file under `/etc/hearth/theme/`, the skin and the landing page, up to 8 MB -- so the bundle is that much bigger),
   and a node that joins without them shows the stock NEED LOGO placeholder and the stock landing page until the next
   `export | import` (then `hearth apply` there). Never edit the landing page in `/var/www/hearth/landing/` on a node:
   that is one node's copy, and the fleet's web nodes would serve different pages.
5. **The zone and the delegation.** Glue records `ns1`/`ns2 -> .11/.12` at the registrar, then the delegation
   switch (`hearth registrar`, or the registrar's panel). The TLD serves it within a minute; **your own
   desktop's resolver keeps the old answer for its TTL** -- check with `dig @1.1.1.1` or from outside. The
   zone itself is derived: every node reports the records its features need (`hearth --json status`), the
   dns node merges them every minute (`docs/dns.md`).
6. **Let's Encrypt**, only after the delegation: `features.certificates.manager: letsencrypt` with
   `staging: true` on the dns node first (`hearth cert issue`), then `staging: false`; every other node
   proves DNS-01 through the dns node's listener (`fleet.dns`) -- it needs a master key of its own
   (`hearth fleet key`) and that key allowed on the dns node. **One node at a time: every certificate proves
   the apex, and two nodes publishing `_acme-challenge` at once fail each other.** A node the fleet asks must
   not stay on staging: that CA is trusted by nobody and the node drops out of the fleet until production.
   **A realm of more than a handful of nodes: `scope: suite`** (`docs/certificates.md`, "Bundles for the whole realm") -- every node on a hearthd that knows it first (a wildcard certificate carries no node name, and older masters refuse it) --
   -- the dns nodes order a few wildcard bundles (`suite`, `domains-1`, ...) and every other node pulls them over the
   listener, instead of every node proving its own names. Set it on the first dns node and `hearth apply` (it orders), carry the
   Let's Encrypt account to the other dns nodes with `hearth export | hearth import` before their first order, then
   `scope: suite` and `hearth apply` on the rest; the rollout recipe is there, step by step.
7. **The pools.** **The second member of any pool joins from the first member** (`hearth export` on it `| hearth
   import` on the newcomer), not from the master: a feature that makes a role password on its first enable (mail,
   webmail, badips, the replication password of db) keeps it on that node, and the master's bundle does not have it;
   a second member enabled from the master's bundle makes its own and fails with "the <role> role exists ... with
   another password" -- the fix is the same import from the first member, then `hearth apply`. The edges too: the
   second edge's badips role. Mail: `features.mail.vip`, mailboxes on a shared directory the admin provides (owners set on
   the storage side: the pinned uid + the container's offset, the mailbox root `2770`), `identity mail antispam
   metrics backup` with `hearth enable firewall certificates fleet` first. Web: `identity web login notes drive
   calendar contacts search`, `features.web.vip`, `features.calendar.vip`, the drive and the collections on
   shared directories, `features.login.smtp: <mail vip>:25`. **Turn on `features.drive.encrypt: true` before the
   first file arrives** (recommended for every new realm: the NAS share and the hypervisor's copies then hold no
   readable byte; `docs/drive.md` "Encryption at rest"): the first drive node's apply makes
   `/etc/hearth/secrets/drive.key`, the other drive and webdav nodes get it from that node's `hearth export`, and
   **an export goes into the password manager beside the borg passphrase** -- without the key the files are lost. Webmail on the web pool with
   `features.webmail.mail_host: <mail vip>` (0.69; before, with the mail feature on the same node). Every
   node's `fleet.nodes` lists the whole fleet, so the edges learn their routes from everyone.
8. **Backups.** The backupserver's repositories on local disk or on a share owned by its pinned account on the
   storage side (its authorized keys and sshd drop-in are always local, 0.69.0), `hearth enable backup` everywhere, `hearth backup key | hearth backupserver add <node>` on the
   server, the printed URL into `features.backup.repository`, `hearth apply`. Shared stores are archived as
   their owners, one archive per store (`docs/backup.md`, "Shared storage"): storage servers with
   `manage-gids` ignore a client's groups, and Dovecot keeps its domain directory `2700`.
9. **Prove it from outside**, with hosts that are not on your networks: `dig NS` at the TLD servers, `dig
   SOA @<each public address>`, https with a trusted chain through each edge (`curl --resolve`), 993 and
   25-STARTTLS chains, mail to and from a big provider (headers: the source address, `spf=pass dkim=pass
   dmarc=pass`), a sign-in. Then the failovers: hard-stop the db leader, the mail vip holder, two web
   nodes, the calendar holder's radicale, each edge in turn -- and read the times from keepalived's and
   Patroni's journals, not from your polling.

10. **An operator's box** (optional, the place you type `hearth`): a slim clone of the template with the admin and
    data addresses (512 MB is plenty), hearthd, joined like any node with `hearth export` from the master `| hearth
    import`; its `config.d/fleet-plane.yml` the master's list **plus its own address** (so `hearth fleet upgrade` there
    takes itself too, last); `hearth fleet key`, and that line allowed on every node (`hearth fleet allow "<line>"
    --from <its data address>` on each -- the one task done over ssh, by you); then `hearth enable firewall
    certificates fleet`, nothing else. It is a **master, not a member**: leave it out of every other node's
    `fleet.nodes` -- not on the fleet screen, not watched, not backed up, because it serves nothing and may be off
    (`docs/fleet.md`, "An operator's box"). Run the fleet's upgrades from it, and it never falls behind.

## Security updates

Every Hearth node applies the operating system's security updates itself, nightly. hearthd depends on the stock
`unattended-upgrades` package and ships `/etc/apt/apt.conf.d/52hearth-unattended-upgrades` (a conffile): the package
lists are refreshed daily, `unattended-upgrades` runs daily under apt's own `apt-daily-upgrade.timer`, outdated
downloads leave the apt cache weekly, and only the distribution's security pocket is applied (plus Ubuntu's Extended
Security Maintenance pockets where a machine is attached to them) -- never `-updates`, `-backports` or another
repository. hearthd itself comes from its own repository, so this never touches it: `hearth fleet upgrade`, or the
admin page's button, rolls it out on purpose. Dependencies and kernels an upgrade leaves unused are removed. Nothing
reboots a node on its own and no mail is sent; `hearth doctor` says what there is to know, on the node and through
the fleet (`hearth fleet doctor`, the fleet screen): a **problem** when `unattended-upgrades` is not installed (a broken
box -- the package depends on it); a **note** when a reboot is needed (`/run/reboot-required`, with the packages that
asked), when the automatic updates have not run yet or last ran more than three days ago (apt's stamp under
`/var/lib/apt/periodic/`), and when security updates wait -- counted with apt's simulation at most once an hour, the
count kept in `/var/lib/hearth/security-updates.json` and carried as a number into `fleet.prom` on the metrics server
and `hearth.prom` on a node that monitors itself (`docs/metrics-exposed.md`). A box that wants something else puts a
later-sorting file in `/etc/apt/apt.conf.d/`.

## The hypervisor's start-up order

When the nodes are guests of one hypervisor, set their start-up order there (Proxmox: `onboot` and
`startup=order,up,down` per guest; the hypervisor starts each order group in parallel, waits each guest's `up`
seconds, and shuts down in the reverse order giving each guest its `down` seconds). The rule that has served: **one
member of every pool per storage, and one wave per storage.** The first wave is the fastest disk: one of everything
-- the database member first with `up=60`, then dns, an edge early (it holds the gateway and the fleet's egress), the
login pool's member, mail, webmail, the apps. The next waves are the other storages, one guest at a time with
`up=30` (a spinning disk started 20 guests at once is a storm that takes longer than the ladder). The master, the
metrics server and the backup server last. Every database member gets `down=300` so the cluster hands its leadership
over on shutdown instead of losing it. A realm in which every guest sits on one storage is one ladder, one guest at a
time, the database first.

## Lessons the first build taught (all fixed in the version named)

- A feature's database role was never made on a remote database -- 0.64.0 provisions over the network.
- The dns node published only its own names -- 0.65.0 merges every node's records.
- The backupserver opened no port and printed URLs with the admin address -- 0.66.0.
- `pg_dump` missing where the database is remote; `borg` as root cannot read a share; the fleet listener runs
  with `ProtectHome` and reported root's ssh key missing -- 0.67.0 / 0.68.0 (the key under
  `/etc/hearth/backup`, stores archived as their owners).
- A forked child closed the parent's database handle and webmail's sign-in plugin flipped off every apply --
  0.67.1 (fork-safe handles).
- The package upgrade's apply installs nothing (`--boot`): a feature whose packages grew stayed without them --
  0.68.0 ends the upgrade job with a full apply.
- Nine masters refreshing the fleet every minute drove the hypervisor to load 14 -- 0.68.0 caches the
  listener's answers 30 s and refreshes the overview only where it is read.
- A node on a staging certificate was unreachable for every master for five minutes -- 0.69 says so.
- The first production morning (0.78.0-0.79.1): a shared store with no vip was archived by every member of its
  pool -- three copies of one drive share filled the backup server in a night (0.78.0: the store carries the
  night's claim); a full backup server then failed `hearth apply` on every node, and the fleet upgrade with it,
  because opening a repository writes a lock (0.79.1: a repository borg cannot open is left as it is); the
  node exporter inside a container reported the hypervisor's ZFS datasets, block devices and every systemd
  unit as the node's own -- most of the metrics server's series, a root disk growing a gigabyte a day, and
  alerts about it (0.78.0: container-aware collectors, a unit filter, `retention_size`, a journal cap, no
  kept .deb files, and disk alerts that fire on a writer that keeps going, not on one large write).
