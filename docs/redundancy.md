# redundancy -- pools of nodes, floating addresses, shared storage

Hearth runs whole on one server. As time goes on the admin adds a second and a third node for one
feature at a time -- mail first, say, then webmail, then the database -- and nothing that is already
there has to be reshaped. The growth path is `hearth export | hearth import`, `hearth enable <feature>`
on the new node and, where clients need one address for the pool, a single `vip:` line. This document
is the overview; each feature's own page says what it does as a member of a pool.

## Principles

1. **Pool shape always, pool machinery on demand.** Every file Hearth writes is already in pool form:
   the edge writes an nginx `upstream` for every route even with one server in it, every app reads one
   database endpoint, a timer that must run once per pool asks "do I hold the pool's address" and a
   single node answers yes. The extra daemons -- keepalived, etcd, Patroni -- appear only when a `vip:`
   is set or a pool has a second member. On one box they would float an address to itself, cost RAM and
   add failure modes for nothing. **A one-server install sets none of this and behaves exactly as
   before** (the pool of one: `t/46-vip.t` proves that not one file or command changes).
2. **Membership comes from the fleet, not from lists.** The nodes in `fleet.nodes` that run a feature are
   its pool, learned through the fleet listeners (`docs/fleet.md`); the edge's upstreams and the mail
   pool's members derive from that. A floating address needs no peer list either (below). The one
   thing an admin sets is `vip:` on the features whose clients need one address.
3. **Floating addresses by keepalived** (VRRP, the stock Ubuntu package): one VRRP instance per vip,
   tracking the service, adverts by multicast on the vip's own network, gratuitous ARP on takeover.
   A vip lives on the fleet plane, never on a public address: public redundancy is DNS's job -- one `A` per edge
   address, or with `features.dns.health_aware` one LUA record per name that answers only with the edges whose
   port 443 is up (`docs/dns.md`, "Health-aware records").
4. **Storage: `storage: local | shared | auto`** on every feature with data on disk (mail, drive,
   calendar/contacts, backupserver); default `auto` -- shared when the path sits on a network or cluster
   filesystem (`findmnt`), `shared` or `local` to say so by hand. Shared changes what Hearth writes
   (indexes local, locking for the filesystem, `RequiresMountsFor=` so a missing mount stops the service
   instead of filling the root disk, the service user with the same uid on every node). Hearth mounts
   nothing: the admin provides the mount, Hearth checks it (`Hearth::Storage`).
5. **What a pool shares travels by `hearth export | hearth import`**: the database and feature secrets,
   the CA, the DKIM keys, the login daemon's signing secret, the fleet trust. A member joins with one
   pipe; nothing is copied by hand.
6. **Exactly-once jobs in a pool** -- purges, trash expiry, DKIM rotation, the backup of shared data --
   run on the node that holds the pool's vip: keepalived's notify writes a flag Hearth's timers read
   (`Hearth::VIP::held`). No vip, one node, as before.

## Floating addresses (vip)

### The config

Any enabled feature may carry `vip: <IPv4>` in its own block; the db feature's is `cluster.vip`, and the
edge's is `gateway` -- the fleet's default route, which the edges float between them (`docs/edge.md`,
"Gateway"); its messages say `gateway` where the others say `vip`:

```yaml
features:
  web:      { enabled: true, vip: 203.0.113.240 }
  mail:     { enabled: true, vip: 203.0.113.140, storage: auto }
  calendar: { enabled: true, vip: 203.0.113.141 }
  db:       { enabled: true, manager: patroni, cluster: { name: main, vip: 203.0.113.130 } }
  edge:     { enabled: true, gateway: 203.0.113.254 }
```

The same line on every member; nothing else to coordinate. `hearth status` and `hearth doctor` report
a vip that is not an IPv4 address, is on none of this node's networks (it cannot be floated here), is
this node's own address, has a last octet of 0 or 255, or shares its last octet with another vip
(the two would be one VRRP router id) -- `hearth apply` refuses to render such a vip and says why.

### How it is rendered

`hearth apply` (and every `hearth enable|disable`) renders `/etc/keepalived/keepalived.conf` from every
enabled feature's vip, installs `keepalived` the first time one is wanted, ties `keepalived.service` to
`hearth.target` like every other service and starts it; a changed file is reloaded (keepalived's SIGHUP:
instances that did not change keep their state). One `vrrp_instance hearth_<feature>` per vip, with
rules every member computes alone and agrees on:

| setting | rule |
|---|---|
| `virtual_router_id` | the vip's last octet (1..254) |
| `interface` | the interface carrying this node's address on the vip's network |
| `priority` | 100 + (the last octet of this node's address on that network mod 50): 100..149 |
| adverts | multicast (keepalived's default), `advert_int 1`; no peer list, no authentication |
| `state BACKUP`, `nopreempt` | the holder keeps the address until it fails; a module's `vip_track` may say `preempt` |
| `virtual_ipaddress` | `<vip>/<prefix of this node's address> dev <interface>` |
| `garp_master_delay 1`, `garp_master_refresh 60` | clients and switches learn the move at once, and again every minute |
| `track_script hearth_<feature>` | the feature's health, below |
| `notify_master|backup|fault|stop` | `/usr/libexec/hearth/hearth-vip-notify <feature> <STATE>` |

Why those numbers: priorities within 100..149 leave room for a track weight of 50 to outrank every base
priority if a module ever needs that, and two members with equal priority are split by VRRP itself (the
higher address wins). The priority is read from this node's real address: the
vip keepalived holds here shows up as a secondary address and is never mistaken for it.

**What keepalived tracks** is the feature module's `vip_track()` (`docs/modules.md`). The default asks
systemd every 2 seconds whether the feature's first unit runs (`/usr/bin/systemctl is-active --quiet
nginx.service`; `fall 2`, `rise 2`, `weight 0`): two failures in a row put the instance in FAULT and the
address leaves this node. A module whose health is more than "the unit runs" returns its own
`{ script, interval, fall, rise, weight, preempt }` -- the database's `curl -sf http://127.0.0.1:8008/leader`
with `weight 0, preempt 1`: a member that is not the leader is FAULT for the vip, so only a leader ever
holds it and nobody does between leaders (a client waits for the address to come back instead of landing
on a read-only replica -- the lab's first hard stop showed the vip on a replica for the 30 s a leader
election takes when the weight merely favoured the leader). Exactly those keys; the script is one line, an absolute path first (keepalived runs it as
root under `enable_script_security`).

**No VRRP authentication.** keepalived's `auth_pass` is eight characters sent in clear in every advert;
RFC 5798 dropped VRRP authentication because it protects nothing, and keepalived only keeps it for
compatibility. What does protect the pool is the firewall rule below; so no shared secret, nothing to
carry by `export | import`, and keepalived starts without a warning. (The one line keepalived does log
at start, `NOTICE: setting config option max_auto_priority ...`, is advice about scheduler priority and
harmless.)

### What happens on failover

The holder's tracked service stops (or the holder itself does): within `interval × fall` seconds its
instance goes FAULT, the notify script removes the holder flag and logs `web: FAULT -- the tracked
service is down here`, the adverts stop, and the next-highest member becomes MASTER about three seconds
later: it adds the address to its interface, sends gratuitous ARP, and its notify writes the flag
(`web: MASTER -- this node holds the address`). A rebooting holder sends a last advert with priority 0
and the takeover is immediate. When the old holder is healthy again it becomes BACKUP and **stays**
there (`nopreempt`): the address does not move back on its own, so a flapping service cannot make it
ping-pong. Measured on the lab pool: nginx stopped on the holder at 15:47:17, FAULT and the other node
MASTER at 15:47:21, `curl -k https://<vip>/` answering from it; nginx started again, the address stayed.

### The holder flag and the jobs that run once

`/run/hearth/vip/<feature>` exists while this node is MASTER for the feature's vip -- written and removed
by the notify script, so it is keepalived's word, not Hearth's guess; `<feature>.state` beside it keeps
the last state (MASTER, BACKUP, FAULT, STOP) for `hearth status`. Under `/run` on purpose: a reboot starts
with no flag until keepalived says MASTER. A feature's timer that must run on one node of the pool
(purges, the DKIM rotation, the backup of shared data) asks `Hearth::VIP::held($mod)`: true when the
flag is there **and the address is on an interface of this node** (since 0.88.1: a flag can outlive the
address -- a transition keepalived never reported, a killed keepalived -- and two nodes each believing itself
the holder both ran the once-per-pool jobs; the doctor names such a disagreement, `systemctl restart
keepalived` clears it), and always true when the feature has no vip -- the pool of one. `hearth apply`
removes the flag of a feature that has no vip instance on this node any more (disabled, its vip removed,
the pool moved): keepalived never says BACKUP for an instance it no longer has. `hearth status` shows
one line per vip:

```
vip: web 203.0.113.240 -- held here (MASTER)
vip: web 203.0.113.240 -- held elsewhere (BACKUP here)
vip: web 203.0.113.240 -- not held here: FAULT (the tracked service is down here)
vip: web 203.0.113.240 -- keepalived.service is not running (hearth apply)
```

and `hearth --json status` carries `vips: [ { feature, address, held, hosts } ]` (`held` 0 or 1; `hosts` the site
names reached at the vip, from the module's `vip_hosts()` -- calendar's site and the contacts page, none for a web
vip) -- the fleet listener passes it on, the fleet overview keeps it per node, and the edge sends the sites of a
feature with a vip to the vip instead of pooling them over the nodes (`docs/edge.md`). The doctor's problems: a vip wanted but
keepalived not running; the flag and the interface disagreeing (a flag without the address on an
interface, or the address without a flag -- `systemctl restart keepalived` puts them right).

### Sharing a pool without a vip

A pool whose members are all active (web, chat, billing behind the API) needs no vip: the edges spread its sites over
the members. How they spread them is the site's balance (`docs/edge.md`, "Balance"): round robin by default, `hash`
(sticky per client address: chat's default) or `least_conn`, from the feature (`features.<name>.balance`) or from the
edge (`features.edge.balance`). The API relays a sticky feature's calls (chat, billing) by the client's token in the
same spirit (`docs/api.md`, "Which node"). A pool whose work must run once (domains: the checks and the registrar
writes) sets a vip and lets the holder do it (`docs/domains.md`, "A pool of domains nodes").

### The firewall

With a vip wanted, the firewall feature accepts VRRP (IP protocol 112) on the interface that carries
the vip's network, from that network, to the VRRP multicast group `224.0.0.18` -- and IGMP on that
interface, so a switch that snoops multicast keeps forwarding the group to the node. One pair of lines
per interface and network, whatever the number of vips on it; nothing without a vip. Without the rule
every member becomes MASTER (each hears nobody): that is what a split pool looks like, and the rule is
why there is no VRRP password. The firewall re-derives its rules on every apply, partial ones included,
so `hearth enable web` with a vip set opens VRRP in the same run.

### Growing and shrinking

A second member: `hearth export | ssh new sudo hearth import`, `hearth enable <feature>` there with the
same `vip:` line -- the new node renders the same instance, joins the multicast group and becomes
BACKUP. `hearth disable <feature>` on a member takes its instance out of the file on that apply (a vip
on a disabled feature is inert); removing the last vip removes the file, stops and unties
`keepalived.service` and clears the flags (the package stays installed).

### Files

| path | what |
|---|---|
| `/etc/keepalived/keepalived.conf` | rendered by `hearth apply` while any vip is wanted (a file that was there before is kept as `.before-hearth` and put back) |
| `/run/hearth/vip/<feature>` | the holder flag: this node is MASTER for the feature's vip (the directory is made at boot by `systemd-tmpfiles`, `/usr/lib/tmpfiles.d/hearth.conf`, and by the notify script; 0755, so no reader needs root) |
| `/run/hearth/vip/<feature>.state` | keepalived's last state for it |
| `/usr/libexec/hearth/hearth-vip-notify` | the notify script (logs as `hearth-vip`: `journalctl -t hearth-vip`) |

## The features, as members of a pool

- **mail** -- postfix multi-active behind the edge, dovecot active/passive on `features.mail.vip`, shared
  mailbox storage: `docs/mail.md`.
- **webmail** -- stateless but for the `roundcube` database, so it lives on the web pool, with
  `features.webmail.mail_host` the mail pool's vip for IMAP and submission: `docs/webmail.md`, "Webmail on the web pool".
- **drive** -- multi-active on shared storage, the purge on the vip holder: `docs/drive.md`.
- **calendar / contacts** -- Radicale active/passive on `features.calendar.vip`: `docs/calendar.md`.
- **db** -- Patroni + etcd, the leader holding `features.db.cluster.vip`; the settings every member shares
  (`max_connections`, from `features.db.max_connections`) live in etcd, `hearth apply` on the leader keeps them
  in step and `hearth db restart` applies them, the replicas first: `docs/db.md`.
- **edge** -- every route an upstream of every node that serves it, the mail vip for IMAP, a vip's sites at the vip;
  `gateway`, the fleet's default route, floated between the edges, the holder forwarding and NATing: `docs/edge.md`.
- **fleet** -- what a node reports about its vips, and the fleet screen: `docs/fleet.md`.

The fleet screen (`login.<base_domain>/admin/fleet`) shows every vip the nodes report in its **Floating addresses**
block -- the feature, the address, the holder (nobody or two holders in red) and the pool -- and `hearth fleet
overview` prints the same lines; `hearth status` on a node says whether it holds its vips. The overview itself is
realm state: a master's refresh keeps it in the realm's database (`fleet.overview`), so every login node of a pool
shows the same grid behind the edge's round robin without a master key or a file of its own (`docs/fleet.md`).

**Owners on a bind-mounted share.** Inside an unprivileged container, root is an ordinary uid on the storage
server and cannot change the owner of a directory it does not own. So on a network share bind-mounted into
containers the owners are set on the storage side, once, before the feature is enabled: the pinned uid plus the
container's uid offset (100000 by default) -- the mailboxes `105000:105000 0770`, Radicale's collections
`105002:105002 0770`, the drive's root `105003:100033 2770` (group www-data, so nginx writes too), the backup
server's repositories root `105004:105004 0750` (its account's ssh keys and the sshd drop-in stay on the node's own
disk, and Hearth makes and removes the repository directories as the account, so its root never writes to the
share: `docs/backupserver.md`). The doctor
says what is missing; the lab's first drive pool answered 500 to every upload until the group was right. The
same foreign root cannot read the share either (and the storage server, with `manage-gids`, ignores the groups a
client sends), so the backup archives such a store on its own, with borg running as the store's owner
(`<host>-mail-<stamp>`, `docs/backup.md`), and the doctor names a store its owner cannot open.
