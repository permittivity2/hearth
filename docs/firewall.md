# firewall -- nftables derived from the enabled features

`hearth enable firewall` closes this node's input and opens only what the enabled features listen
on: the web feature's 80/443, the mail feature's 25/587/143/993, the dns feature's 53 (tcp and udp),
the db feature's 5432 **only from its `allow` networks**. Daemons that listen on the loopback (the
login service, rspamd) open nothing. ssh is allowed from `admin_nets` -- or from anywhere until you
set it, which `hearth status` notes. Output and the established side of every connection are always
allowed; nothing is forwarded unless an enabled feature's module asks for it (the edge as the fleet's
gateway, below).

```yaml
features:
  firewall:
    enabled: true
    admin_nets: [203.0.113.0/24]     # ssh (22) only from here; IPv6 networks work too
    trusted_nets: [198.51.100.0/24]  # everything accepted from here (the fleet's planes)
    open:                            # more ports
      - port: 8443                   # a port or a range: 6000-6100
        proto: tcp                   # default tcp
        from: [203.0.113.0/24]       # default anywhere
    icmp: true                       # answer ping (default true)
    public: false                    # behind edges (fleet.edges): true opens the routed ports to everyone again (below)
```

## Behind the edges
With `fleet.edges` set (`docs/edge.md`) the internet reaches a node through the edges alone, so the ports an edge
routes to a node -- **80, 443, 25, 587, 143, 993, 53 tcp and udp**, the list the edge module keeps -- are opened on
the node **only from the edges, `trusted_nets` and `admin_nets`**, not from anywhere: one line per protocol,
`ip saddr { 198.51.100.1/32, 198.51.100.2/32, 198.51.100.0/24 } tcp dport { 25, 80, 143, 443, 587, 993 } accept  #
behind the edges: mail, web`. A port a feature already restricts (the db's 5432, the PROXY-protocol listeners, the
fleet listener, the exporters) keeps its own `from`; a port the edge never routes is as before. The summary says
`open to the edges only: 25, 53, 53/udp, 80, 443`, `hearth firewall status` shows `from the edges (...) and the
trusted/admin networks`, and the doctor notes in one line which ports are limited. `features.firewall.public: true`
keeps the old behaviour (every port open to everyone, for a node that is reached directly as well). The **edge
feature's own ports stay public** -- it is the front door; its module marks them `public => 1` and the firewall never
limits such an entry -- so an edge that is a member of the suite (and therefore has `fleet.edges` in its config too)
answers the world as before. A suite without `fleet.edges` sees no change.

## VRRP for a floating address
When a feature on this node carries a `vip:` (`docs/redundancy.md`), the ruleset accepts VRRP (IP protocol
112) on the interface that carries the vip's network, from that network, to the multicast group
`224.0.0.18`, and IGMP on that interface -- one pair of lines per interface and network, credited to the
features whose vips sit there (`vrrp on eth4 from 198.51.100.0/22` in the summary). Nothing without a vip.
The firewall re-derives its rules on every apply, partial ones included, so `hearth enable web` with a vip
set opens VRRP in the same run.

## Forwarding: the edge's gateway
The forward chain is a drop with no rules -- until a module asks for forwarding (`firewall_forward()`,
`docs/modules.md`). The one asker is the edge with `features.edge.gateway` set (`docs/edge.md`, "Gateway"): the
fleet's data network, in on the interface that carries it, out of the interface that carries this node's default
route, masqueraded to this node's address there, so the fleet's outbound leaves as the edge's public address:

```
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state invalid drop
        ct state established,related accept
        iifname "eth1" oifname "eth0" ip saddr 198.51.100.0/24 accept    # gateway: the fleet's outbound
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "eth0" ip saddr 198.51.100.0/24 masquerade    # gateway: leaves as this edge's public address
    }
```

The replies come back as established. Nothing is opened inbound for this, nothing else is masqueraded, and the
`inet` table takes the nat chain (one table still). The summary says `gateway for 198.51.100.0/24 in eth1 out eth0
(nat)`; `hearth firewall status` lists it as `forward:`. Without a gateway the chain stays the one-liner it was.

## Its own table
The rules live in `table inet hearth`, written to `/etc/nftables.conf` in the atomic form
(`table inet hearth {}` / `flush table inet hearth` / the table), so a reload replaces hearth's rules
and **touches no other table**. The file ends with `include "/etc/nftables.d/*"`: anything else that
lives in nftables -- bad-ips's sets, your own tables -- goes there and loads with the file at boot.
`nftables.service` is enabled (never masked) so the ruleset is there before the network.

The first `hearth apply` with the feature on takes the file over: the previous `/etc/nftables.conf`
is kept as `/etc/nftables.conf.before-hearth`, the previous ruleset is flushed once (a foreign
`table inet filter` with its own drop policy must not stay underneath), and hearth's is loaded.
Later applies only rewrite and reload when the derived rules changed -- a feature enabled, a config
change -- and `hearth status` notes "the rules changed ... hearth apply" until they do. Every
write is preceded by `nft -c`; a ruleset nftables rejects is never written.

`hearth disable firewall` deletes the table (input is open again) and puts the kept file back, or
leaves a file with no rules of its own that still includes `/etc/nftables.d/`.

## Not locking yourself out
Your current ssh session is an established connection and keeps working whatever you set. The next
one must come from `admin_nets` (or `trusted_nets`): when `hearth apply` runs over ssh from an
address outside them, it warns. Every rule hearth writes is in `hearth firewall rules` before
anything is loaded, and `hearth firewall test` runs `nft -c` on it.

## A module's say
A feature module can replace its manifest's `ports:` with `firewall_ports()`, returning
`{ port, proto, from, public }` entries -- the db feature restricts 5432 to `features.db.allow`, the mail
feature drops 587 when `submission: false`, the dns feature adds udp, the edge marks its ports `public => 1`
so they are never limited to the edges (above). `firewall_forward()` asks for
forwarding: `{ in, out, net, masquerade }` entries (above), the edge's gateway being the one so far.

## Verbs
```
hearth firewall status [--json]   what is loaded, and what the enabled features open
hearth firewall rules             the ruleset hearth derives (what /etc/nftables.conf gets)
hearth firewall test              nft -c on it (root)
hearth firewall live              nft list table inet hearth (root)
```

## The exporters
With metrics wanted and `fleet.metrics` set, every enabled feature's `metrics:` ports from the manifests (the
postfix, dovecot, postgres, nginx, pdns and rspamd exporters) and the node exporter's 9100 are opened **to the
metrics node alone**, as restricted rules; nothing opens until the node is named (`docs/metrics-exposed.md`).
`hearth firewall status` lists them with the feature and job.

## A node without the feature

A node that never enabled `firewall` keeps whatever ruleset its OS came with, and Hearth knows nothing of what it
lets through (a fleet template's rules once kept a metrics node from reaching new nodes). On such a node `hearth
doctor` notes it: "this node runs a firewall Hearth did not write (nftables: inet filter; the firewall feature is
off)" -- `hearth enable firewall` takes it over and keeps the old rules as `/etc/nftables.conf.before-hearth`.
A ruleset that only holds sets (bad-ips's) or Hearth's own table draws no note.
