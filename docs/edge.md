# edge -- the fleet's front door

`hearth enable edge` makes this machine the one with the public address. The features live on
other nodes; the edge passes traffic on to them without opening it:

| port | how it is routed | to |
|---|---|---|
| 443 | by the name the client asks for (TLS SNI; the connection is passed through, the certificate stays on the node that serves the site) | the node that serves that site |
| 80 | by the `Host` header (the node answers with its redirect to https) | the same |
| 25, 587, 143, 993 | by port | the mail node (a list: the first that answers) |
| 53 tcp and udp | by port | the DNS nodes, spread over them |

No site certificate, no login, no data live on an edge: it can be rebuilt from its config in a minute,
and there can be several (one public address each, one A record each -- the DNS feature's
`public_ip`). nginx does the work, with its stream module (`libnginx-mod-stream`). The one certificate an
edge holds is its own node certificate for the fleet listener; on a Let's Encrypt suite it gets a real one
without a DNS of its own by naming a dns node in `fleet.dns` (`docs/fleet.md`, "DNS-01 through the listener").

## Where things are: the nodes say

At every `hearth apply` the edge asks every node in `fleet.nodes` (or `features.edge.nodes`)
`hearth status --json` through the node's **fleet listener** (`docs/fleet.md`: `hearth fleet key` on the
edge, `hearth fleet allow "<the edge's line>" --from <the edge's address>` on every node it asks) and reads
off which host names its web feature serves and whether mail and dns are enabled there. An edge in front of
**two suites** asks both suites' nodes: the other suite's node is under another base_domain, so its
certificate name is pinned by hand once -- `hearth fleet trust <node> <hostname>.<its base_domain>` -- and
its certificate must verify here (Let's Encrypt does; a Hearth CA is imported with `hearth cert ca import`).
A node that does not answer keeps its last routes and `hearth edge status` says why it did not. The answers are kept in `/var/lib/hearth/edge/routes.json`, so a node that is down
keeps its routes (`hearth edge status` says since when). Routes written in the config add to or
override what the nodes said, per host name or per service:

```yaml
features:
  edge:
    enabled: true
    nodes: [198.51.100.11, 198.51.100.12]  # default: fleet.nodes
    discover: true                         # ask them at every apply (default); false = config only
    listen: [203.0.113.2]                  # the addresses to answer on (default: every global IPv4 of the machine;
                                           # never the wildcard: systemd-resolved and a local MTA sit on the loopback)
    routes:
      sites:
        drive.example.com: 198.51.100.12   # 443 by name and 80 by Host go here
      mail: 198.51.100.11                  # or a list: the first that answers, the rest backups
      dns: [198.51.100.11, 198.51.100.12]
fleet:
  nodes: [198.51.100.11, 198.51.100.12]  # whom to ask, and the fleet's own tools
  edges: [198.51.100.1]                  # this edge's fleet address: the nodes then listen for it (see below)
```

The same host name from two nodes goes to the first (sorted by address), noted in `hearth edge
status`; write the one you mean under `routes.sites` to settle it. The firewall feature opens on
the edge exactly the ports that have a route.

## Rules

- **An edge does not run the web feature:** both want :443 (`hearth apply` refuses). Mail or dns
  enabled on the edge itself are served there and simply not passed on (noted).
- **Files:** `/etc/nginx/modules-enabled/70-hearth-edge.conf` (the stream half: a top-level nginx
  block, so it lives where Debian's `nginx.conf` includes top-level files) and
  `/etc/nginx/conf.d/hearth-edge.conf` (:80). Both start with `# Managed by hearth (edge feature)`;
  a file of another origin in their place is never overwritten. Every change is tested with
  `nginx -t` first and rolled back if rejected. nginx's stock default site is disabled while the
  edge is on (it would be a second `default_server` on :80) and re-enabled by `hearth disable edge`.
- **Logs:** `/var/log/nginx/hearth-edge.log` (one line per passed connection: client, port, name,
  node, bytes) and `hearth-edge-http.log`.
- **What the nodes see -- the client's address, when they listen for the edge.** Passed through
  as plain TCP, a connection arrives at the node from the edge's address. Set `fleet.edges` (the
  edges' fleet addresses) in the shared config (`hearth export | hearth import` carries it) and every
  node's web feature also listens on :8443 with the PROXY protocol -- the client's address rides in
  front of the bytes, trusted only from those edges -- and says so in its status (`edge_port`). The
  edge then sends https there with the client's address (`hearth edge routes` shows `+client
  address`), so the nodes' logs, the login's sign-in throttle and bad-ips see the real client. One
  443 listener serves every site, so this happens only when every node the sites point at listens
  for the edge; otherwise everything stays on :443 and `hearth edge status` names the node that
  does not. The firewall on a node opens :8443 only to the edges. The mail node does the same per
  port (25 -> 10025, 587 -> 10587, 143 -> 10143, 993 -> 10993, Postfix and Dovecot speaking the PROXY
  protocol, `docs/mail.md`), and the edge uses those ports, with the client's address, for every
  mail port the mail nodes all take it on. The fleet's planes are trusted by the firewall and bad-ips,
  so an edge is never banned by a node.

## Watching the fleet from the edge

An edge is a good place for the `monitor` feature (it already holds a master key the nodes allow, it is the
machine the world reaches, and it has no mail of its own): set `features.login.smtp` to the mail node's fleet address and port
(`198.51.100.11:25`) so alerts go there, and `bad-ips` bans attackers at the front door with the fleet's shared
list once the edge has joined the suite (`hearth export | hearth import` for the database).

## Verbs

```
sudo hearth edge status [--json]     the routes in force, each node's last answer, backends not answering (exit 1)
sudo hearth edge routes [--json]     every route: kind, what it matches, where it goes, who said so (a node, or config)
sudo hearth edge refresh [--quiet]   ask the nodes now, rewrite and reload if anything changed (--quiet: say so only then)
sudo hearth edge test                nginx -t
```

**`hearth-edge-refresh.timer`** runs `hearth edge refresh --quiet` every 5 minutes (and 2 minutes after boot), so a
node that gained a site -- a feature enabled there -- is routed within that long without anyone's hand; a node that
does not answer keeps its last answer.

`hearth edge status` probes every backend and exits 1 when one does not answer; `hearth doctor` does not
probe (a node that is down would cost seconds at every run; that node's own doctor reports the failure).
`hearth disable edge` removes the two files and reloads nginx;
`hearth forget edge` also drops the kept answers.

## Metrics it exposes
The **`nginx`** job on `:9113` (`docs/metrics-exposed.md`), while metrics are wanted here: `prometheus-nginx-exporter`
over a `stub_status` on `127.0.0.1:8099`, the same two files the web feature writes. The stream half (443, mail
and DNS passed through) has no `stub_status`; what nginx counts here is the :80 half's connections and requests.
