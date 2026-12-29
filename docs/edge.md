# edge -- the fleet's front door

`hearth enable edge` makes this machine the one with the public address. The features live on
other nodes; the edge passes traffic on to them without opening it:

| port | how it is routed | to |
|---|---|---|
| 443 | by the name the client asks for (TLS SNI; the connection is passed through, the certificate stays on the node that serves the site) | the pool of every node that serves that site, round robin (or sticky per client address, or least connections: "Balance" below) -- or, for a site the nodes report under a floating address (`vips[].hosts`: `calendar.<base_domain>` and `contacts.<base_domain>`, one writer at a time behind the calendar vip), that one address |
| 80 | by the `Host` header (the node answers with its redirect to https) | the same pool |
| 25, 587 | by port | every mail node, round robin |
| 143, 993 | by port | the mail pool's floating address (`features.mail.vip`, when the mail nodes report one); else the first mail node, the rest as backups |
| 53 tcp and udp | by port | the DNS nodes, spread over them |

**Every route is a pool** (`docs/redundancy.md`: pool shape always, pool machinery on demand): an nginx `upstream`,
even with one server in it, every server `max_fails=2 fail_timeout=10s` (a member that fails twice is left out for
10 s; nginx ignores both in a pool of one, so one node behaves exactly as a direct address did). A second node that
serves a name, or a second mail node, joins the pool at the next refresh without the config changing shape.

No site certificate, no login, no data live on an edge: it can be rebuilt from its config in a minute,
and there can be several (one public address each, one A record each -- the DNS feature's
`public_ip`; with `features.dns.health_aware` the edges' public addresses are what the nameserver probes on 443, and a
dead edge leaves the answers within about 40 s, `docs/dns.md` "Health-aware records"). nginx does the work, with its
stream module (`libnginx-mod-stream`). The one certificate an
edge holds is its own node certificate for the fleet listener; on a Let's Encrypt realm it gets a real one
without a DNS of its own by naming a dns node in `fleet.dns` (`docs/fleet.md`, "DNS-01 through the listener").

## Where things are: the nodes say

At every `hearth apply` the edge asks every node in `fleet.nodes` (or `features.edge.nodes`)
`hearth status --json` through the node's **fleet listener** (`docs/fleet.md`: `hearth fleet key` on the
edge, `hearth fleet allow "<the edge's line>" --from <the edge's address>` on every node it asks) and reads
off which host names its web feature serves and whether mail and dns are enabled there. An edge in front of
**two realms** asks both realms' nodes: the other realm's node is under another base_domain, so its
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
    gateway: 198.51.100.254                # the fleet's default route: floats between the edges (below)
fleet:
  nodes: [198.51.100.11, 198.51.100.12]  # whom to ask, and the fleet's own tools
  edges: [198.51.100.1]                  # this edge's fleet address: the nodes then listen for it (see below)
```

The same host name from two nodes is **one pool of both** (round robin), noted in `hearth edge status`
(`login.example.com is pooled over 198.51.100.11, 198.51.100.12`); a name's pool is every node that serves it. A hand route
under `routes.sites` replaces the pool: one address, or a list that is the pool. `routes.mail` and `routes.dns` take
one address or a list likewise. The firewall feature opens on the edge exactly the ports that have a route.

**A site at a floating address.** A feature whose service is one writer at a time behind its vip -- calendar's
Radicale, with the contacts page on it -- says so in its status: every `vips[]` entry carries `hosts`, the site names
reached at that address (the module's `vip_hosts()`, `docs/modules.md`; the web feature's own vip names none, its
sites are multi-active). For a name the nodes serve **and** report under one vip, the 443 and 80 upstreams have one
server, the vip, on the port the members use (their edge port when the client address rides along, below; else 443
and 80), `max_fails` as everywhere; `hearth edge routes` shows `HOW` = `vip` and the members under `SAID BY`, and
`hearth edge status` notes it (`calendar.example.com goes to the calendar vip 203.0.113.141 (said by node-a, node-b)`).
A node that serves the name without reporting the vip (a copy on local storage) is left out of that pool and named in
the note; nodes reporting **different** vips for one name is a disagreement: noted, and the name is pooled over the
nodes as before. A hand `routes.sites` entry still wins. No vip reported, or a `vips` entry without `hosts` (an older
hearthd): nothing changes. The nodes themselves need nothing of the edge for this: nginx on every member listens on
all addresses, so the one that holds the vip answers.

**Mail, in detail.** 25 and 587 (and their PROXY-protocol variants) go round robin to every mail node: Postfix is
multi-active, the DKIM keys and the realm database are shared. 143 and 993 are the mailbox side, one server at a
time: when the mail nodes report a `mail` floating address in their status (`vips`, from `features.mail.vip`; the
vip work floats it among them with keepalived), the pool for 143 and 993 has that one address as its server, on the
same edge port rule as a node -- the client's address rides along when every mail node takes the PROXY protocol on
the port; otherwise the first mail node with the rest as `backup`. The mail nodes disagreeing on the vip is noted,
and the pool falls back to the nodes. **A mail pool is one realm's:** an edge in front of two realms whose nodes both
run mail pins `routes.mail` (and `routes.dns`) to one realm's nodes, or 25 would be shared between them -- the status
notes it (`the mail nodes belong to different realms`). The PROXY-protocol decision looks at every member of every
pool: one node without an edge listener keeps the whole 443 listener plain, as before.

```
sudo hearth edge routes
KIND   MATCH              TO                                                 HOW            SAID BY
https  login.example.com  198.51.100.11:8443, 198.51.100.12:8443 +client address  round robin    node-a, node-b
http   login.example.com  198.51.100.11:80, 198.51.100.12:80                 round robin    node-a, node-b
https  drive.example.com  198.51.100.12:8443 +client address                 one node       node-b
https  calendar.example.com  203.0.113.141:8443 +client address              vip            node-a, node-b
http   calendar.example.com  203.0.113.141:80                                vip            node-a, node-b
mail   :25                198.51.100.11:10025, 198.51.100.13:10025 +client address  round robin    node-a, node-c
mail   :143               203.0.113.140:10143 +client address                vip            node-a, node-c
dns    :53 tcp+udp        198.51.100.11:53, 198.51.100.12:53                 round robin    node-a, node-b
```

`HOW` is the pool's mode: `one node`, `round robin`, `sticky: hash of the client address`, `least connections` (a
site's balance, below), `vip`, or `active-passive` (143/993 without a vip: the first node, the rest `backup`). `--json`
gives each row's `members` and `mode`. `hearth edge status` shows per node what it said, including its vips with the
names at them and whether that node holds each, and the balance a node asks for a name (`chat.example.com (hash)`);
`hearth edge status --json` adds `routes.balance` (host -> mode, the sites not shared round robin).

## Balance

A site's pool of several nodes is shared **round robin** unless something says otherwise. Two other ways:

| `balance` | nginx (stream 443 and http 80 alike) | for |
|---|---|---|
| `hash` | `hash $remote_addr consistent;` | sticky per client: one client address always reaches the same node while the pool stays the same; a node that leaves moves only its own clients (consistent hashing), and every edge picks the same node for an address, since the ring is built from the members' addresses. Long connections, many clients, state a node keeps per client (chat). |
| `least_conn` | `least_conn;` | the member with the fewest open connections: long connections of very different lengths. |
| `round_robin` | (none) | the default. |

Where it comes from, the later winning:

1. **The feature asks**, through its node: a feature's site may carry a balance (`Hearth::Daemon`: `features.<name>.balance`,
   else the module's `default_balance` -- **chat: `hash`**; the api feature: none unless `features.api.balance` is
   set). The web feature reports it in `hearth status --json` (`web.balance`: host -> mode, round robin left out) and
   the edge reads it with the sites at every ask. The nodes of a pool must agree; if they do not, the name is shared
   round robin and the status notes it (`the nodes disagree on how to share chat.example.com (...): round robin`).
2. **By hand on the edge**, which wins: `features.edge.balance: { chat.example.com: least_conn }`; `round_robin` there
   takes a node's ask back. A bad mode or name is a doctor problem.

A pool of one node, or a site at a floating address (one server: the vip), has no directive. The status notes how
each pool of several is shared (`chat.example.com is pooled over 198.51.100.11, 198.51.100.12 (sticky: hash of the
client address, as its nodes ask)`), and the status line counts them (`5 sites by name (1 sticky)`).

Behind the edges, the client's address is the real one (the edge reads it from the connection), so a client keeps
its node across both edges. A client whose address changes (a phone moving from Wi-Fi to mobile) lands on another
node of the pool once; the API's relay (`docs/api.md`, "Which node") sticks by the client's token instead.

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
  the pool member it went to -- two members on one line when nginx failed over mid-pool -- bytes) and
  `hearth-edge-http.log` (likewise with the member for :80).
- **What the nodes see -- the client's address, when they listen for the edge.** Passed through
  as plain TCP, a connection arrives at the node from the edge's address. Set `fleet.edges` (the
  edges' fleet addresses) in the shared config (`hearth export | hearth import` carries it) and every
  node's web feature also listens on :8443 with the PROXY protocol -- the client's address rides in
  front of the bytes, trusted only from those edges -- and says so in its status (`edge_port`). The
  edge then sends https there with the client's address (`hearth edge routes` shows `+client
  address`), so the nodes' logs, the login's sign-in throttle and bad-ips see the real client. One
  443 listener serves every site, so this happens only when every member of every site's pool listens
  for the edge; otherwise everything stays on :443 and `hearth edge status` names the node that
  does not. The firewall on a node opens :8443 only to the edges. The mail node does the same per
  port (25 -> 10025, 587 -> 10587, 143 -> 10143, 993 -> 10993, Postfix and Dovecot speaking the PROXY
  protocol, `docs/mail.md`), and the edge uses those ports, with the client's address, for every
  mail port the mail nodes all take it on. The fleet's planes are trusted by the firewall and bad-ips,
  so an edge is never banned by a node.
- **A node behind edges opens its public ports to the edges alone.** With `fleet.edges` set, the firewall
  feature on a node opens the ports the edge routes (80, 443, 25, 587, 143, 993, 53 tcp and udp -- the list
  this module keeps) only from the edges, `features.firewall.trusted_nets` and `admin_nets`, never from
  anywhere; nothing reaches a node's 443 but through the front door (`docs/firewall.md`, "Behind the
  edges"). `features.firewall.public: true` keeps a node open to everyone. The edge's own ports are marked
  public and stay so, also on an edge that is a member of the realm and carries `fleet.edges` itself.

## Gateway -- the fleet's way out

The nodes have no public address: they sit on the fleet's data network and reach the internet -- apt, Let's
Encrypt's directory, outbound mail -- through the edges, so that every packet the fleet sends leaves from an edge's
public address. `features.edge.gateway: <IPv4>` on every edge is the address the nodes route through:

```yaml
features:
  edge:
    enabled: true
    gateway: 198.51.100.254     # the same line on every edge; the nodes' default route
```

- **It is the edge feature's floating address** (`docs/redundancy.md`): keepalived floats it between the edges that
  set it, exactly as `features.mail.vip` is floated between the mail nodes -- the key is `gateway`, the machinery the
  same (the router id its last octet, the interface the one carrying this node's address on its network, nginx
  tracked, `hearth status` and the doctor report it as `edge: gateway ...`, the fleet screen lists it, the firewall
  lets VRRP in on that network). It lives on the data plane, never on a public address.
- **Every edge that sets it is ready to forward**, holder or not; only the holder has the address, so only it gets
  the traffic, and a failover moves the fleet's way out with the address. `hearth apply` writes
  `/etc/sysctl.d/90-hearth-edge-gateway.conf` (`net.ipv4.ip_forward = 1`, read at boot) and sets it live
  (`sysctl -w`; both work in an unprivileged container, where the setting is the container's own). The key removed,
  or the feature off (`hearth disable edge`, `hearth forget edge`): the file goes and forwarding is switched off.
- **The firewall feature renders the forwarding and the NAT** (`docs/firewall.md`): the edge asks it to
  (`firewall_forward()`, `docs/modules.md`), so **`edge.gateway` needs the firewall feature** on the edge -- a
  problem in `hearth status` until it is on. The data interface and network are where the gateway sits (as the vip
  work places it); the public interface is the one carrying this node's IPv4 default route (`ip -4 route show
  default`):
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
  Nothing new is opened inbound; nothing else is masqueraded -- only the data network, only out of the public
  interface. Without a gateway the forward chain stays the one-line drop it always was.
- **The nodes** set their default route to the gateway address in their own network configuration (netplan on
  Ubuntu; Hearth does not touch a node's routes), and their outbound then leaves as the holder's public address. Mail
  the fleet sends arrives from an edge's address, so the public SPF record covers it with `ip4:` of the edges'
  addresses -- or with `mx`, when the MX names resolve to the edges.

`hearth edge status` says who holds it and where the fleet's traffic leaves: `gateway 198.51.100.254 held here: the
fleet's outbound leaves as 203.0.113.11 (eth0)`, or `gateway 198.51.100.254 held elsewhere`; `--json` carries
`gateway` (address, the interfaces and networks, `held`). The doctor, with a gateway set: the address is one and is
on a network of this node (the vip checks, worded `edge: gateway ...`), the firewall feature is on,
`net.ipv4.ip_forward` is 1 (`gateway: net.ipv4.ip_forward is 0 (hearth apply)`), the live table has the nat chain
(`nft list chain inet hearth postrouting`, root), and this node has an IPv4 default route to send it out of. The
firewall's summary says `gateway for 198.51.100.0/24 in eth1 out eth0 (nat)` while it renders the rules. **An edge has
one IPv4 default route, on its public interface:** a second one into the data plane -- a clone that kept the
template's route to the fleet's gateway -- is a doctor **problem** (`gateway: this node has 2 IPv4 default routes (via
198.51.100.254 dev eth1, via 203.0.113.1 dev eth0): an edge keeps one, on its public interface ...`), because the
holder would send the fleet's outbound back where it came from (it did, once: the fleet had no egress for twenty
minutes). While both exist the NAT leaves by the route on the interface that carries an address of
`features.edge.listen`, whichever the kernel lists first. An edge's
gateway shows in the other nodes' answers and on the fleet screen as the vip `edge <address>` with no site names,
and changes no route of another edge.

## Watching the fleet from the edge

An edge is a good place for the `monitor` feature (it already holds a master key the nodes allow, it is the
machine the world reaches, and it has no mail of its own): set `features.login.smtp` to the mail node's fleet address and port
(`198.51.100.11:25`) so alerts go there, and `bad-ips` bans attackers at the front door with the fleet's shared
list once the edge has joined the realm (`hearth export | hearth import` for the database).

## Verbs

```
sudo hearth edge status [--json]     the routes in force, each node's last answer, backends not answering (exit 1)
sudo hearth edge routes [--json]     every route: kind, what it matches, where it goes, who said so (a node, or config)
sudo hearth edge refresh [--quiet]   ask the nodes now, rewrite and reload if anything changed (--quiet: say so only then)
sudo hearth edge test                nginx -t
```

**`hearth-edge-refresh.timer`** runs `hearth edge refresh --quiet` every 5 minutes (and 2 minutes after boot), so a
node that gained a site -- a feature enabled there -- is routed within that long without anyone's hand; a node that
does not answer keeps its last answer. A refresh whose routes change the set of ports the edge listens on (a mail pool
appearing brings 25/587/143/993, a dns node 53) re-renders and loads the firewall feature's rules in the same run and
says so (`the routes changed the ports the firewall opens (added 25/tcp, ...)`); the ports no longer wait for the next
`hearth apply`.

`hearth edge status` probes every backend -- every member of every pool, the mail vip for 143/993 -- and exits 1
when one does not answer (a pool keeps answering through its other members meanwhile; the stream log shows which);
`hearth doctor` does not probe (a node that is down would cost seconds at every run; that node's own doctor reports
the failure).

*Live-tested 2026-12-16: two nodes serving `login.example.com` behind one edge -- one pool of two; nginx stopped on
one member, every request through the edge still answered; started again, the log shows both members serving and
nginx failing over mid-pool; a second realm's sites on the same edge untouched throughout.*
`hearth disable edge` removes the two files and reloads nginx;
`hearth forget edge` also drops the kept answers.

## Metrics it exposes
The **`nginx`** job on `:9113` (`docs/metrics-exposed.md`), while metrics are wanted here: `prometheus-nginx-exporter`
over a `stub_status` on `127.0.0.1:8099`, the same two files the web feature writes. The stream half (443, mail
and DNS passed through) has no `stub_status`; what nginx counts here is the :80 half's connections and requests.
