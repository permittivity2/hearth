# fleet -- the fleet listener: how Hearth nodes ask each other, without ssh

Every node runs a small Hearth daemon, **hearth-fleet.service**, on its fleet address, port **8470**, over
HTTPS with the node certificate the certificates feature already issues. A node that needs to ask another
-- the one you run `hearth fleet` on, the edge, the metrics server, the monitor -- connects to it, proves
who it is with a key, and gets JSON back or a job started. ssh stays the human's (and Claude's) tool for
setting up and administering a node; **Hearth itself never uses ssh between nodes** (see "This version" at
the end for what to remove from the ssh days).

```sh
sudo hearth enable fleet                       # on every node (needs certificates)
sudo hearth fleet key                          # on the node that asks (the master): prints its public line (--line: the line alone, for a script)
sudo hearth fleet allow "hearth-key ed25519 <base64> node1" --from 203.0.113.9    # on every node it asks
sudo hearth fleet status                       # from the master: every node in fleet.nodes, one table
sudo hearth fleet doctor                       # hearth doctor on every node
sudo hearth fleet upgrade                      # the hearthd upgrade on every node: one node first, then waves of one node per pool (--serial: one after the other)
sudo hearth fleet apply                        # hearth apply on every node
sudo hearth fleet nodes                        # every node: listener, certificate name, version, last contact
sudo hearth fleet ask 203.0.113.10 status      # one node's hearth status --json, as it printed it
sudo hearth fleet security                     # every node's security facts, one line of counts each (docs/security.md)
sudo hearth fleet run 203.0.113.10 apply       # hearth apply on one node, as a job, followed to the end
sudo hearth fleet dns-challenge 203.0.113.9 set www.example.com <value>   # a DNS-01 proof on the dns node (see "DNS-01 through the listener")
```

A node in `fleet.nodes` that runs no listener yet shows in `hearth fleet status` as `UNREACHABLE: no listener
on 203.0.113.10:8470 (sudo hearth enable fleet there, then hearth fleet allow "<this line>" --from <this
address>)` -- there is no ssh fallback; enable the feature there and allow this node's key.

## Two keys, in plain words

- **The node's certificate says who answered.** The certificates feature puts the node's own name,
  `<hostname>.<base_domain>` (the first label of the hostname, lower-cased), into the node certificate
  when the fleet feature is on. A caller addresses a node by IP, so it cannot check the certificate against
  the address; instead the listener names itself in every answer (`X-Hearth-Node`), and the caller checks
  that the name is in the certificate and under `.<base_domain>`, and verifies the chain -- against **both**
  the Hearth CA when there is one here (`/etc/hearth/tls/ca.crt` or `/etc/hearth/ca/ca.crt`; the same CA
  on every node of the fleet, `hearth cert ca export | import`) **and** the system store (`/etc/ssl/certs`,
  Let's Encrypt). An estate with Let's Encrypt on some nodes and the Hearth CA on others works; the name
  decides identity. On the **first contact** the caller **pins** that name for the node's address
  (`/var/lib/hearth/fleet/nodes.yml`, root only); from then on the certificate must carry the pinned name
  before a request is sent. A node that was rebuilt under another hostname is refused until
  `hearth fleet forget <node>`.
- **A pinned name wins; a name can be pinned by hand.** The base_domain rule only decides the first contact.
  A node of **another realm** -- its name is under another base_domain -- is refused by that rule ("the
  certificate carries no name of this node under .example.com ... a node of another realm: sudo hearth fleet
  trust"); **`hearth fleet trust <node> <name>`** pins its certificate name by hand (`by_hand: 1` in
  `nodes.yml`; `hearth fleet nodes` shows "by hand"), and from then on that node is held to that name like
  any other. The case: one edge in front of two realms asks both realms' nodes for their sites. Its
  certificate must still verify here -- Let's Encrypt does by itself; the other realm's Hearth CA has to be
  imported (`hearth cert ca import`) first. `trust` writes the pin at once and then asks the listener whether
  it shows that name, as information; `forget` clears a hand pin like any other.
- **The master's key says who asked.** `hearth fleet key` makes an ed25519 key on the asking node,
  `/etc/hearth/fleet/master.key` (root only, made once), and prints its public half as one line:
  `hearth-key ed25519 <base64> <label>`. Each asking node has its own key; every node allows the keys of the
  nodes that ask it, each with the address it asks from (`hearth fleet allow ... --from`). Let's Encrypt
  cannot issue client certificates, so the client's identity is a key, not a certificate.

## How a request proves itself

Every request carries four headers: `X-Hearth-Key` (the base64 public key itself -- the listener matches it
exactly against the trusted keys), `X-Hearth-Time` (unix seconds on the master), `X-Hearth-Nonce` (16 random
bytes, base64, never reused) and `X-Hearth-Signature` (base64 ed25519 over
`<time>\n<nonce>\n<METHOD>\n<path>\n<sha256 hex of the body>`). The listener accepts a request only when

- the key is one of `fleet.masters` (else *unknown key*),
- the time is within **60 s** of the node's clock either way (else *stale time: the request is N s behind /
  ahead of this node's clock* -- a wrong clock is named as such; check NTP),
- the signature verifies (else *bad signature*),
- the caller's address is one the key is allowed from (else *address A not allowed for the key of L*),
- the nonce has not been seen in the last **5 minutes** (else *replayed nonce*).

A refusal is HTTP 401 with `{ "error": "refused: <reason>" }`; the caller prints that reason and what to do.
TLS is the transport and the server's identity; the key is the caller's identity.

## What the listener does, and nothing else

An allow-list of routes with a fixed argv behind each -- no shell, and nothing from a request reaches a
command line except as whole argv elements of `hearth`: the DNS-challenge name and value (checked first), and
`POST /verb`'s argv (below: the first word is checked against a refusal list, and it is `hearth` that runs it,
never a shell):

| route | signed | what |
|---|---|---|
| `GET /healthz` | no | `{ ok, hearthd, node }` -- is a listener there, and whose |
| `GET /status`, `/doctor`, `/features` | yes | `/usr/bin/hearth --json <verb>`, the JSON as hearth printed it; hearth's exit code in `X-Hearth-Exit` (1 is still JSON: something is wrong on the box) |
| `GET /security` | yes | `hearth --json security facts` (docs/security.md): the node's security facts as one document -- exactly that argv, never anything the master sends -- run as a **transient unit outside this listener's sandbox** (the unit has `ProtectHome=yes`: a child of the listener would see no `authorized_keys` file), under a 300 s clock; the document is kept **60 s** for every asker whatever `cache_seconds` says (a cold run takes a node tens of seconds), `X-Hearth-Age` as for the verbs; the audit line as the verbs' (`GET /security ok exit=0 4200ms`) |
| `POST /verb` | yes | body `{ "argv": ["mail","quota","x@example.com","5G"], "timeout": 60 }`: `hearth <argv...>` run here as root, no stdin, answered whole as `{ rc, out, err }` -- the verb of a feature this node runs, for a node that does not ("One hearth" below). **403** `{ error }` for a first word of `enable disable forget apply import export mcp fleet help` or any word that starts with `-`, and for an argv that is not a non-empty list of non-empty strings; **400** for a timeout that is not a whole number of seconds. rc 124 and `err: "timed out after N s"` when the clock ran out |
| `POST /jobs/apply`, `POST /jobs/upgrade` | yes | starts `hearth apply`, or the apt upgrade of hearthd followed by a full `hearth apply` (the postinst applies without installing packages, so a feature whose package list grew gets them here), as a **transient systemd unit** `hearth-job-<id>` and answers `{ job }` at once (202); 409 while one runs |
| `GET /jobs/<id>` | yes | `{ job, what, state: running\|done\|failed, rc, started, finished, log }` |
| `GET /dns/challenge` | yes | does this node publish DNS-01 proofs? `{ ok, base_domain, zones }` (`zones`: base_domain and `features.dns.zones`, every zone it publishes proofs for), or **501** `{ error }` when the dns feature is not enabled here (an asking node's doctor tells that from a refused key) |
| `POST /dns/challenge` | yes | body `{ "name": "<fqdn>", "value": "<validation>" }`: `/usr/bin/hearth dns challenge set <name> <value>` -- the TXT record `_acme-challenge.<name>` for a node of the realm that runs no dns feature ("DNS-01 through the listener" below). The name must be a DNS name **under a zone this node serves** -- `base_domain` or one of `features.dns.zones`, so a pool node's certificate may carry the sites and mail domains of other zones (a master may not plant records in a zone that is not the realm's), the value `[A-Za-z0-9_-]{1,128}` (what Let's Encrypt hands certbot); anything else is **400** `{ error }` (`'www.elsewhere.example' is not under a zone this node serves (example.com, other.example)`), nothing runs. **501** when the dns feature is not enabled here |
| `POST /dns/challenge/clear` | yes | body `{ "name": "<fqdn>" }`: `hearth dns challenge clear <name>`, the same checks |
| `GET /cert/bundles` | yes | the realm's certificate bundles this node holds (`features.certificates.scope: suite`, docs/certificates.md "Bundles for the whole realm"): `{ ok, node, scope, bundles: [ { name, names, fingerprint, not_before, not_after, issued_by, issued_at } ] }`, read from `/etc/hearth/tls/bundles/<name>/meta.json` -- no key in the list. A node that holds none answers an empty list |
| `GET /cert/bundle/<name>` | yes | one bundle (`suite`, `domains-1`, ...): the list entry plus **`fullchain` and `key`** (PEM) -- for a node of this realm that pulls it (`hearth cert pull`). The key travels inside this listener's TLS and nowhere else; the audit line names the bundle and never the key. **404** when this node holds no such bundle, or the name is none (`domains-x`, `../x`: no such path) |
| `POST /cert/refresh` | yes | an issuing dns node says a bundle changed: `hearth cert pull` starts here at once, as a transient unit of its own (`hearth-cert-pull-<id>`: the pull ends by restarting this listener when the node certificate changed, which a child of the listener would not survive) and the answer is 202 `{ ok, unit }`; **200** `{ ok, ignored }` on a node that does not run `scope: suite`. The 30-minute certificates timer is the safety net where a refresh does not arrive |

**Who may ask for a bundle.** Like every route above: a request signed with a key `fleet.masters` allows, from the
address that key is allowed from -- there is no other proof of "a node of this realm" than the key. Because the key of
a bundle is the certificate's, `fleet.masters` of a dns node should hold the realm's nodes and nothing else; an edge in
front of two realms (`hearth fleet trust`) is allowed on both and can fetch both's bundles. `hearth fleet doctor`'s list
of masters is where to look.

A job is a unit of its own, not a child of the listener: an upgrade of hearthd restarts the listener, and
the job must outlive it. Its output goes to `/var/lib/hearth/fleet/jobs/<id>.log`; the outcome is kept in
`<id>.json` once seen, so a reboot later does not lose it; finished jobs are pruned after a day. One
`apply` or `upgrade` runs at a time.

**The listener answers from a 30 s cache: N masters asking cost one run.** `hearth --json status` and
`doctor` take a node a few seconds of CPU each, and on a real realm many nodes ask them -- the fleet screen's
timer, the edges' route refresh, the dns node's records refresh, the metrics server's targets, the monitor --
so the listener keeps each verb's answer for **`features.fleet.cache_seconds`** (default **30**; `0` turns it
off) and serves it to every asker within that window: the same JSON body, the same exit code, and
**`X-Hearth-Age`** says how many seconds old it is (`0` when it just ran; `hearth fleet ask` and the client's
`ask()` carry it as `age`). The cache is per request path and query, so a variant never gets another's answer.
It is emptied when a job (`apply`, `upgrade`) starts or ends here, and whenever **`hearth apply` runs on the
node** -- every apply touches the stamp `/run/hearth/applied` at its end, and a kept answer is served only
while the stamp is as it was when the answer was made -- so a change on the node is seen by the next asker.
Before this, a 13-node realm with nine masters ran up to twenty status/doctor commands a minute on every node
and the hypervisor sat at load 12; with it, one a minute.

Every signed call and every refusal is one line in the journal under the identifier **hearth-fleet**
(`journalctl -t hearth-fleet`, or `hearth logs fleet`): the master's label, the peer address, the verb, the
result, the milliseconds -- `key=node1 from=203.0.113.9 GET /status ok exit=0 1840ms`,
`from=203.0.113.11 GET /status refused "unknown key" 1ms`, `key=edge from=203.0.113.2 POST /dns/challenge ok
312ms name=edge.example.com value=<the validation>` (the value is published in DNS: not a secret).

The listener is the one Hearth daemon that runs as **root**: it runs `hearth status --json` as root and
starts systemd jobs. Its unit is hardened as far as that still works (`/usr`, `/boot`, `/etc` read-only,
no home, a private `/tmp` and `/dev`, no new privileges); `MOJO_REVERSE_PROXY` is not set, so the peer
address is the TCP peer's and no `X-Forwarded-For` is believed. The listener re-reads the configuration
when it changes on disk, so `hearth fleet allow` and `deny` take effect at once, without a restart.

## The verbs

```
hearth fleet status [<node>...]        every node in fleet.nodes: version, enabled set, state, in one table (exit 1 if one is not ok)
hearth fleet doctor [<node>...]        hearth doctor on every node; an unreachable node is not ok
hearth fleet security [--json] [<node>...]   every node's `hearth security facts` (docs/security.md) through its listener, ten nodes at a
                                       time: one line of counts per node (unexpected listeners, outbound connections outside the realm,
                                       foreign units and cron files, unowned setuid binaries, world-writable files, uid 0 accounts,
                                       authorized keys, files dpkg -V finds changed, refused sign-ins, tokens and asks, what could not
                                       be read); --json every node's document as { node, hostname, ok, age, facts } or { node, ok: false,
                                       error }; exit 1 when a node did not answer
hearth fleet overview [--json] [--cached | --write]   the fleet grid: every node, every feature, ok/PROBLEM/DOWN/- (see "The fleet screen")
hearth fleet upgrade [--serial] [--parallel <n>] [--canary <node>] [<node>...]
                                       the hearthd upgrade on every node as a job: one node first (the canary), then waves of
                                       one node per pool at once, the masters after, this node last ("Upgrading the fleet"
                                       below); each node's version before and after and what it applied (the postinst's
                                       apply, then a full hearth apply that installs what a feature newly needs); a node that
                                       cannot be reached is reported and skipped, the roll-out stops at a node whose upgrade
                                       itself fails (the summary names the failed nodes and what was left untouched; exit 1).
                                       --serial: one node after the other in fleet.nodes order, no canary; --parallel <n>: at
                                       most n nodes in a wave (default 10); --canary <node>: that node first. Each node's line
                                       is printed as its job ends and written to the journal (journalctl -t hearth); the
                                       roll-out outlives the ssh session it was started from
hearth fleet apply [--serial] [--parallel <n>] [--canary <node>] [<node>...]
                                       hearth apply on every node as a job, in the same waves, its output under the node
hearth fleet key [--line|--json]       this node's master key (made once, root only); prints the line and the allow command;
                                       allows the key here when this node's fleet address is in fleet.nodes (it asks itself too).
                                       --line prints the bare `hearth-key ed25519 ... <label>` line and nothing else on stdout, for
                                       a script: hearth fleet allow "$(ssh master sudo hearth fleet key --line)" --from <addr>
hearth fleet allow "<line>" --from <addr>[,<addr>...]   let that master ask this node from those addresses
hearth fleet allow                     the masters this node answers to, and when each last asked
hearth fleet deny <label|key>          stop answering a master
hearth fleet nodes                     every node in fleet.nodes, and every other node asked from here (an edge's features.edge.nodes):
                                       listener answering?, its certificate name (by hand?), hearthd, last contact
hearth fleet ask <node> status|doctor|features|security   the node's hearth --json <verb>, printed as it printed it; exit code the node's
hearth fleet run <node> apply|upgrade [--no-wait]  start the job and follow its log to the end; exit code the job's
hearth fleet exec <node> <verb> [<arg>...]   run `hearth <verb> <arg>...` on that node through its listener (POST /verb, "One hearth");
                                       its output and exit code are printed and returned as they were, whatever is enabled here
hearth fleet job <node> <id>           a job's state and log (after --no-wait, or later)
hearth fleet trust <node> <name>       pin the node's certificate name by hand (a node of another realm)
hearth fleet forget <node>             clear the certificate name pinned for a node (rebuilt, or trusted by hand)
hearth fleet dns-challenge <node> set <name> <value> | <node> clear <name>
                                       a DNS-01 proof published on (or removed from) the dns node through its listener:
                                       the explicit form of what the certbot hook does on a node without the dns feature
hearth fleet requests [list|add <kind> [<json>]|run|cancel <id>]
                                       the admin page's requests in the realm's database and the features' facts (see "Admin
                                       requests and facts"); run is what hearth-fleet-requests.timer does every minute
```

`--json` on every one that prints data (`ask` prints the node's JSON always); `--dry-run` says what would
be written or started. `allow`, `deny`, `key`, `trust`, `forget`, `dns-challenge` and everything that signs
need root (the key and the state are root's). `status` and `doctor` sign too: run them as root.

**Who else asks.** The **edge** asks every node in `fleet.nodes` (or `features.edge.nodes`) for its sites at
every apply and refresh; the **dns node** asks every other node in `fleet.nodes` for the records its features publish
(`dns_records` in the status answer: the mail pool's MX, SPF, DKIM and DMARC, the web pool's sites; `docs/dns.md`,
"Records from the whole fleet") at every apply and every minute; the **metrics server** asks every other node in `fleet.nodes` for its features every
ten minutes; the **monitor** runs `hearth fleet doctor` on its timer. Each of those nodes has its own master
key (`hearth fleet key` there) that every node it asks allows from its address. A node that does not answer
is reported with the reason (`hearth edge status`, `hearth metrics targets --refresh`, the monitor's mail).
A connect that fails for a moment -- the listener was busy and did not answer the TLS handshake in time
(`SSL wants a read first`), the connection reset -- is tried again 1 s and then 2 s later before the node
is called unreachable (`... (tried 3 times)`); refused, no route or no answer at all are final at once.

## Upgrading the fleet: a canary, then waves

`hearth fleet upgrade` runs the hearthd upgrade on every node of `fleet.nodes` as a job through its listener. Since
every pool of a realm is spread over several nodes, the nodes are upgraded **in waves of one node per pool at once**
rather than one after the other; `hearth fleet apply` walks the same waves (an apply storm has the same hazards and
the same payoff). The roll-out:

1. **The status pass.** Every node's `hearth --json status` is asked at once (as the fleet overview does). Four
   fields in it are what the plan goes by: **`pools`** -- the pooled features enabled on the node, among `db dns edge
   mail webmail calendar drive notes search backupserver metrics-server monitor` (the metrics server only when
   `features.metrics.server` is on); **`vip_holder`** -- 1 when the node holds a floating address right now
   (`features.<f>.vip`, `docs/redundancy.md`); **`db_leader`** -- 1 on the leader of the database cluster (Patroni's
   role for that member); **`master`** -- 1 when the node asks the fleet (a master key and `fleet.nodes`). The
   listener serves a status up to `cache_seconds` old (30 s), so a vip that moved in the last half minute is placed
   as it was -- it still lands in a wave of its own pool, only not necessarily the last.
2. **The canary**: one node, alone, first. `--canary <node>` names it (an address of `fleet.nodes`, or the name the
   fleet screen shows), else `features.fleet.canary`, else it is the first node of `fleet.nodes` that is a plain pool
   member: its status read, no floating address held, not the database leader, no edge (the front door is no place to
   try an upgrade), not a master, and not the node the command runs on. On a realm where nearly every node is a master
   (the edges, the web and mail trios, the ops node all asking the fleet) the same rule without the master part picks
   it -- the first quiet master, never an edge or a holder -- and only a fleet with nothing quiet falls back to the
   first node whose status was read. It is upgraded as every node is (the job, then its status asked up to eight times, two seconds
   apart, until it says ok). If its job FAILED, or it is not ok afterwards, or it could not be reached, the run ends
   there: nothing else has been touched.
3. **The waves.** The other members -- every node that is not a master -- are dealt, in `fleet.nodes` order, into
   waves so that **no wave holds two nodes of one pool**: each goes into the first wave that holds none of its pools
   and has room (`--parallel <n>`, else `features.fleet.parallel`, default 10 nodes). A pool is the nodes that share a
   pooled feature; `login`, `identity`, `web`, `fleet`, `firewall`, `certificates`, `backup`, `badips` and the metrics
   client are on too many nodes to be pool keys -- a wave restarting one login node of each trio leaves the other
   login nodes up. Within a pool, the **vip holder** and the **database leader** go into the last wave of their pool
   (the first wave after every wave that holds a member of it), so the pool's other members are already up on the new
   version when the address moves. The nodes of a wave run **at the same time**: one forked child per node does the
   per-node routine (status, the job, status again) and hands its row back over a pipe; the parent prints each row
   as it arrives, in the order the nodes finish, and writes it to the journal then.
4. **A node whose status could not be read** in the status pass is kept apart: it gets a wave of its own after the
   waves, never beside another node (its pools are unknown). It may be back by then; if not, it is reported as
   unreachable and skipped, as always.
5. **The masters** -- the nodes with a master key and `fleet.nodes`: the operator's box, the metrics server, and on a
   realm with edges and dns nodes those too, since they ask the fleet for routes and records -- come after the
   waves, dealt into waves of their own by the same pool rule (three edges never restart together), numbered on from
   the members' waves (the plan line says `(masters)`), and **the node the command runs on is last of all** (its own
   listener restarts under it, as before).

**The failure policy.** A job that **FAILED** (the package did not install, the apply died) lets its wave finish --
the other nodes of the wave are already in flight -- and **stops the run**: nothing after that wave is started, the
summary names what was left untouched (`1 of 12 nodes not ok: node58 -- stopped there, the rest untouched: node59,
...`), exit 1. A node that is merely **not ok right after its upgrade** (a daemon slow to come back) does not stop the
run; it is asked once more at the end, and when it answers ok then, its line is printed again (`node57 (wave 1): ok
now (0.92.0), asked again at the end of the run`). An **unreachable** node is reported and skipped. In waves,
`hearth fleet apply` stops at a failed apply the same way (a config that fails on one node will fail on the next);
with `--serial` it reports the failure and walks on, as it always did.

**The output.** The plan first, one line per wave -- `canary: node54`, `wave 1: node55, node57, node64, ...`,
`wave 4 (status unknown, alone): 203.0.113.30`, `wave 5 (masters): node95`, `self: node97` -- then one line per node
as it finishes, its wave in brackets (`node57 (wave 1): 0.91.1 -> 0.92.0`, the apply lines indented under it), the
summary last. A wave is a number whatever its members' standing: the plan line alone says which waves are the
masters' (a row labelled by standing misled on production, where notes and drive nodes came out as "masters").
Every one of those lines goes to the journal too (`journalctl -t hearth`); `--json` prints the rows, each with its
`wave` (`canary`, `1`, `2`, ..., `self`).

```sh
sudo hearth fleet upgrade                        # a canary, then waves; the masters after; this node last
sudo hearth fleet upgrade --parallel 3           # at most three nodes in a wave
sudo hearth fleet upgrade --canary node55        # that node first, alone
sudo hearth fleet upgrade --serial               # the old walk: one node after the other, in fleet.nodes order, no canary
sudo hearth fleet apply --parallel 1             # the same plan, one node per wave
```

**Time.** On a realm of 33 nodes -- ten trios (notes, drive, calendar, search, db, dns, mail, webmail, edges, a
login trio), a backup server, a metrics/monitor node and the operator's box -- the serial walk took 24 minutes: 26
nodes at 15-30 s each, and the three edges, the three dns nodes and the metrics node at about two minutes each (the
edge asks every node for its routes and re-renders nginx and the firewall; the dns node refreshes every node's
records and checks the certificate bundles). In waves: the canary ~25 s, three waves of the trios at ~30 s each
(the slowest member sets a wave's pace), then the masters -- the edges and dns nodes, three waves of ~2 min -- and
the operator's box: **about 9 minutes**. Where the edges and dns nodes are not masters they ride in the trios'
waves and each of those takes ~2 min instead: about the same total.

**Before ten nodes apply at once.** Two nodes applying at the same moment on the shared database used to race:
their GRANT and role statements collided ("tuple concurrently updated") and a module's schema migrations had no
lock. A roll-out in waves is only safe with the **database locks** -- an advisory lock around the catalog work and
one per module around the migrations, so ten appliers queue for seconds and nine find nothing left to migrate
(`docs/db.md`, "Two nodes applying at once"). On a fleet whose nodes run a hearthd without them, use `--serial` for
that one roll-out.

## One hearth: a verb for a feature this node does not run goes to a node that does

A feature's verbs (`hearth mail quota <email> 5G`, `hearth account ...`, `hearth drive ...`) run where the feature is
enabled, because that is where its database role, its daemon and its files are. On an administrator box that runs no
services, `hearth <anything>` still works for the whole fleet: when `hearth <feature> <verb> ...` finds `<feature>` **not
enabled here** and the config has **`fleet.nodes`**, the verb is run on a node that has it, over the listener.

```
$ sudo hearth mail quota x@example.com 5G
hearth: mail is not enabled here; running on mail83
quota for x@example.com set to 5G                 <- the node's stdout, on stdout
                                                  <- its stderr, on stderr; the exit code is the node's
$ sudo hearth drive list
hearth: no node in the fleet runs drive            (exit 2)
```

- **Which node.** Every node in `fleet.nodes` is asked its `/status` (in parallel; the nodes answer from their own 30 s
  cache) and the answer says which features it has enabled and which floating addresses it holds. The node that **holds
  the feature's vip** is preferred (`vips[].held` in the status: the active member of a mail or calendar pool); a feature
  without a vip, or one whose holder is not visible, goes to the first node in `fleet.nodes` order that has it enabled.
  The map node -> enabled features is kept in `/var/lib/hearth/fleet-features.json` (root's, 0600) and used as it is
  for **60 s**; an older map, up to **a day** old, still decides where the command runs -- asking thirty nodes takes
  seconds, and features move rarely -- while a fresh one is fetched **behind the command** by a child of its own (one
  fetch at a time, `fleet-features.json.lock`; the child holds none of the command's descriptors, so a shell pipe or the
  ssh session the command ran in is not kept waiting for it), so a command is answered in a fraction of a second whether
  or not the minute is up. A map older than a day, or one with no node in it, is fetched before anything runs. A wrong guess is
  caught: when the node the map named cannot run the verb -- it is away, or the feature left it (its listener answers
  **409** `<feature> is not enabled on <node>`) -- the fleet is asked afresh and the verb runs on the node named now,
  with a second line saying so (`hearth: mail83 could not run it (...); running on mail82`); when the fresh map names
  the same node or none, the failure stands (exit 1) and the map is dropped. A miss -- no node has the feature -- on a
  map older than 5 s is asked again before it is believed, since the feature may have been enabled a moment ago.
  The node's name in the `running on` line is the hostname its status gives.
- **What comes back.** The node's stdout to this stdout and its stderr to this stderr, unchanged, and **its exit code** as
  this command's. The one `hearth: <feature> is not enabled here; running on <node>` line goes to stderr first. The global
  options (`--json --force --dry-run --verbose --quiet --data`) are sent along, placed right after the first word.
- **No stdin.** The node's verb gets an empty stdin (`/dev/null`, effectively); nothing is forwarded. A verb that reads a
  password or a bundle from stdin has to run on the node itself (`ssh <node> sudo hearth ...`). The output of each stream is
  cut at 1 MB (and says so). A verb may run up to **60 s**; the request may ask for up to 600 s (`"timeout"`), and then
  the answer is rc **124**, stderr `timed out after N s`. A verb, like `hearth --json status` for an ask, runs in a **child
  of the listener's event loop**, so a long verb or a slow status never holds up the node's other askers (until 0.87.1 the
  listener answered one thing at a time, and a master's status computing for 3 s stalled a routed verb queued behind it).
  The same ask at the same moment -- two masters' `/status` -- is one run, the later askers answered from it; a verb is
  always its own run.
- **Root.** The listener is root, and a verb is started as a **transient systemd unit** (`systemd-run --wait --pipe`, the way
  jobs leave the listener), not as a child inside the listener's own sandbox -- `hearth-fleet.service` has `/etc` and `/usr`
  read-only, which a verb that writes configuration would hit. Every master key the node allows can do this: they were
  root-equivalent already (they start `apply` and the upgrade). The asking side needs root too (the master key is root's).
- **What is refused (403, a reason, nothing runs):** an argv whose first word is **`enable disable forget apply import export
  mcp fleet help`**, or anything starting with `-`. `apply` and the upgrade have jobs (`hearth fleet run`); `fleet` would
  recurse; `export` prints the realm's secrets; `import` needs stdin; `enable`, `disable` and `forget` change what a node is
  and stay on the node (or `hearth fleet apply` after a config change); `mcp` and `help` are interactive. A node running a
  verb for a master never forwards it again (`HEARTH_FLEET_INSIDE` is set for it), so a verb cannot bounce between nodes.
  **Not here (409, `<feature> is not enabled on <node>`, nothing runs):** a verb whose first word is a feature's command
  (`features/*.yml` `command:`, else its name) when that feature is not enabled on the node -- the asker's map was stale,
  and it looks for another node instead of reading `mail is not enabled (sudo hearth enable mail)` as the verb's failure.
  A built-in word (`status`, `doctor`, `logs`, ...) is no feature's and runs.
- **Audited.** Every call, and every refusal, is one line like the others: `key=admin from=203.0.113.2 POST /verb ok 212ms
  argv="mail quota x@example.com 5G" rc=0`, `... POST /verb refused 1ms argv="export x" status=403`. The argv is in
  it, so a secret does not belong in an argument (it never did: arguments show in `ps`).
- **Without `fleet.nodes`** nothing changes: `hearth: mail is not enabled (sudo hearth enable mail)`, exit 1.
- **`hearth fleet exec <node> <verb> [<arg>...]`** is the explicit form: it runs the verb on that node whatever is enabled
  here (also for a feature this node runs, to reach another member of a pool), with no search and no `running on` line.
  `<node>` is an entry of `fleet.nodes` as it stands there, **or the name the fleet screen shows** (the hostname the node's
  status gives, with or without the domain, any case) -- `hearth fleet exec mail82 mail quota x@example.com`; so do
  `fleet ask`, `fleet run` and `fleet job`. An address is never looked up (another realm's node is reached by its address);
  a name the map does not know is passed as given, and the connect says when it does not resolve. A node of a hearthd
  before this one answers 404 `no such path`; `hearth fleet exec` says so.

## An operator's box: a master that is not a member

Where you type `hearth` need not be a node that serves anything. A slim guest with the admin and data addresses,
hearthd, and the **firewall, certificates and fleet** features alone is the operator's box: it holds a master key
that every node allows, and its `fleet.nodes` lists the whole fleet **and itself**, so `sudo hearth <anything>` there
reaches every verb (above), `hearth fleet status|doctor|overview` there is the fleet's, and `hearth fleet upgrade`
there upgrades every node and, last, itself (`docs/deploying.md`, step 10, has the build).

It is a **master, not a member**: the other masters' `fleet.nodes` -- the edges', the dns nodes', the metrics
server's, the monitor's -- do not list it. So it is not on the fleet screen, the monitor does not watch it, the
backup server does not hold it, and an upgrade started from another master leaves it alone. That is the point: it
serves nothing, no user notices it, and it may be off without a red row and a mail. What that costs, plainly:

- **Nobody tells you** when its disk fills or it falls a version behind. `hearth fleet status` there shows every
  node's version beside its own; run the fleet's upgrades from it and it never lags.
- **Its key is the only thing on it.** A lost box is rebuilt from the template in minutes -- join by `hearth export
  | hearth import`, `hearth fleet key`, the new line allowed on every node (`hearth fleet allow "<line>" --from
  <its data address>` on each, by ssh: the one task that is the human's), `hearth enable firewall certificates
  fleet` -- and nothing else is lost. Any other master (the ops node) does the same work meanwhile.
- **Its own `fleet.nodes` is its own file.** `hearth import` writes the master's plane to `config.d/fleet-plane.yml`;
  add the box's address to that list there. Nothing in `fleet.yml` but the feature's flag: a plane in `fleet.yml`
  would outrank it (drop-ins merge in name order) and the box would leave itself out of its own upgrade.

## DNS-01 through the listener

Let's Encrypt proves a name by DNS: certbot is handed a value, and a TXT record `_acme-challenge.<name>` with
that value must appear in the zone before the certificate is issued (`docs/certificates.md`). Only the nodes
that run the **dns** feature serve the zone, so only they can publish the proof -- and the **edge** (or a
metrics server, a backup server, any node that is not a dns node) has no DNS of its own. Yet every node that
runs the listener needs a certificate under base_domain with its own name in it, and on a Let's Encrypt realm
that certificate should be Let's Encrypt's too, so that the fleet verifies it from the system store with
nothing to import.

So a node without the dns feature **names a dns node of the realm**, and asks it:

```yaml
fleet:
  dns: 203.0.113.9        # the fleet address of a node that runs the dns feature (one address)
features:
  certificates:
    manager: letsencrypt
```

With that, `hearth dns challenge set|clear` on this node -- what certbot's hook runs (`/usr/libexec/hearth/
hearth-certbot-hook`) -- does not touch a zone here (there is none): it sends the signed request `POST
/dns/challenge { name, value }` to the dns node's listener, which runs the same verb there with a fixed argv,
and PowerDNS answers the proof within the minute. `clear` goes the same way when certbot is done. One code
path: on a node that *does* run the dns feature nothing changes, the verb publishes locally. The dns node
accepts a name only **under its own base_domain** and a value that looks like a validation; a request that
does not fit is refused with 400 and nothing runs. `hearth fleet dns-challenge <node> set|clear ...` is the
same request by hand, for trying the path.

**Who must allow whom.** The asking node signs with **its** master key (`hearth fleet key` there), so the
dns node allows it like any master: on the dns node, `hearth fleet allow "<the asking node's line>" --from
<its fleet address>`. An edge usually has that already (it asks the nodes for their sites). Nothing else:
the dns node needs no key of its own for this, and the asking node's own listener is not involved. (The dns node
does hold a key of its own for the other direction -- asking the nodes for the records their features publish,
`docs/dns.md`; that is the edge's arrangement, not this one.)

What the asking node says when it cannot: `no listener on <node>:8470 ...`, `<node> refused: unknown key --
on <node>: hearth fleet allow ...`, `<node>: this node runs no dns feature: fleet.dns must name one that
does` -- each on one line from `hearth dns challenge` with a non-zero exit, so certbot fails cleanly with the
reason in `hearth cert issue`'s output. `hearth cert status` shows `dns-01: published through the listener
of <node>`; the certificates doctor checks the dns node before a certificate is due (its listener answering,
accepting this node's key, running the dns feature -- a problem when a certificate is due, a note otherwise;
from a status this node's own listener runs for a master, the fleet screen's every minute, only whether the
listener answers is probed unless a certificate is due, so the dns node's journal is not one line a minute),
and the fleet feature's doctor notes `fleet.dns <node>: listener answering (<its name>)` or not. `fleet.dns`
travels in `hearth export | hearth import` with the rest of the `fleet` block, so a joining node has it; a dns
node that received it ignores it (its own feature answers) and the doctor says so.

**One dns node or more.** `fleet.dns` is one fleet address or a list (`fleet.dns: [203.0.113.9, 203.0.113.19]`):
the nodes are tried **in order** and the first whose listener answers (and takes this node's key) is the one --
`hearth dns challenge` sends the proof to the first that takes it, the certificates doctor and `hearth cert issue`
probe them in order and fail only when none answers (naming every node's reason on the one line), `hearth cert
status` names the node in use, the fleet doctor notes each, `hearth fleet nodes` lists each. Every dns node serves
the same zones from the realm database, so a proof published through any of them is seen by all. (A `clear` that
lands on another node than its `set` -- the first went down in between -- leaves the TXT until that node's next
change of its challenges; harmless.) An edge's Let's Encrypt renewal no longer hangs on one dns node being down.

## The fleet screen

One screen that says, host by host, what each node runs and whether it works: **`login.<base_domain>/admin/fleet`**
(the Fleet tile and menu entry every admin has; the same grid, compact, is the first section of the admin page).
Rows are the nodes in `fleet.nodes`, columns every feature any node enables; a cell is **ok**, **problem**
(running, but `hearth status` flags it or `hearth doctor` names it -- the words on hover and listed under the
table), **down** (enabled, and one of its units is not running) or **–** (not enabled there). The host column
carries the hostname, the fleet address, the hearthd version, uptime, free RAM and disk, an up/down badge and
"not healthy" when the doctor says so; a node that does not answer is **one red row** with the client's error
line (no listener there, refused, a certificate of another realm -- the same line `hearth fleet status` prints).
Headline numbers on top: nodes, reachable, features with problems. On a phone: one card per node, its
features as chips. The page repaints itself every 30 s and says "updated N s ago"; an overview older than
three minutes is called stale, and the page says which timer to look at.

Under the grid, two more blocks: **Versions** (each node, its address, hearthd version, uptime and when it last
answered; who is behind) and **Floating addresses** (when any node reports a vip, `docs/redundancy.md`: the feature,
the address, which node holds it -- `nobody` or `split: a, b` in red -- and the members of the pool). `hearth fleet
overview` prints the same vip lines under the terminal grid.

The daemon asks nothing of any node: it **reads what the masters keep** -- the overview is realm state, so a
master's refresh writes it **into the realm's database** (the one row `fleet.overview`, schema `fleet`,
`schema/fleet/001_overview.sql`) as well as into a file on the master. Every login node shares that database,
so a login node behind an edge's round robin shows the same grid on every request **without a master key, a
timer or a file of its own**; the page says whose overview it is and how old ("from node-a, 40 s ago").

- **`hearth-fleet-refresh.timer`**, every minute (`OnBootSec=1min`), runs `hearth fleet overview --write --quiet`
  on a node that asks the fleet -- a master key here and `fleet.nodes` set -- **and reads the overview**:
  **`features.fleet.overview: true`** says so by hand (`false` turns it off whatever else is here); else this
  node is the **metrics server** (`features.metrics.server`: it writes `fleet.prom`); else the **login** feature
  runs here -- only when the node is a master anyway: the database carries the overview to a login node, so
  nobody makes a login node a master for the fleet screen's sake. The fleet feature ties the timer to
  hearth.target on such a node and stops and unties it elsewhere (`hearth fleet key` applies the feature at
  once and says which it is; `fleet.nodes` or a feature switched by hand takes effect at the next `hearth
  apply`). A master key alone -- a node that holds one only to prove DNS-01 through the dns node (below) --
  does not make a node ask the whole fleet every minute. `hearth fleet overview` by hand works on any master;
  anywhere else the unit exits 0 with one line.
- The run asks every node for `status` and `doctor` through its listener, **in parallel** (forked children,
  ten at a time: a dead node costs its timeout once, about 6 s), merges both with the pins (certificate
  name, version, last contact), stamps the structure with `written_by` (the master's hostname) and
  `written_at`, and keeps it in two places: the row **`fleet.overview`** in the realm's database (when the
  node has a `database:` block -- a node without one, an edge or the backup server, writes the file alone, no
  error) and **`/var/lib/hearth/fleet-overview.json`**, 0640 `root:hearth`, whole and renamed into place. The
  database never fails the timer's run: when it does not take the overview (the table not there yet, the
  cluster away) the file is still written and the journal says why.
- **A reader** -- the login daemon through its own database handle, `hearth fleet overview` on a node that
  asks no nodes, `--cached` anywhere -- takes the database row while it is **fresh** (not older than three
  minutes, three refreshes); otherwise the fresher of the row and the file here; a node without a database
  block has the file alone. The page and the terminal grid say which it was and whose ("from node-a, 40 s ago
  (the realm's database)"); with nothing anywhere they say so plainly: *no fleet overview yet: no master of
  this realm has refreshed it*.
- **The doctor**: on a refreshing master, no overview yet is a note, one over five minutes old a problem, and
  the database not taking it a problem that says what to do (`hearth apply`, or `hearth db migrate fleet`,
  on a node with a database block, when the schema is missing). On a login node that is not a master, an
  overview missing or older than five minutes is a note -- *no master has refreshed the fleet overview since
  ...: check hearth-fleet-refresh.timer on the masters* -- never a problem of that node. The fleet schema is
  migrated like every module's: by the db feature's apply on the database node, and by the fleet feature's
  apply on a node pointed at a remote cluster, so the table is there before the first refresh.
- With the metrics feature on here, it also writes **`fleet.prom`** into the node exporter's textfile
  directory: `hearth_fleet_node_up{fleet_node,hostname,hearthd} 0|1`, `hearth_fleet_feature_state{fleet_node,hostname,
  fleet_feature} 0|1|2|3` (off, ok, problem, down) and `hearth_fleet_overview_seconds`. The metrics server scrapes
  them off this node, and the **Fleet overview** dashboard -- Grafana's home dashboard -- draws the same
  grid from them (`docs/metrics.md`).

```
hearth fleet overview              the grid in the terminal, from a fresh ask (exit 1 when anything is wrong)
hearth fleet overview --json       the structure: generated_at, from, features (the columns), nodes (one row each,
                                   features => { <name> => { state, problems, notes } }, warnings, problems, counts), summary
hearth fleet overview --cached     what the masters last kept -- the realm's database, else the file here -- with
                                   whose it is and when it was asked (stale after three minutes); the same on a
                                   node that asks no nodes, without the flag
hearth fleet overview --write      ask and keep it (the database, the file, fleet.prom); what the timer runs; exit 0 always
```

```
NODE                     HEARTHD  certificates  db  fleet  login  mail  web
node-a (203.0.113.9)     0.57.0   ok            ok  ok     ok     DOWN  ok
node-b (203.0.113.10)    0.57.0   ok            -   ok     -      -     PROBLEM
node-c (203.0.113.11)    UNREACHABLE: no listener on 203.0.113.11:8470 (sudo hearth enable fleet there, ...)

  node-a: mail: DOWN -- dovecot.service inactive
  node-b: web: site drive has no certificate (hearth cert renew)

3 nodes, 2 reachable, 2 features with problems
```

`GET /admin/fleet.json` (the admin role, like the page) serves the structure with `written_by`, `written_at`,
`source` (`database` or `file`), `age_seconds` and `stale`; `hearth fleet overview --json` prints it from a
fresh ask on a master, from what was kept elsewhere. The MCP server offers `fleet overview` as a read.

## Admin requests and facts

The login daemon asks nothing of any node, and the admin page runs on nodes that are not masters. So a button on
the page that needs a node -- **Renew now** on a certificate bundle, **Back up now** on a node, **Upgrade the
fleet**, the purge of a deleted account's mailbox and files -- does not run anything there: the page writes **one
row into `fleet.requests`** in the realm's database (schema `fleet`, `schema/fleet/002_requests.sql`; the class
`Hearth::Fleet::Requests`), and the page shows the row's state: *queued*, *running* on which node, *done* or
*failed* with the result. Beside the queue, **`fleet.facts`** holds, per feature and node, the small set of facts
each feature's page shows -- the certificates installed and their days left, the last backup, the mail queue, the
hearthd version and the one apt would install -- replaced every minute.

- **`hearth-fleet-requests.timer`**, every minute (`OnBootSec=2min`), runs `hearth fleet requests run --quiet` on
  **every node with a `database:` block** -- the fleet feature ties it there and stops and unties it elsewhere; an
  edge or the backup server runs nothing, and `hearth fleet requests` there says so. One run: (1) every enabled
  feature whose module has **`admin_facts`** gets its hash written under its name and this node's hostname (an
  error becomes `{ error => "..." }`), plus hearthd's own under the feature **`node`** -- `hearthd`, `candidate`
  (`apt-cache policy hearthd`, null when the cache knows none), `hostname`, `uptime` (seconds); the rows of
  features no longer enabled here go; (2) requests queued for **over an hour** are failed with *no node took it
  within an hour* -- a kind nobody serves, or a target node that is away, never sits in the queue for ever; (3) up
  to **ten claims**: the oldest queued row of the **kinds the features here serve**, with no target or this node as
  its target, taken in one statement (`UPDATE ... WHERE request_id = (SELECT ... FOR UPDATE SKIP LOCKED)`) so the
  three nodes of a pool never take the same one; the feature's method runs in an `eval`, its lines are the result
  (*done*), its `die` the result (*failed*); one line per request goes to the journal (`journalctl -t hearth`, like
  the roll-out's); (4) finished requests older than **30 days** are purged.
- **A feature adds a kind** with three optional methods on its module (`Hearth::Module` documents them):
  `admin_requests` returns `( 'certificates.renew' => { summary => '...', code => 'request_renew' } )` -- kinds are
  `<feature>.<verb-ish>`, the method gets `($self, $args_hashref)`; `admin_facts` returns the hash above;
  `serves_requests` says whether **this node** runs the kinds (default: the feature is enabled here). A kind a
  feature here declares but does not serve is **left in the queue for a node that does** -- `certificates.renew`
  only where the node orders the realm's bundles (the dns nodes), `fleet.upgrade` only on a master -- and the
  listing marks it with `*`. A kind no node serves expires after the hour.
- **The kinds today:** `certificates.renew { bundle, force }` (a dns node under `scope: suite`: what `hearth cert
  renew --bundle <name> --force` does; without a bundle, every one that is due) and `fleet.upgrade {}` (a master:
  starts `hearth fleet upgrade` as a transient unit `hearth-upgrade-<stamp>` with its output appended to
  `/var/log/hearth-fleet-upgrade-<stamp>.log`, so the roll-out outlives the worker's minute, and answers *started
  as <unit> on <host>*; a second one while it runs is refused). The backup, mail, drive and calendar features add
  `backup.run` (target = the node), `mail.kick-account { email, account_id, reason }` (the node holding the mail vip ends
  the account's open IMAP and submission connections: `doveadm kick`, `doveadm auth cache flush`; queued by every path that
  ends credentials -- a new password, a revocation, a lock, a suspension -- once per address while one waits) and
  `<feature>.purge-account { email, account_id }` for mail, drive, calendar and
  webmail (the last: the account's Roundcube user and, by cascade, its identities, preferences and caches, on any webmail
  node) -- queued by the admin page's Delete, the API's delete-account and `hearth account deprovision --purge` for the
  features not on the node it runs on (`docs/backup.md`, `docs/mail.md`, `docs/identity.md`). The worker carries out a
  purge-account only for an address that is **no live account** at the moment it runs (no row, or its status deleted):
  a row naming a live account -- one made again under the same address since the delete, or a row nobody should have
  queued -- fails with *refused: <address> is still an account (status ...): nothing removed*, and so does one when
  the accounts table cannot be read.
  The calendar feature adds **`calendar.import { import_id, account_id }`** -- not a button of the admin page but a person's own
  import of a calendar file too big for its request (`docs/calendar.md`, "Importing a calendar"): the calendar page or the API
  queues the row with the file's bytes in `calendar.imports`, and any calendar node's worker writes the events over CalDAV as
  the account and records progress and the result on that row; the fleet row's result is the one-line summary.
  The contacts feature adds **`contacts.import { import_id, account_id }`** the same way (`docs/contacts.md`, "Importing"): a
  person's contacts file too big for its request, kept in `contacts.imports`, served by the contacts node that holds the
  calendar's vip (the kind's own `serves`), written into the address book's files in batches of `import_budget` seconds --
  each batch that does not finish queues the next as a request of its own (taken in the same run when there is room), and the
  contacts feature's minute housekeeping queues again an import whose worker stopped (its lease run out), closing the request
  the stopped worker held.
  The domains feature adds **`domains.check { domain }`** (`docs/domains.md`): the admin page's Check now and the API's
  domain-status `fresh=1` queue it for the registrar's half of a check -- a node with the domains feature asks the public
  resolvers and the registrar (where its account is configured there) and records both -- and **`domains.set-glue
  { domain, to }`**: the one registrar write of Add / Set glue / Remove (setCustom to the realm's nameservers, setDefault
  back to the registrar), served only where a registrar account is configured (a kind may name its own `serves` method in
  `admin_requests`; otherwise the module's `serves_requests` decides).
  Each run also calls every enabled feature's `follow_domains` (the domains table is the source of the realm's domain
  list, `docs/domains.md`): a mail node renders its files again when its mail domains changed, the domains feature makes
  the registrar writes that wait. Nothing changed: one query each.

```
hearth fleet requests                         the queue, newest first: id, kind, state (* = no feature here serves it), asked, by,
                                              target, node, the result's first line; then the kinds served here and the facts rows
hearth fleet requests list --state queued --kind certificates.renew --limit 20   (--json: the rows, in_flight, served_here, the facts)
hearth fleet requests add certificates.renew '{"bundle":"suite","force":true}'   queue one (asked_by: cli); --target <host> for one node
hearth fleet requests run                     one run of the worker, said in full (the timer runs it with --quiet)
hearth fleet requests cancel <id>             a queued request only
```

A row: `request_id, kind, args (JSON), target, asked_by (the admin's email, or cli), asked_at, state, node (who
took it), started_at, ended_at, result`. The verbs need root (the database password is root's); without a database
block `list` says so and exits 0, `add` and `run` exit 1; before the schema is migrated (`hearth apply`, or `hearth
db migrate fleet`) they say that instead.


## The config

```yaml
features:
  fleet:
    enabled: true
    address: 203.0.113.10      # where to listen; default: the fleet address (the fleet.nodes entry that is this
                               #  node's, else the address on the metrics node's network, else the first global IPv4)
    port: 8470
    cache_seconds: 30          # a status/doctor answer is served to every master asking within this window (0: never)
    canary: 203.0.113.9        # hearth fleet upgrade|apply: the node upgraded first, alone (default: the first plain pool member of fleet.nodes)
    parallel: 10               # ... and how many nodes at most in one wave after it ("Upgrading the fleet")
    overview: true             # refresh the fleet overview here (default: where the metrics server or the login feature
                               #  server is; false turns the timer off even there)
fleet:
  nodes: [203.0.113.9, 203.0.113.10]      # the nodes `hearth fleet nodes|status|doctor` go through
  dns: 203.0.113.9                         # a node without the dns feature: the dns node whose listener publishes
                                           #  its DNS-01 proofs (letsencrypt; "DNS-01 through the listener")
  masters:                                 # who may ask THIS node -- hearth fleet allow writes config.d/fleet-masters.yml
    - key: hearth-key ed25519 <base64> node1
      from: [203.0.113.9]                  # an address or a network (a.b.c.d/bits); required
```

Hearth owns `/etc/hearth/config.d/fleet-masters.yml`; `fleet.nodes` and the rest of the `fleet` block (the
**fleet plane**: nodes, edges, dns, metrics, ai) live where you put them (the drop-ins merge) -- the
recommended place, and the one `hearth import` writes, is **`/etc/hearth/config.d/fleet-plane.yml`**. Never
`fleet.yml`: that file is the fleet *feature's* (`features.fleet.enabled`, what `hearth enable fleet` writes),
and the drop-ins merge in name order, so a plane in `fleet.yml` outranks one in `fleet-plane.yml` -- a node
that joined under an older hearthd (which wrote the plane to `fleet.yml`) and then had a `fleet-plane.yml`
written by hand kept reading the import's list, and an administrator box left itself out of its own fleet
(`hearth fleet upgrade` upgraded every node but it). **The doctor and `hearth apply` look for this**: a plane block
(`nodes`, `edges`, `dns`, `metrics`, `ai`) in `fleet.yml` is a **problem** when it differs from `fleet-plane.yml`'s
(that file is being ignored: `fleet.nodes in fleet-plane.yml is ignored. Move the block to fleet-plane.yml and run hearth
apply`), and a note while the two agree or there is no `fleet-plane.yml` yet (nothing is wrong today; the next import
would write a file it outranks). The **firewall** feature opens 8470 to the masters' addresses alone
-- never to everyone; with no masters, no port is opened. `hearth fleet allow` applies the firewall at once
when it is enabled here.

**A node joins with its trust in place.** `hearth export` on a master bundles the `fleet` block (nodes,
edges, metrics, the masters it answers to itself) and -- when it has a master key -- its own public line with
its fleet address as `fleet.master`. `hearth import` on the joining node writes `fleet.nodes` and the rest
when it has none yet, and **allows every master in the bundle through the same path as `hearth fleet
allow`** (`config.d/fleet-masters.yml`, the firewall following), the exporting node first: a node trusts its
master from the moment it joins. `hearth enable fleet` there, and the master's `hearth fleet status` lists it.
A master that is not the exporting node (an edge, a metrics server) is allowed with `hearth fleet allow` by
hand, or is in the exporter's own masters and travels that way.

## Doctor and status

`hearth status` shows `answering on 203.0.113.10:8470, 2 masters`; `hearth doctor` checks that the
listener answers on its address, that the certificate carries the node's name, and reports a malformed
`fleet.masters` entry as a problem, and a `cache_seconds` that is not a number; on a master that refreshes
the overview, an overview over five minutes old is a problem too (the refresh timer is not running it), and so is the
realm's database not taking it (the words say what to do). Notes (not problems): no master allowed yet (and how to allow one), a
master that has never asked, no master key on this node (only needed to ask others), no overview yet, and with
`fleet.dns` set whether each dns node's listener answers (`fleet.dns 203.0.113.9: listener answering (ns.example.com)`;
`fleet.dns` naming this node while the dns feature is off here is a problem). `hearth fleet nodes` lists the
dns node(s) with the rest.

## Pools and floating addresses

A pool is the nodes of the fleet that run a feature; nothing lists it (`docs/redundancy.md`). What the
listener adds for pools is in the status answer: `hearth --json status` carries `vips: [ { feature, address,
held, hosts } ]`, one entry per floating address the node floats, whether it holds it now (`held` 0 or 1) and the
site names reached at it (`hosts`, what the edge sends there: `docs/edge.md`), and
the fleet overview keeps that list per node (`nodes[].vips`) for the fleet screen and `hearth fleet overview
--json`. A vip's trouble -- keepalived not running, the holder flag disagreeing with the interface, a vip that
cannot be floated on the node -- comes through `hearth fleet doctor` as `<feature>: vip <address>: ...` lines,
so the grid files them under the feature. Beside `vips`, the status answer carries the four fields a roll-out in
waves plans by -- `pools`, `vip_holder`, `db_leader`, `master` ("Upgrading the fleet" above).

## Files

| path | what |
|---|---|
| `/etc/hearth/fleet/master.key` | this node's master key (root, 0600; `hearth fleet key`) |
| `/etc/hearth/config.d/fleet-masters.yml` | who may ask this node (`hearth fleet allow` / `deny`) |
| `/var/lib/hearth/fleet/nodes.yml` | the certificate name pinned for each node asked from here (`by_hand: 1` when `hearth fleet trust` wrote it) |
| `/var/lib/hearth/fleet/seen.json` | which master asked last, and when (the doctor's note, `hearth fleet allow`) |
| `/var/lib/hearth/fleet/jobs/` | job records and logs, a day |
| `/var/lib/hearth/fleet-overview.json` | the fleet overview as this master last kept it (`hearth fleet overview --write`, the timer; 0640 root:hearth) -- the fallback; the realm's database row `fleet.overview` is what every login node reads |
| `/run/hearth/applied` | touched by every `hearth apply` at its end: the listener drops its cached status/doctor answers when it changes |
| `/var/lib/prometheus/node-exporter/fleet.prom` | the same as numbers for the metrics server, when the metrics feature is on here |
| `/etc/hearth/tls/node-fullchain.crt`, `node.key` | the certificates feature's; the listener serves them |
| `fleet.requests`, `fleet.facts` (the realm's database) | the admin page's requests and the features' facts (`hearth fleet requests`, `hearth-fleet-requests.timer`; "Admin requests and facts") |

`hearth forget fleet` keeps `/var/lib/hearth/fleet` and the overview file (`--data` removes them) and never touches the master key;
the overview row in the database is the db feature's (`hearth forget db --data` drops the whole database). A
`hearth-fleet-refresh.timer` that `hearth disable fleet` masked on a master is unmasked by forget whether or not a key
is still here (the state remembers which feature masked it).

## This version

**Hearth no longer uses ssh between nodes.** `hearth fleet status|doctor|upgrade|apply`, the edge's route
discovery, the metrics server's targets and the monitor's fleet check all go through the listeners; there
is no ssh fallback. What is left from the ssh days, and what to do with it:

- `fleet.user` and `fleet.ssh` in the config are not read any more; `hearth doctor` and `hearth apply` note
  "fleet.user/fleet.ssh are no longer used" while they are there -- delete the lines.
- The ssh key hearth made until 0.54, `/etc/hearth/fleet/id_ed25519` (and `.pub`, and hearth's
  `known_hosts`), is removed by the next `hearth apply` on each node ("removed the old ssh fleet key").
- The `hearth-fleet@<host>` lines it put into `~/.ssh/authorized_keys` of `fleet.user` on every node are
  yours to remove, by hand: Hearth never touches a person's `authorized_keys`.
- The one-time move: `hearth enable fleet` on every node, `hearth fleet key` on each node that asks (the
  admin's node, the edge, the metrics server, the monitor's node), `hearth fleet allow "<its line>" --from
  <its address>` on every node it asks -- or `hearth export | hearth import` for a new node, which carries
  the trust. `hearth fleet nodes` shows every listener answering with its name; `journalctl -u ssh` shows
  no `hearth-fleet` key again.
