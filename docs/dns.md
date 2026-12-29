# dns -- authoritative DNS for base_domain

`hearth enable dns` (needs `db`) installs PowerDNS with its PostgreSQL backend on the realm's database
and serves `base_domain` authoritatively. You do not edit records: hearth derives them and rewrites
the zones on every `hearth apply`.

What the zone for `base_domain` contains:

- `SOA` (primary `ns1.<base_domain>`, contact `hostmaster.<base_domain>`, serial bumped on change) and one
  `NS` per nameserver;
- `A` records for the apex, every nameserver under the zone, and **every host the web feature serves**
  (`www`, `login`, your sites), all pointing at `public_ip` (every address of it, when it is a list; with
  `health_aware` one LUA record per name that answers with the addresses up, "Health-aware records" below) -- a site with a
  dotted host in another zone the realm serves (`host: www.other.example` with `other.example` in `zones`) gets its `A`
  the same way, in that zone; a host in a zone nobody here serves gets none, and the doctor says so;
- what the other features publish -- **on this node and on every other node of the realm** ("Records from the
  whole fleet", below): the mail feature's `MX`, SPF, DKIM and DMARC records, and -- for every
  account's own domain (`ann.<base_domain>`, `docs/mail.md`) -- a **wildcard** `*.<base_domain>` `MX` and SPF
  `TXT`, one pair for them all. A wildcard never answers for a name that has records of its own (`login`,
  `mail`, a site): `hearth dns test anything.<base_domain> MX` names the mail host, `hearth dns test
  login.<base_domain> MX` has no answer. No wildcard `A`, so a typo is not a host; no wildcard DMARC, so
  `_dmarc.ann.<base_domain>` falls back to the domain's `_dmarc` (what a verifier does when the wildcard TXT it
  finds there is not a DMARC record);
- the extra records from the config.

```yaml
features:
  dns:
    enabled: true
    public_ip: 203.0.113.5        # what the world reaches this node at (default: the first global IPv4);
                                  # a list [203.0.113.5, 203.0.113.6] when several edges front the fleet: an A record each
                                  # (a nameserver name gets one of them, the i-th, like its glue)
    health_aware: false           # true, with two or more addresses in public_ip: every public name is one LUA record
                                  # answering with the addresses that answer on health_port ("Health-aware records")
    health_port: 443              # the port the nameserver probes on every public address
    health_ttl: 120               # the LUA records' ttl
    cache_ttl: 20                 # pdns's packet and query caches, seconds; 0 = none ("Caches and a pool of dns nodes")
    listen: [203.0.113.9]         # where pdns binds (default: every global IPv4 on this node; never the
                                  # loopback, so systemd-resolved's stub on 127.0.0.53 is left alone)
    nameservers: [ns1, ns2]       # NS names under base_domain (default [ns1])
    hostmaster: hostmaster        # SOA contact, hostmaster@base_domain
    ttl: 300
    zones: [other.example]        # more zones: SOA + NS, the records the features publish for names under them (a site's
                                  # host, a mail domain's MX/SPF/DKIM/DMARC), and the records you list for them
    caa: true                     # a CAA record at every zone's apex naming Let's Encrypt as the one authority that may
                                  # issue, while features.certificates.manager is letsencrypt (default on; none with the
                                  # Hearth CA -- "The CAA record")
    records:
      - { name: mail, type: A, content: 203.0.113.6 }           # mail.<base_domain>
      - { name: '@', type: MX, content: '10 mail.example.com.' }
      - { zone: other.example, name: '@', type: A, content: 203.0.113.5 }
```

A config record for a derived name (say `www`) replaces the derived one. A config `CNAME` displaces every derived
record of its name whatever the type (a name with a CNAME can hold nothing else -- the zone's SOA and NS stay even so),
and the doctor names a config that puts a CNAME beside another record at one name, or at a zone's apex. Hearth owns the zones it
writes: anything else found in them is removed on apply. Zones created by other means are listed by
`hearth dns zones` but left alone.

Delegation is the registrar's job: `hearth registrar ns <base_domain> set ns1.<base_domain> ...` and
`hearth registrar glue <base_domain> ns1.<base_domain> set <public_ip>` (the registrar feature).

## Zones from the domains table

The zones are `base_domain`, `features.dns.zones` and the domains table's zones (docs/domains.md "The table is the
source"): a domain added through the domains API is served within a minute -- `hearth-dns-refresh.timer` rewrites the zones
every minute, on a dns node alone in its fleet too -- and a row that asks for it gets `mail.<domain>` at the public
addresses (a config record of the same name and type still wins). A zone the table brought and no longer has (its removal
is through) is dropped from the database at the next refresh; a config zone is never dropped that way.

## The CAA record

When Let's Encrypt signs for the realm (`features.certificates.manager: letsencrypt`, `docs/certificates.md`), every
zone served here -- `base_domain` and each of `zones` -- gets **`<zone>. CAA 0 issue "letsencrypt.org"`** at its
apex beside the SOA and NS: a certification authority checks CAA before issuing, so with the record in place no other
authority issues a certificate for the domain or any name under it, whoever asks. With the Hearth CA signing there is
no record: the realm's own CA is no public authority to name, and a CAA record naming nobody would stop nothing. The
record follows the manager -- switch to Let's Encrypt and the next apply publishes it, switch back and it goes --
and **`features.dns.caa: false`** turns it off (the doctor notes a `caa: true` beside a manager that is not Let's
Encrypt). A config record `{ name: '@', type: CAA, content: '0 issue "other-ca.example"' }` replaces the derived one,
as every config record does; add `issuewild` or `iodef` records the same way. `hearth dns test <zone> CAA` shows what
the nameserver answers.

## Health-aware records

With two edges a plain `A` record per address keeps handing out a dead edge until its ttl runs out. **`health_aware:
true`** (default false: nothing changes for a realm that does not set it) with **two or more addresses in `public_ip`**
writes every name that means "at the public address(es)" -- the apex, `www`, every site the web feature serves, the mail
host's names (`mail.`, `imap.`, `smtp.`), a site with a dotted host in another zone served here, whatever a node of the
fleet publishes as `@public` -- as **one PowerDNS LUA record** instead of a set of `A` records (ttl `health_ttl`, 120):

```
A "ifportup(443, {'203.0.113.5','203.0.113.6'}, {selector='all', backupSelector='all', minimumFailures=2, interval=20})"
```

An `A` record whose answer is computed when asked: the nameserver itself opens TCP to **port 443 (`health_port`) on
every public address every 20 s**, from its own point of view (the edges' public addresses, `docs/edge.md`), takes an
address out after **two failures in a row** (so a dead edge is gone within about 40 s, not a ttl) and puts it back when
it answers again; the answer is **every address that is up** (`selector='all'`: clients still spread over the edges),
and **when none is up, all of them** (`backupSelector='all'`): a name is never without an answer, and a check that
cannot be trusted changes nothing. To a resolver it is an ordinary `A` answer; `dig <name> A` shows the addresses, and
`hearth dns records` shows the record as it is stored: type `LUA`, the content above, who publishes the name.

What stays plain: the **nameserver names** (`ns1`, `ns2`): their glue at the registrar is one static address each, and
the names the delegation rests on must not depend on a check. A config record for a derived name replaces the LUA
record like any derived record (a config `A` for `www` beats it). MX, SPF, DKIM, DMARC and the other record types are
untouched -- only an `A` at the public address becomes LUA. With **one** public address, or the switch off, every
record is plain `A` as before; with one address the doctor notes that `health_aware` does nothing.

pdns answers LUA records only with **`enable-lua-records=yes`**, which hearth writes into `pdns.d/hearth.conf` while
the switch is on (a config change: pdns restarts). The doctor asks the **running** daemon (`pdns_control
current-config`) -- the switch set but the daemon without it is a problem, as is the apex not answering as `A` (a LUA
record pdns does not evaluate is no A record at all: NXDOMAIN for every site, the apex an empty answer). Ubuntu's `pdns-server` is built with Lua (it depends on
`libluajit`), so nothing more is installed. `hearth dns status` says whether the records are plain or health-aware.

## Records from the whole fleet

The zone follows the features of **every node of the realm**, not only this one. In a fleet the mail feature runs
on the mail pool and the sites on the web pool, machines without a dns feature; their MX, SPF, DKIM, DMARC and
site names must reach the zone all the same, and they do by themselves:

- **Every node says what it publishes.** `hearth --json status` on any node carries `dns_records`: the records
  each enabled feature would put in the zone if the dns feature were local -- the same `dns_records()` the
  modules have always had (`docs/modules.md`; mail: MX, SPF and their wildcards, DKIM under its selector,
  DMARC, the `mail.`/`imap.`/`smtp.` names; web: every site under base_domain), each
  `{ zone, name, type, content, ttl?, feature }`, the name whole (`hearth1._domainkey.example.com`). A record
  that means "this name, at the public address(es)" is **symbolic**: its content is the word **`@public`**,
  because only the dns node knows `features.dns.public_ip` -- and it is a list when several edges front the
  fleet, so the dns node writes one A record per address (or, `health_aware`, the one LUA record -- "Health-aware
  records"), exactly as for its own sites. The DKIM TXT carries the
  mail node's key, so the key that signs is the key that is published.
  ```json
  { "zone": "example.com", "name": "example.com", "type": "MX", "content": "10 mail.example.com", "feature": "mail" }
  { "zone": "example.com", "name": "notes.example.com", "type": "A", "content": "@public", "feature": "web" }
  ```
- **The dns node asks.** At every `hearth apply`, and every minute from **`hearth-dns-refresh.timer`**
  (`hearth dns refresh --quiet`), the dns node asks every node in `fleet.nodes` but itself for its status through
  the fleet listener (`docs/fleet.md`): it needs a master key the nodes allow, like the edge -- `sudo hearth fleet
  key` on the dns node, `hearth fleet allow "<its line>" --from <its address>` on every node (or `hearth export |
  hearth import`, which carries the trust). The last answer per node is kept in
  `/var/lib/hearth/dns/fleet-records.json`: a node that stops answering **keeps its records in the zone** until it
  is taken out of `fleet.nodes`, and the doctor says since when it has not answered.
- **A dns node that cannot hear a node never shrinks a zone.** While any node of `fleet.nodes` has **never** answered
  this dns node (no master key here yet, its key not allowed there, no listener), this node's view is not the whole
  truth, and a zone is only ever **added to**: what the database holds beyond the view -- another dns node put it
  there, or this one while it could hear -- is kept, the zone is written only for what the view adds (a DNS-01 proof,
  a site of this node), and the doctor names it as a **problem**: `zone example.com: 12 records kept that this node
  cannot account for -- 1 node of the fleet never answered (203.0.113.11); the zone is never shrunk to this node's view
  alone (a master key here: hearth fleet key; allowed on them: hearth fleet allow)`. Before this, a second dns node
  without a key allowed on the mail pool rewrote the shared zones from its own view (336 records where the first
  wrote 417) and the two flapped every minute. Once every node has answered, the zone is rewritten whole as before.
- **A fresh dns node says "first refresh pending"**, not `0 records from 0 nodes`: until the first ask -- `hearth
  apply`, or the timer within the minute -- `hearth status` and `hearth dns status` say the other nodes have not been
  asked yet and how to ask now.
- **One record set.** The dns node's own modules come first, then the nodes in address order, merged: the same
  record from several nodes is **one record** (two mail nodes, one MX; two web nodes both serving
  `notes.<base_domain>`, one A set), and anything only one node says is in (the union). A record of which only one
  content makes sense -- a DKIM key under its selector, a DMARC or SPF policy, a CNAME -- is kept from the **first
  source** when the sources disagree, and the disagreement is a doctor note (`records conflict:
  hearth1._domainkey.example.com TXT: mail-b (203.0.113.11) says ..., mail-a (203.0.113.10) says ... -- keeping
  mail-a's`). Config records still beat everything for their name and type.
- **Each record is filed by its name**, under the longest zone served here (`base_domain`, `zones`) that the name
  falls under. The `zone` a node wrote is only its guess -- a web node does not know this node's `zones`, so a site
  with a dotted host travels under its parent domain (`www.other.example` as `{ zone: other.example }`); a mail domain
  under base_domain (`sub.example.com` in `features.mail.domains`) is no zone of its own and its MX, SPF, DKIM and DMARC
  land in `example.com`'s zone; a name under a child zone served here (`zones: [sub.example.com]`) goes to the child,
  where the parent's copy would be hidden by the delegation. A record whose name is under **no** zone served here is
  **left out**, and the doctor notes it with its publisher (`web-a (web) publishes records under no zone served here,
  left out: www.elsewhere.example A -- add the zone to features.dns.zones, or publish them at the nameserver that
  serves it`): a site or mail domain whose DNS is elsewhere, or a zone missing from `zones`.
- **A single node sees nothing new.** With no other node in `fleet.nodes` nothing is asked and nothing changes:
  the zone is derived from this node's own features as before, and `hearth dns refresh` says so and exits.

`hearth dns records` has a **FROM** column -- which node (and feature) publishes each record: `here (dns)`,
`here (web)`, `mail-a (mail), mail-b (mail)`, `config`; `--json` carries `from` in full. `hearth status` counts them
(`serving 1 zone on 203.0.113.9, 40 records (17 from 3 nodes)`), and the doctor notes a node in `fleet.nodes`
that has never answered (and why: no listener, a key not allowed), one that stopped answering, one running a
hearthd too old to publish its records, and every conflict.

**A new zone is served at once.** PowerDNS keeps the list of zones it serves (the zone cache, rebuilt every
`zone-cache-refresh-interval` = 300 s) and answers REFUSED for a name under a zone it has not seen yet; after
adding a zone hearth runs `pdns_control rediscover` (the backends list their zones again, the cache is rebuilt
now) and then `pdns_control purge` (the packet and query caches, so a negative answer does not outlive a record).

## DNS-01 proofs in the database

Let's Encrypt's DNS-01 proof is a TXT record `_acme-challenge.<name>` that certbot's hook publishes with `hearth dns
challenge set <name> <value>` (on a node without the dns feature, through a dns node's listener: docs/fleet.md). They
used to live in a state file on the dns node that took the request, which every **other** dns node's zone refresh
(every minute) did not know -- it rewrote the zone from its own view and erased the proof while certbot waited. They are
now rows in the realm's database (`dns.challenges`: `name`, `value`, `set_by`, `set_at`; schema/dns/001_challenges.sql,
migrated by `hearth apply` on a dns node), and the zone derivation of **every** dns node reads them: a proof set through
one node is in the zones of all, whichever refresh writes next.

Several values per name coexist (the wildcard and the apex of one domain are two TXT values at one name; an order of a
the `suite` bundle sets 80 of them), `challenge clear <name>` removes every value of the name, and a row older than an hour is
purged by the next read -- an order that died leaves nothing behind. A node with no database block, or whose database
has no `dns` schema yet, keeps the proofs in `/var/lib/hearth/dns-challenges.yml` as before. The TTL of a proof record
stays 60 seconds. This is what makes `scope: suite` of the certificates feature (docs/certificates.md, "Bundles for the whole
realm") safe with three dns nodes.

## Several dns nodes writing one zone

Every dns node of a pool writes the same zones into the one shared `pdns` schema -- at `hearth apply`, every minute from
the refresh timer, and from the certbot hook's `hearth dns challenge`. A zone is rewritten as DELETE + INSERT in one
transaction, and at PostgreSQL's READ COMMITTED two such transactions on one zone do not see each other: the second
one's DELETE waits for the first one's rows, finds them gone when the first commits, cannot see the rows the first
inserted, and inserts its own beside them. On 2026-12-28 two production dns nodes rewrote `mailmasker.org` in the same
second and every record of it was stored twice (`superchump.com` and `thedude.vip` the same way); PowerDNS answers a
duplicate once, but `pdnsutil check-all-zones` calls the zones broken ("Duplicate record found in rrset").

- **The zone lock.** Each zone is read, compared and written in one transaction that first takes
  `pg_advisory_xact_lock(hashtext('hearth.dns.zone:<zone>'))` (dropping a zone too). A second node waits at most
  **`features.db.lock_wait_seconds`** (60 by default; then `dns: waited 60 s for the lock on zone example.com, another
  dns node is writing it -- run it again, or raise features.db.lock_wait_seconds`), then reads what the first wrote and
  writes only when its own view still differs -- usually nothing. COMMIT releases the lock; a killed hearth's connection
  drops it. A new zone's `domains` row is made under the same lock.
- **A zone holding a duplicate is rewritten whole** at the next sync, once (`updated zone example.com (37 records, serial
  ...); 37 duplicate records dropped`), so a refresh heals what an older hearthd or a hand left behind.
- **The doctor** says it as a problem, on every dns node (the database is the pool's): `66 duplicate records in 3 zones
  (mailmasker.org 37, superchump.com 14, thedude.vip 15): the same record stored twice -- sudo hearth dns dedupe
  --dry-run, then sudo hearth dns dedupe`. Two rows are the same record when the zone, name, type, priority and
  content agree (a ttl apart counts as the same, as for pdnsutil); a zone's SOA rows are one record whatever their
  serials; the rows `pdnsutil rectify-zone` writes for empty non-terminals (no type) are never counted.
- **`sudo hearth dns dedupe [<zone>...] [--dry-run]`** removes the duplicate rows -- the lowest id of each record stays --
  in one transaction per zone under the zone lock, purges pdns's caches, writes one line per zone into the journal
  (`journalctl -t hearth`: `dns dedupe: mailmasker.org: removed 37 duplicate rows (37 records held more than once)`) and
  says the total. `--dry-run` counts and changes nothing; a second run says `no record is held twice in any zone`.
  The SOA serial is left alone: PowerDNS was already answering each record once.
- **`hearth_dns_duplicate_records{zone}`** in `dns.prom` (node exporter's textfile collector) after every zone sync and
  every dedupe: the extra rows per zone in the database, 0 for a clean one; the alert `DNSDuplicateRecords`.

No unique index is added to PowerDNS's `records` table: the schema is the package's own `schema.pgsql.sql`, applied as
shipped, and an index would make the first apply after an upgrade fail on a zone that already holds duplicates.

## Caches and a pool of dns nodes

PowerDNS keeps two caches: the answers it has built (the packet cache, `cache-ttl`) and the database lookups it has made
(the query cache, `query-cache-ttl`, and `negquery-cache-ttl` for a name it found nothing for). hearth sets all three to
**`features.dns.cache_ttl`** seconds, 20 by default (pdns's own default for the first two; its negative default is 60);
`0` turns them off, so every answer is read from the database. With several dns nodes behind round-robin edges the
caches are what can hold a proof back: the row is in the shared database the moment `challenge set` writes it, but a
node that answered for that name a moment before keeps its older answer until the cache runs out. So the verb, having
purged its own caches, asks every **other** dns node `fleet.dns` names (the entries that are not this node's addresses)
to publish the same proof through its listener -- that node finds the row in place and purges its caches, and asks
nobody further -- and the certbot hook waits 20 s more before Let's Encrypt is told to look. The dns nodes of a pool
must allow one another's keys for this (`hearth fleet allow`, carried by `export | import`); a peer that cannot be
asked is a line in the certbot output, not a failure, and its answer catches up when its cache expires. The cutover
night of 2026-12-21 ran with the caches off by a hand-written drop-in for want of this; 20 s is the ordinary setting.

## How it runs

Before `pdns.service` starts, hearth creates the `pdns` system user (the package would, but hearth needs
the config file owned by it first), a `pdns` database role with its own password
(`/etc/hearth/secrets/dns.password`), the `pdns` schema in the realm's database loaded from the
distribution's `schema.pgsql.sql`, and `/etc/powerdns/pdns.d/hearth.conf` (gpgsql backend, the listen
addresses, AXFR off, no DNSSEC yet, `enable-lua-records=yes` while `health_aware` is on). A changed configuration restarts pdns; record changes are live at
once (the backend reads the database).

With the database on another node the role and schema are made there too, as the cluster's superuser with the
password `hearth import` brings (`docs/db.md`, "Roles of the features on a shared database"). `dns.password` is the
same on every dns node: one whose file does not open the existing role is told to import it, never to overwrite it.

## Verbs

```
hearth dns status [--json]            read-only: the line hearth status shows, the zones, the nameservers, public_ip,
                                      health_aware (plain A, or LUA records and the port probed), N records (M from the
                                      fleet's nodes; "first refresh pending" before the first ask), the last refresh and
                                      what each node said, the records kept because a node of the fleet is unheard
sudo hearth dns zones                 zones in the database, serial, record count, which hearth manages
sudo hearth dns records [<zone>]      what is in the database for a zone, and which node or feature each record came from (FROM)
sudo hearth dns refresh [--quiet]     ask every node in fleet.nodes for its records now and rewrite the zones if anything
                                      changed (--quiet: the timer's form, silent unless a zone was rewritten)
sudo hearth dns dedupe [<zone>...] [--dry-run]
                                      remove records stored twice (the lowest id stays), one transaction per zone under
                                      the zone lock, journaled; --dry-run counts ("Several dns nodes writing one zone")
hearth dns test [<name> [<type>]]     ask this node's pdns (default: SOA of base_domain); exit 1 if it fails
sudo hearth dns challenge set <name> <value> | clear <name>
                                      publish or remove a DNS-01 proof: the TXT record _acme-challenge.<name> (ttl 60,
                                      several values per name coexist, pdns caches purged) -- what the certbot hook runs
```

**DNS-01 proofs.** The certificates feature with `manager: letsencrypt` proves every name by a TXT record at
`_acme-challenge.<name>`; certbot's hook runs `hearth dns challenge set <name> <value>` and `clear <name>` when
done. The pending proofs live in `/var/lib/hearth/dns-challenges.yml` and are derived into the zone like
every other record (the name must be under a zone served here). A node of the realm **without** the dns feature
(the edge) runs the same verb: it sends the proof to a dns node `fleet.dns` names (one address, or a list tried in
order: the first that takes it), through that node's fleet listener, and the dns node publishes it with this verb
(`docs/fleet.md`, "DNS-01 through the listener" -- the dns node allows the asking node's key). The listener takes a
name under **any zone the dns node serves** -- `base_domain` or one of `zones` (a pool node's certificate carries the
sites and mail domains of other zones) -- and refuses a name under none of them before anything runs. Several dns
nodes serve the same zones from the realm database, so any of them publishing is enough.

`hearth status` probes pdns for the SOA of base_domain: "serving 1 zone on 203.0.113.9".

## Metrics it exposes
The **`pdns`** job (`docs/metrics-exposed.md`): PowerDNS's built-in webserver answers `/metrics` on port 8081, bound
to the listen address that is in `fleet.nodes` (else the first listen address; one address, never 0.0.0.0 -- the
login service may hold 8081 on the loopback), allowed from `fleet.metrics`, the loopback (the doctor's probe) and
itself. No API, no key: the metrics path needs none. Written into `pdns.d/hearth.conf` while metrics are wanted
here; pdns restarts on the change.

**`dns.prom`** (the node exporter's textfile collector, written after every zone sync -- the refresh timer, every minute --
and every `hearth dns dedupe`): `hearth_dns_duplicate_records{zone}`, the rows of each zone in the database that
duplicate another row (0 for a clean zone). The alert `DNSDuplicateRecords` fires when any stays above 0 for 30 minutes.
