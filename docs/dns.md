# dns -- authoritative DNS for base_domain

`hearth enable dns` (needs `db`) installs PowerDNS with its PostgreSQL backend on the suite's database
and serves `base_domain` authoritatively. You do not edit records: hearth derives them and rewrites
the zones on every `hearth apply`.

What the zone for `base_domain` contains:

- `SOA` (primary `ns1.<base_domain>`, contact `hostmaster.<base_domain>`, serial bumped on change) and one
  `NS` per nameserver;
- `A` records for the apex, every nameserver under the zone, and **every host the web feature serves**
  (`www`, `login`, your sites), all pointing at `public_ip` (every address of it, when it is a list);
- what the other features publish: the mail feature's `MX`, SPF, DKIM and DMARC records, and -- for every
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
    listen: [203.0.113.9]         # where pdns binds (default: every global IPv4 on this node; never the
                                  # loopback, so systemd-resolved's stub on 127.0.0.53 is left alone)
    nameservers: [ns1, ns2]       # NS names under base_domain (default [ns1])
    hostmaster: hostmaster        # SOA contact, hostmaster@base_domain
    ttl: 300
    zones: [other.example]        # more zones: SOA + NS, plus the records you list for them
    records:
      - { name: mail, type: A, content: 203.0.113.6 }           # mail.<base_domain>
      - { name: '@', type: MX, content: '10 mail.example.com.' }
      - { zone: other.example, name: '@', type: A, content: 203.0.113.5 }
```

A config record for a derived name (say `www`) replaces the derived one. Hearth owns the zones it
writes: anything else found in them is removed on apply. Zones created by other means are listed by
`hearth dns zones` but left alone.

Delegation is the registrar's job: `hearth registrar ns <base_domain> set ns1.<base_domain> ...` and
`hearth registrar glue <base_domain> ns1.<base_domain> set <public_ip>` (the registrar feature).

## How it runs

Before `pdns.service` starts, hearth creates the `pdns` system user (the package would, but hearth needs
the config file owned by it first), a `pdns` database role with its own password
(`/etc/hearth/secrets/dns.password`), the `pdns` schema in the suite's database loaded from the
distribution's `schema.pgsql.sql`, and `/etc/powerdns/pdns.d/hearth.conf` (gpgsql backend, the listen
addresses, AXFR off, no DNSSEC yet). A changed configuration restarts pdns; record changes are live at
once (the backend reads the database).

With the database on another node the role and schema are made there too, as the cluster's superuser with the
password `hearth import` brings (`docs/db.md`, "Roles of the features on a shared database"). `dns.password` is the
same on every dns node: one whose file does not open the existing role is told to import it, never to overwrite it.

## Verbs

```
sudo hearth dns zones                 zones in the database, serial, record count, which hearth manages
sudo hearth dns records [<zone>]      what is in the database for a zone
hearth dns test [<name> [<type>]]     ask this node's pdns (default: SOA of base_domain); exit 1 if it fails
sudo hearth dns challenge set <name> <value> | clear <name>
                                      publish or remove a DNS-01 proof: the TXT record _acme-challenge.<name> (ttl 60,
                                      several values per name coexist, pdns caches purged) -- what the certbot hook runs
```

**DNS-01 proofs.** The certificates feature with `manager: letsencrypt` proves every name by a TXT record at
`_acme-challenge.<name>`; certbot's hook runs `hearth dns challenge set <name> <value>` and `clear <name>` when
done. The pending proofs live in `/var/lib/hearth/dns-challenges.yml` and are derived into the zone like
every other record (the name must be under a zone served here). A node of the suite **without** the dns feature
(the edge) runs the same verb: it sends the proof to a dns node `fleet.dns` names (one address, or a list tried in
order: the first that takes it), through that node's fleet listener, and the dns node publishes it with this verb
(`docs/fleet.md`, "DNS-01 through the listener" -- the dns node allows the asking node's key). Several dns nodes
serve the same zones from the suite database, so any of them publishing is enough.

`hearth status` probes pdns for the SOA of base_domain: "serving 1 zone on 203.0.113.9".

## Metrics it exposes
The **`pdns`** job (`docs/metrics-exposed.md`): PowerDNS's built-in webserver answers `/metrics` on port 8081, bound
to the listen address that is in `fleet.nodes` (else the first listen address; one address, never 0.0.0.0 -- the
login service may hold 8081 on the loopback), allowed from `fleet.metrics`, the loopback (the doctor's probe) and
itself. No API, no key: the metrics path needs none. Written into `pdns.d/hearth.conf` while metrics are wanted
here; pdns restarts on the change.
