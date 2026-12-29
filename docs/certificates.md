# certificates -- TLS for every site and for mail

`hearth enable certificates` gives this node **one certificate for every name it serves**:
`base_domain`, every site of the web feature (landing, login, webmail, your own sites) and the
mail host names. It lands in `/etc/hearth/tls/`:

| file | what |
|---|---|
| `node.key` | the private key (0600, root) |
| `node.crt` | the certificate |
| `node-fullchain.crt` | certificate + issuer chain -- what nginx, Postfix and Dovecot are pointed at |
| `ca.crt` | the Hearth CA certificate (internal manager only; a copy of `/etc/hearth/ca/ca.crt`) |

The web feature then listens on **:443** with it (every site), and the mail feature serves it on
25/587 (STARTTLS), 143 (STARTTLS) and 993 (IMAPS) instead of its self-signed certificate. Nothing to
configure on their side: they look for `node-fullchain.crt` whenever the certificates feature is enabled.

## Two ways to get the certificate: `manager`

```yaml
features:
  certificates:
    enabled: true
    manager: internal            # or letsencrypt
```

### `internal` (default) -- a CA made on this node
`/etc/hearth/ca/ca.key` + `ca.crt` ("Hearth CA <base_domain>", EC P-256, ten years) are made on
enable; the node certificate (EC P-256, one year by default) is signed by it. Nothing leaves the
machine and nothing has to be reachable from the internet -- the right answer for a homelab that is
not (yet) public.

Browsers trust it once the CA certificate is installed on the device:

```sh
sudo hearth cert ca > hearth-ca.crt        # then import it: Keychain / certmgr / the browser's authorities / update-ca-certificates
```

Until that is done, browsers warn (and plain HTTP stays available: the web feature does not redirect
to https with the internal CA unless you set `features.web.https_redirect: true`).

### `letsencrypt` -- certbot with DNS-01 challenges answered by the dns feature
```yaml
features:
  certificates:
    enabled: true
    manager: letsencrypt
    email: hostmaster@example.com   # the Let's Encrypt account (default hostmaster@<base_domain>)
    staging: false                  # true: Let's Encrypt's staging CA (test certificates, no rate limits)
```
A staging certificate is trusted by neither browsers nor the fleet -- the other nodes' masters verify this node's
listener against the public CAs, so they report it `UNREACHABLE` until a production one is in place (`staging:
false`, then `hearth cert renew --force`); the apply line that issues, `hearth cert status` and the doctor say so
while it is. The proof is DNS: the zone must be `base_domain`'s *public* zone, delegated to the realm's PowerDNS (the
**dns feature**). Then no port has to be open for the proof: certbot calls
`/usr/libexec/hearth/hearth-certbot-hook`, which runs `hearth dns challenge set <name> <token>`; the
dns feature publishes the `_acme-challenge.<name>` TXT record (ttl 60, PowerDNS caches purged) and
removes it afterwards (`clear`). Who answers that verb depends on the node:

- **the dns feature on this node** -- the proof is published here; or
- **`fleet.dns: <a dns node's fleet address>`** (or a list of them, tried in order) -- a node without the dns
  feature (the edge, a metrics or backup server) sends the proof to that node's **fleet listener**, signed with
  this node's master key, and the dns node publishes it (`docs/fleet.md`, "DNS-01 through the listener"). On
  the dns node: `hearth fleet allow "<this node's line>" --from <this node's fleet address>`. `hearth cert
  status` shows `dns-01: published through the listener of <node>` (the first that answers); the doctor checks
  the dns nodes before a certificate is due and complains only when none answers.

Every name on the certificate must be under a zone the dns node serves -- `base_domain` or one of its
`features.dns.zones` (a site with a dotted host, `www.other.example`; a mail domain of its own): the proof is a TXT record
in that zone, and the dns node (its listener, or `hearth dns challenge` on the node itself) refuses to plant one anywhere
else. The listener says which zones it serves when asked, and the doctor names a certificate name under none of them
before certbot fails on it (`the dns node 203.0.113.9 serves example.com, other.example; no DNS-01 proof can be published
for www.elsewhere.example -- add its zone to features.dns.zones on the dns node, or take the name off the certificate`).

Without either, `hearth apply` says so: *letsencrypt needs the dns feature on this node, or fleet.dns naming
a node that runs it*. Certificates are ECDSA. certbot's own timer stays masked; renewal goes through
Hearth's (below), which runs `certbot renew` and copies the result into place (`hearth cert deploy`). With
Let's Encrypt the web feature **redirects :80 to https** by default (`features.web.https_redirect`).

*Live-tested: the internal manager on the test nodes; the letsencrypt path with the dns feature on the
internet-facing node of a realm (2026-12-07), and through the listener from its edge (2026-12-13).*

## When a new certificate is issued
`hearth apply` and the daily **`hearth-certificates.timer`** (`hearth cert renew`, 04:30 + up to 1 h)
issue a new certificate when

- there is none yet,
- a **name was added** (a new site, mail enabled, `names:` changed) -- also when the name comes from a feature
  enabled on its own (`hearth enable contacts` adds contacts.<base_domain>: that apply reissues at once; several
  features on one line, `hearth enable notes drive contacts`, reissue **once**, after the last of them, with every
  name on -- the modules that collect from the others (certificates, web, dns) catch up at the end of the command,
  not after each feature, which had cost one issuance and one restart of every consumer per feature),
- it expires within `renew_days` (default 30) -- for letsencrypt, certbot's own 30-day rule,
- the CA changed (internal).

After every new certificate the enabled features that use it are told (`tls_changed`): nginx is
reloaded, Postfix reloaded, Dovecot reloaded (restarted when its config had to change).

## Options
```yaml
features:
  certificates:
    names: [extra.example.net]   # names besides the derived ones (they must point at this node)
    days: 365                    # internal: validity of the node certificate
    renew_days: 30               # reissue this many days before expiry
    scope: node                  # node (a certificate of its own) | suite (bundles from the dns nodes; letsencrypt only -- below)
    bundle_domains: 40           # suite: domains per customer bundle (two names each, 80 of Let's Encrypt's 100)
    batch_minutes: 60            # suite: a new domain waits this long for company before its bundle is reissued
fleet:
  dns: 203.0.113.9               # letsencrypt on a node without the dns feature: the dns node that publishes its proofs
```

## Verbs
```
hearth cert status [--json]    the names, the certificate, who signed it, when it expires, what is due
hearth cert issue              a new certificate now
hearth cert renew [--force]    reissue if due (what the timer runs)
hearth cert renew --bundle <name> [--force]   `scope: suite`: order or pull one bundle
hearth cert bundles [--json]   `scope: suite`: the bundles, their domains, expiry, who ordered, installed here
hearth cert pull               `scope: suite`: fetch the realm's bundles from the dns nodes and install them
hearth cert metrics            write certificates.prom (the metrics page's numbers) now
hearth cert account [export|import]   `scope: suite`: the one Let's Encrypt account, as text on stdout / from stdin
hearth cert ca                 print the Hearth CA certificate (internal)
hearth cert deploy             letsencrypt: copy certbot's current certificate into place and reload
```

## Removing
`hearth disable certificates` stops the timer. The web feature drops :443 at the next apply; mail keeps
pointing at the node certificate until its next `hearth apply`, which puts the self-signed one back.
The CA and the certificate files stay (they are in every backup); `apt purge hearthd` removes them.

## One CA for the whole fleet
Each node makes its own CA, so with two nodes your devices would have to trust two. Share one instead:
export it from the node that has the CA you want and import it on every other node, over a pipe (the key
never touches a command line or a file in between):

```sh
ssh node-a 'sudo hearth cert ca export' | ssh node-b 'sudo hearth cert ca import'
```
`import` checks the bundle (a private key and a CA certificate that belong together), keeps the node's
previous CA aside as `/etc/hearth/ca/ca-<stamp>.{crt,key}`, installs the new one, reissues the node
certificate with it and reloads nginx, Postfix and Dovecot. `hearth cert status` shows the CA's sha256
fingerprint, so you can see that every node agrees. New nodes: import before enabling the web and mail
features, or right after -- it is the same command either way.

## Bundles for the whole realm (`scope: suite`)

With one certificate per node, a realm of 32 nodes orders 32 certificates, each name set changes with the
features on the node (three orders per `hearth enable`), and Let's Encrypt's limits -- 50 certificates a week
per registered domain, 300 new orders per three hours per account -- are the fleet's problem. **`scope: suite`**
turns it around: no node orders for itself. The dns nodes order a few **bundles** of wildcard certificates for
the whole realm; every other node pulls them.

```yaml
features:
  certificates:
    enabled: true
    manager: letsencrypt        # `scope: suite` is Let's Encrypt's (wildcards need DNS-01)
    scope: suite                # node (default: a certificate of its own, everything above) | suite
    bundle_domains: 40          # domains in a customer bundle: 80 names, Let's Encrypt allows 100
    batch_minutes: 60           # a new domain waits this long for company before its bundle is reissued
    renew_days: 30
fleet:
  dns: [203.0.113.9, 203.0.113.10]   # the dns nodes -- every node but a dns node pulls from them
```

### The bundles

| bundle | covers | changes when |
|---|---|---|
| `suite` | `<base_domain>` and `*.<base_domain>`: every app name, every node's own name, `mail.`/`imap.`/`smtp.` | almost never -- never because a customer domain came or went |
| `domains-1`, `domains-2`, ... | the other domains of the realm, **apex and wildcard each**, at most `bundle_domains` (40) domains per bundle | a domain is added; at renewal |

What is wanted is **derived at every round** from the config of the moment -- no list to maintain. On the
issuing node: base_domain; the zones in `features.dns.zones`; `features.mail.domains`; the hosts the features here
say they serve (`tls_names`) and `features.certificates.names`, each mapped to the zone that holds it. A host under
base_domain that the wildcard does not reach (`a.b.<base_domain>`, two labels deep) joins the `suite` bundle by
name; a host under no zone the dns node serves is a doctor note, not an order.

The one lasting state is **which bundle a domain belongs to**, in the realm's database
(`certificates.bundle_domains`, schema `certificates`): a domain keeps its bundle for life; a new domain fills the
emptiest bundle that has room; the 41st opens `domains-2`. The first run fills them one after the other (40, 40,
20 for 100 domains), and a run again moves nobody.

**Churn.** Additions are batched: a bundle is reissued once for the domains that arrived in the last
`batch_minutes`, and at most once per `batch_minutes` -- except a bundle that has no certificate yet, which is
ordered at once. A removal does nothing by itself: the domain is marked dropped, stays in the certificate (an extra
name is harmless) and falls off at the bundle's next renewal; wanted again before that, it is simply back.
After a failed order the next try waits three hours (`hearth cert renew --force` tries now).

### The pre-flight: one bad name fails the whole order

Let's Encrypt fails an order if **one** name fails validation -- one domain that was moved at the registrar would
leave the other 39 without renewal. So the issuer pre-flights every domain before it asks: this realm's dns serves
the zone, and the **delegation** the registry gives (Net::DNS, `libnet-dns-perl`: the parent zone's own servers are
asked for the NS set) names our nameservers, all of them. A domain that fails is **set aside**: left out of the order,
named in `hearth cert status` and the doctor with its reason, and tried again at every round -- when it passes it
is an addition like any other. The domains of a bundle are pre-flighted again before every order, so one that
stopped passing since the last is found out before it costs a validation.

**Every domain failing on the lookup is the resolver's fault, not the domains'.** When two or more candidates all fail
because their delegation could not be looked up (`cannot look up its delegation: ...`), nothing is set aside: the round
orders no customer bundle (the `suite` bundle needs no pre-flight and is ordered as usual), fails with one line that
names the cause -- `the pre-flight could not look up any delegation (no nameserver of its parent zone answered): the
resolver on this node; no customer bundle ordered` -- and the doctor says the same until a round gets answers
(`hearth cert renew` tries now). The first production run had set 25 domains aside in one go because the box's
`resolv.conf` search domain was appended to the TLD query. A lone domain whose lookup fails is set aside as before: one
failure is no verdict on the resolver.

### Who orders: the dns nodes

A node orders only when it runs the dns feature (it holds the zones; the fleet already trusts its key
everywhere, and every node's key is allowed on it for DNS-01). Several dns nodes share the work through the database:
`certificates.bundles` has a row per bundle, and a node **claims** it (`renewing_since`, `renewing_by`; one
statement, `FOR UPDATE SKIP LOCKED` -- a row another node holds is skipped, not waited for); a claim older than 90
minutes is a node that died and is taken over. A failed order releases the claim and keeps the reason
(`last_error`), shown by `hearth cert bundles` and the doctor. The private **key is never in the database**: it
lives on the issuing node's disk and travels only over the fleet listener's TLS.

The orders use certbot as before (`--cert-name hearth-<bundle>`, the manual DNS-01 hooks), with two differences:
the proofs go into the realm's database (`dns.challenges`, docs/dns.md) so that a zone refresh on **any** dns node
includes them, and the hook waits for the proofs to settle after the **last** one only -- 80 names are not 80 waits.

**One Let's Encrypt account per realm.** The dns nodes share it: `hearth export | hearth import` carries
`/etc/letsencrypt/accounts` (a tar in base64, from a dns node that has one), `hearth cert account export | import`
does it by hand. A second dns node that registered an account of its own is a second account at Let's Encrypt
(ten per address per three hours); import the first one before the second node's first order. Importing moves
another account aside as `accounts.<stamp>` -- certbot refuses two accounts for one server.

### Everyone else: pull

Every node's `hearth-certificates.timer` runs `hearth cert renew` **every 30 minutes** under `scope: suite` (a drop-in,
`*:0/30` with five minutes of spread; the daily one when the scope goes back to `node`). On a node that does not
order it asks the first dns node of `fleet.dns` that answers -- signed with its own key, through the listener -- for
`GET /cert/bundles` (names, fingerprints, dates) and fetches what is newer with `GET /cert/bundle/<name>` (the chain
**and the key**; docs/fleet.md). Nothing is installed that does not check: the key must belong to the certificate,
the names must be the ones the list promised, it must not have expired. **Newer means newer:** a listed certificate
older than the one installed here -- by the certificates' own `notBefore`, then by when they were issued -- is never
installed, `--force` or not (`bundle suite: 203.0.113.10 lists an older certificate (issued 2026-12-22 14:21) than the
one here (2026-12-22 14:25): kept ours`), and a node that sees the realm's database takes the row's fingerprint as the
truth of what the newest is -- the peers only say where to fetch; a peer listing another certificate is not followed.
(An issuer's `renew --force` once pulled a peer's four-minute-older copy over the certificate it had just ordered and
published: the database said one thing, every node held another.) **`hearth apply` on a puller pulls**: the
certificates feature's apply step fetches, installs and links the bundles it lacks before the web and mail features
render, so a node switched to `scope: suite` has its bundle at that apply, not at the next timer run. A node wants the `suite` bundle always, and
the customer bundles when it runs web, mail, webmail or dns (a dns node holds them all, to give them to the others).
After an order the issuer also pushes `POST /cert/refresh` to every node of `fleet.nodes`, which then pulls at once;
the timer is the safety net.

What a pull installs, in `/etc/hearth/tls/bundles/<name>/`: `fullchain.crt`, `cert.crt`, `key`, `postfix.pem`
(the key and then the chain in one file -- what Postfix's SNI map wants) and `meta.json`. The key and `postfix.pem` are
**0600 root:root**: nginx, Postfix and Dovecot read their keys as root at start, as they always have of `node.key`.

**`node.crt`, `node-fullchain.crt` and `node.key` become symlinks to the `suite` bundle**, so every consumer that
knows nothing of bundles -- the fleet listener, the AI daemon, the metrics exporters, nginx's default server -- works
unchanged. Two consumers learn bundles:

- **web** serves each site with the bundle that holds the site's host (`ssl_certificate` per server block); a site
  under base_domain keeps the path it always had (the link). A new bundle re-renders the sites and reloads nginx.
  A site whose hosts are in two bundles is served with the first host's; the doctor says to split it.
- **mail** gives Postfix a `tls_server_sni_maps` file (`/etc/postfix/hearth-sni`, one `mail.<domain>` per line of the
  other mail domains) and Dovecot a `local_name mail.<domain> { ... }` block each; the default certificate stays the
  the `suite` bundle.

### Verbs and the doctor

```
hearth cert status             the role (issuer or puller), the node certificate, every bundle, what is set aside
hearth cert bundles            the bundles: domains, names, expiry, who ordered it, whether it is installed here
hearth cert renew              on a dns node: order what is due, then pull; elsewhere: pull (what the timer runs)
hearth cert renew --bundle domains-1 --force     order that bundle now, due or not
hearth cert pull               fetch and install, now
hearth cert account export | import              the Let's Encrypt account
```

The doctor reports: a bundle **due and not renewed** (a problem when its last order failed, a note otherwise; expired
is a problem); an order **stuck** (a claim older than 90 minutes); a bundle installed here **older than the realm's
newest for more than two hours**, or not installed although the realm has it; the node certificate **not a link** to the
the `suite` bundle; the **domains set aside**, named with their reasons (a note); a host this node serves that **no installed
bundle covers** (a note); and under `scope: suite` a node with **neither the dns feature nor `fleet.dns`** (a problem: there
is nowhere to get a certificate).

### On the admin page: the facts and "Renew now"

Every minute, `hearth fleet requests run` (docs/fleet.md, "Admin requests and facts") writes the feature's **facts** for this
node into the realm's database: `certificates` -- the certificates installed here (under `scope: suite` every installed bundle,
with its `bundle` name; otherwise the node's own, `bundle: null`), each with `names`, `issuer`, `not_after` (unix time) and
`days_left` -- and, **where this node orders the realm's bundles** (a dns node under `scope: suite`), `bundles`: `name`,
`domains`, `not_after`, `days_left`, `ordered_by`, `ordered_at`, `installed_here`, `current`, the domains `set_aside` and
the `last_error`. Files on disk and the realm's database: nothing is asked of any node. The admin page's Certificates page
reads them, and its **Renew now** queues a request of kind **`certificates.renew`** with `{ bundle, force }` -- served only by a
node that orders bundles, which does what `hearth cert renew --bundle <name> --force` does there and records the round's lines
(or the errors) as the result; without a bundle, every bundle that is due. Under scope node nothing serves the kind: a node's own
certificate is reissued on the node (`hearth cert renew --force`), and the request expires after an hour.

### On the metrics page

Every node with the metrics feature's node exporter writes **`certificates.prom`** into its textfile directory (whole,
renamed into place) after every pull, order and issue, and with each run of the monitor; `hearth cert metrics` writes it
now and `hearth forget certificates` removes it. Nothing secret is in it: names, dates, counts, states. The metrics
server's **Certificates** dashboard (`metrics.<base_domain>`, folder Hearth) reads it, and so do three alerts.

| Metric | Where | Meaning |
|---|---|---|
| `hearth_cert_scope{scope}` | every node | 1; `node` or `suite` |
| `hearth_cert_bundle_not_after_seconds{bundle,kind}` | every node | when the installed certificate ends (unix time); scope node: `bundle="node"`, `kind="node"` |
| `hearth_cert_bundle_current{bundle}` | every node | 1 = installed is the realm's newest, 0 = behind; always 1 under scope node; absent while the node has not learned the newest (a pull keeps the last listing in `bundles/.newest.json`) |
| `hearth_cert_names{bundle}` | every node | names the installed certificate covers |
| `hearth_cert_domain_info{domain,bundle,state}` | nodes that see the realm database | 1 per domain; state `in`, `pending` (assigned, not in the certificate yet), `set_aside`, `dropped` (leaves at the next renewal); `base_domain` is listed in bundle `suite` |
| `hearth_cert_domain_set_aside_info{domain,bundle,reason}` | same | 1 per set-aside domain; the reason cut to 120 characters |
| `hearth_cert_bundle_info{bundle,kind,issued_by}` | same | 1 per bundle |
| `hearth_cert_bundle_domains{bundle}`, `hearth_cert_pending_additions{bundle}` | same | domains assigned (not counting the leaving ones) / waiting for the next order |
| `hearth_cert_set_aside_domains` | same | all set-aside domains |
| `hearth_cert_bundle_issued_at_seconds{bundle}` | same | when the newest certificate was issued |

The dashboard shows four counters (bundles ending within 14 days, nodes behind, domains set aside, domains waiting), a
table of **every domain** (its bundle -- the group --, state, when the bundle ends, days left, and the public probe's
earliest expiry on the domain's probed sites, `probe_ssl_earliest_cert_expiry`, matched by the last two labels of the
probed host), a row per **bundle** (names, domains, who ordered it, issued, expires, days left, nodes current of nodes
total), a table of **every node** (installed bundle, current or behind, days left), the set-aside domains with their
reason, the domains waiting, and the days left per bundle over time. Under scope node the same page shows each node's own
certificate as bundle `node`. The alerts: `HearthCertBundleExpiring` (under 14 days for an hour), `HearthCertNodeStale`
(behind the realm's newest for 2 h), `HearthCertDomainSetAside` (a domain set aside for a day); `docs/metrics.md`.

### Rolling it out

0. **Every node of the realm first runs a hearthd that knows `scope: suite`** (`hearth fleet upgrade`). The `suite`
   bundle has no name of the node in it, only `*.<base_domain>`: a hearthd from before reads a node's own name off its
   certificate to pin it, and **refuses a listener that shows a wildcard** ("the certificate carries no name of this
   node") -- the dns node that switches first would be unreachable to every master that was not upgraded yet. It is also
   what makes a node's own check ("the certificate does not carry this node's name") accept the wildcard. (Seen on the
   estate, 2026-12-22: the first dns node flipped before the others were upgraded, and the edges lost its routes until
   they were.)
1. Every dns node needs the database (it has one), `libnet-dns-perl` (the letsencrypt manager's package list brings it)
   and the **same `features.dns.zones`**; every other node needs `fleet.dns` naming the dns nodes and its key allowed on
   them (it is, for DNS-01 already).
2. On the first dns node: `scope: suite` in the certificates config, `sudo hearth apply`. It migrates the schemas,
   assigns the domains, pre-flights them, orders `suite` and `domains-1` (certbot, a few minutes), installs them,
   links `node.*` and tells every node of `fleet.nodes` to pull. `hearth cert status` shows the bundles.
3. `hearth export` on that node now carries the Let's Encrypt account: import it on the other dns nodes **before**
   their first order (or run `hearth cert account export | import`), then give them `scope: suite` too. They pull what
   the first holds and order nothing until something is due.
4. Every other node: `scope: suite`, `sudo hearth apply` (or wait for the push). `hearth cert status` there shows the
   installed bundles and the links; web and mail are told and reload. Check from outside: `openssl s_client -connect
   <node>:443 -servername <site>` shows the wildcard certificate and a trusted chain.
5. The per-node lineages (`/etc/letsencrypt/live/hearth`) are not used any more; they renew nothing. Remove them
   once the realm has run a renewal.

The Hearth CA (`manager: internal`) and `scope: node` are untouched by all of this.
