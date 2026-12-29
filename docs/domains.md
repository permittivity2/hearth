# domains -- the suite's domains: owners, registrars, delegation and registration checked

`hearth enable domains` keeps one table of every domain the suite serves (`identity.domains`, schema identity 021) and
checks each one from the outside: does the world reach it through the suite's nameservers, and is its registration in
good standing. The admin page's **Domains**, the API (`domains-list`, `domain-status`, `my-domains`) and hearth-cli
(`admin domains ls|status`) read the same rows.

What a row says:

| field | meaning |
|---|---|
| domain | lower case; the suite's `base_domain` is a row too (`base`) |
| owner | an account (`account_id`), or **no user**. A deleted account leaves its domains with no user (ON DELETE SET NULL) |
| registrar | the name of a registrar account under `features.registrar.providers` (docs/registrar.md); empty = not known, the registration is not checked |
| state | `added` (nothing checked yet) -> `glue-pending` (waiting for the public resolvers to see the suite's nameservers) -> `active` (both agree); `removing` is the next stage's |
| glue | per public resolver: the NS set it names for the domain, each nameserver's addresses, ok or not and why, when |
| expected | what the glue was compared with: the suite's nameservers (ns1/ns2.<base_domain>, `features.dns.nameservers`) at their public addresses (the i-th name at the i-th `features.dns.public_ip`, as the zone and the registrar's glue have them) |
| registration | the registrar's word at its last ask: good standing (not expired, an ordinary status, owned by the account), the expiry and days left, transfer lock, auto-renew, WHOIS privacy, the nameservers it holds; or the error when it could not be asked |

## Enabling and importing

```sh
sudo hearth enable domains           # on one node or a few (a pool checks once: a database lock)
sudo hearth domains import           # rows for base_domain, the mail domains, the dns zones, and what the mail and dns
                                     # nodes report in their facts; the owner from each domain's catch-all (@domain ->
                                     # an account, enabled); then a first glue check of each new row
sudo hearth domains import other.example --registrar main     # a domain named outright, at that registrar account
sudo hearth domains list             # the table
sudo hearth domains status example.org [--fresh]              # one domain in words; --fresh asks now
sudo hearth domains check [--all] [--domain <d>]              # what the timer runs
```

The import is idempotent: a second run adds nothing, and fills in only a missing registrar or owner. The registrar
account of a new row is `--registrar`, else the pin under `features.registrar.domains`, else the only account
configured on the node, else the account that lists the domain (one list call per account), else none.

The feature needs the suite's database (identity's schema) and nothing else; it requires identity on the node. The
registrar's half of a check runs only where `features.registrar.providers` names the domain's account (the key file
is root's, docs/registrar.md): put the domains feature on the node that holds the registrar key. A node without it
still checks the glue and leaves the registrar to a node that has it.

## The checks

`hearth-domains-check.timer` runs `hearth domains check` every 5 minutes on every node with the feature. The first
to take the database's advisory lock (`hashtext('hearth.domains.check')`) does the run; the others find it taken.
A run looks at what is due:

- the glue of every domain `added` or `glue-pending` whose last check is older than `pending_minutes` (5), and of
  every `active` one older than `active_minutes` (60);
- the registrar of every domain with a registrar account whose last ask is older than `registrar_minutes` (60): one
  list call per account (the lock and auto-renew flags), then one info call per domain -- a suite of 26 domains asks
  Namecheap 27 times an hour, under its limits (50 a minute, 700 an hour).

**The glue check** asks each public resolver (`resolvers`, default 8.8.8.8 and 1.1.1.1, recursion desired, UDP,
three seconds a question) for the domain's NS records and the A records of each nameserver it names and of each the
suite expects. It is ok when every resolver names exactly the suite's nameservers and each of those answers at
exactly its expected address. A pending domain becomes `active` the first time both agree (`active_since`); an
active domain whose glue goes wrong stays active and the doctor reports a problem. Resolvers cache: after the
registrar is changed, the parent zone's TTL (up to two days for some TLDs) can pass before both agree.

**The registrar check** is `Hearth::Registrar::Provider::standing` (docs/registrar.md): a status other than
Ok/Active/Locked (a hold, a suspension, "Expired"), an expired registration, or a domain the account does not own
or no longer lists is not good standing. A transfer lock is a safety catch, reported, never a fault.

**Check now** (the admin page, per row and on a domain's page) and `domain-status?fresh=1` (the API) ask the
resolvers at once from the login or API node and record the answer, and queue the fleet request `domains.check
{domain}` for the registrar's half: a node with the domains feature takes it within a minute (docs/fleet.md "Admin
requests and facts"), and Requests shows its result. Neither the page nor the API ever holds a registrar key.

## The doctor and the alerts

On a node with the feature, `hearth doctor` reports per domain:

- problem: an active domain whose delegation is not the suite's (with the resolver's words), a registration not in
  good standing, a registration that runs out within 14 days (with whether auto-renew is on);
- note: a registration that runs out within 30 days, a domain waiting for its delegation for over a day, a glue check
  older than a day, a registrar that could not be asked.

`domains.prom` (docs/metrics-exposed.md) carries the same per domain; the metrics server's alerts
`DomainDelegationWrong` (30 minutes), `DomainRegistrationNotInGoodStanding` (2 hours) and `DomainExpiresSoon` (under
14 days) fire from it.

## Configuration

```yaml
features:
  domains:
    enabled: true
    resolvers: [8.8.8.8, 1.1.1.1]   # the public resolvers asked
    pending_minutes: 5              # glue while a domain waits
    active_minutes: 60              # glue once it is live
    registrar_minutes: 60           # the registrar, at most this often per domain
    nameservers: [ns1, ns2]         # optional: what the delegation should be; default the dns feature's own (its block
    public_ip: [203.0.113.5]        #   on a dns node, else the dns nodes' facts in the suite's database)
```

## What is not here yet

This is stage 1: the table, the registrar framework, the read-only status and the periodic checks. Adding a domain
(the zone, the mail domain, its DKIM key, the certificate bundle, the catch-all to its owner, then the registrar's
nameservers and the wait for the glue), assigning it to another account or to no user, re-pointing its nameservers
and removing it are the next stages. No registrar write call is made by this feature. Hearth never buys or renews a
domain and never pays for anything.
