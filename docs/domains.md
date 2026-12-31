# domains -- the realm's domains: owners, registrars, delegation and registration checked

`hearth enable domains` keeps one table of every domain the realm serves (`identity.domains`, schema identity 021) and
checks each one from the outside: does the world reach it through the realm's nameservers, and is its registration in
good standing. The admin page's **Domains**, the API (`domains-list`, `domain-status`, `my-domains`) and hearth-cli
(`admin domains ls|status`) read the same rows.

What a row says:

| field | meaning |
|---|---|
| domain | lower case; the realm's `base_domain` is a row too (`base`) |
| owner | an account (`account_id`), or **no user**. A deleted account leaves its domains with no user (ON DELETE SET NULL) |
| registrar | the name of a registrar account under `features.registrar.providers` (docs/registrar.md); empty = not known, the registration is not checked |
| state | `added` (nothing checked yet, or a registrar write waiting) -> `glue-pending` (waiting for the public resolvers to see the realm's nameservers) -> `active` (both agree); `removing` (mail refused, the zone kept until the world no longer asks the realm) -> `removed` (the tombstone: no zone, no mail, restorable until `keep_until`) |
| no_registrar | added with `--registrar none` (identity 023): no registrar account of the realm holds it -- a test domain, or one whose registration expired. Shown as **TEST (no registrar)** in the lists and on its status; Hearth never asks a registrar about it |
| keep_until | a removal's time: until then `restore` brings the domain back; after it the checker purges the row once no node's config names the domain |
| serves | what the realm does for it: `mail`, `dns`, `names` (identity 022; "The table is the source") |
| delegate | where its DNS is meant to be: `suite`, or `registrar` (handed back) |
| pending | the registrar write that waits for the node holding the account, with what it waits for or why it was refused |
| glue | per public resolver: the NS set it names for the domain, each nameserver's addresses, ok or not and why, when |
| expected | what the glue was compared with: the realm's nameservers (ns1/ns2.<base_domain>, `features.dns.nameservers`) at their public addresses (the i-th name at the i-th `features.dns.public_ip`, as the zone and the registrar's glue have them) |
| registration | the registrar's word at its last ask: good standing (not expired, an ordinary status, owned by the account), the expiry and days left, transfer lock, auto-renew, WHOIS privacy, the nameservers it holds; or the error when it could not be asked |

## The domain's id

Every row of the table has a **uuid** (identity 025): made with the row (a realm's rows from before 025 got theirs when
the migration ran, each its own), unique, never changed -- a removal and a restore keep it; a domain added again after
its tombstone is a new row with a new id. `hearth domains list` (column ID) and `status` (`id:`), the admin page (the
domain's page, and the first 8 characters beside each confirming box), the CSV (last column) and the API (`uuid` on every
item of domains-list and domain-status: an added field) show it.

A change that cannot be taken back is confirmed with **both** the domain's name and its id, and both must be the row's:
set-glue and remove (`--confirm <domain> --id <uuid>`; the API's `confirm` and `id` -- `uuid` is taken too; the page puts
the id in a hidden field beside the typed name). A name typed from memory, or a script run against the wrong realm, does
nothing: the refusal says where the id is and never names it. A domain only a config names has no row, so no id yet:
`sudo hearth domains import` records it first. A purchase has no row before it is made: it is confirmed by the dry run's
**quote** instead (below).

## The list: search, filters, sorting, CSV

The admin page's Domains and the API's domains-list read the same list the same way (`Hearth::Domains::Query`), built
for a realm of thousands of domains:

| what | the page (`/admin/domains?...`) | the API (`domains-list`) |
|---|---|---|
| part of the name, any case (or the first 8+ characters of its id) | the search box (answers as you type; Enter without JavaScript) | `q` |
| one state | State | `state` |
| one level (ok, note, waiting, problem, not checked, removed) | Level | `level` |
| one registrar account, or none (TEST, or not recorded) | Registrar account | `registrar` (`none`) |
| one owner, or no user | Owner (an address, or `none`) | `owner` (address, id, `none`) |
| registration runs out within N days (expired ones too) | Expires within | `expires_within_days` |
| the glue at both resolvers ok, or not (never checked counts as not) | Nameservers | `glue` (`ok`, `bad`) |
| sort by domain, owner, registrar, state, expires, checked | click a header, again for the other way | `sort` (`-` reverses) |
| paging | 50, 100 or 250 a page, the total, First/Previous/Next/Last | `limit`, `offset`; `total` counts every match |
| CSV | **Download CSV**: every match in the order shown, not one page | `format=csv` |

The page keeps everything in the address (a link or a refresh shows the same list); without a sort the realm's own
domain comes first, then by name. Without JavaScript it is a plain form (Show); with it the search box and the selects
repaint the list in place. The removed domains stay in their own list under it (Restore), filtered the same way.

The CSV (RFC 4180, CRLF, UTF-8) has the columns domain, owner, registrar, state, state_since, expires, days_left,
glue_8.8.8.8, glue_1.1.1.1 (one per resolver the realm asks), auto_renew, locked, whois_privacy (yes/no, empty when the
registrar has not said), level, headline, uuid (the domain's id; last, so the columns before it never move). A cell that starts with `=`, `+`, `-`, `@` (or a tab or a carriage return) gets
a `'` in front, so a spreadsheet never takes a domain's words for a formula.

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

The feature needs the realm's database (identity's schema) and nothing else; it requires identity on the node. The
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
  list call per account (the lock and auto-renew flags), then one info call per domain -- a realm of 26 domains asks
  Namecheap 27 times an hour, under its limits (50 a minute, 700 an hour). At Porkbun an info is two calls
  (`domain/get` and `domain/getNs`); the driver waits out a 429's `Retry-After`.

**The glue check** asks each public resolver (`resolvers`, default 8.8.8.8 and 1.1.1.1, recursion desired, UDP,
three seconds a question) for the domain's NS records and the A records of each nameserver it names and of each the
realm expects. It is ok when every resolver names exactly the realm's nameservers and each of those answers at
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

- problem: an active domain whose delegation is not the realm's (with the resolver's words), a registration not in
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
    keep_days: 14                   # how long a removal can be restored (read where the removal is made)
    resolvers: [8.8.8.8, 1.1.1.1]   # the public resolvers asked
    pending_minutes: 5              # glue while a domain waits
    active_minutes: 60              # glue once it is live
    registrar_minutes: 60           # the registrar, at most this often per domain
    nameservers: [ns1, ns2]         # optional: what the delegation should be; default the dns feature's own (its block
    public_ip: [203.0.113.5]        #   on a dns node, else the dns nodes' facts in the realm's database)
    vip: 198.51.100.243             # a pool of domains nodes: only the holder runs the once-per-pool work (below)
    buy:                            # hearth domains buy ("Buying a domain")
      max_usd: 0                    #   the older guard (when WRITTEN): a ceiling in dollars for the default registrar; 0 written = off;
                                    #   not written: the registrar's cap holds, $100 in any 7 days by default ("Buying a domain")
      per_day: 1                    #   at most this many orders in any 24 hours
```

### A pool of domains nodes

The domains feature has no site and serves no client: what a pool gives it is a node that carries on when another
goes. Set `vip:` on every member (`docs/redundancy.md`) and only the node that holds it does the once-per-pool work:

- the 5-minute check (`hearth-domains-check.timer` runs on every member; on a member that does not hold the vip it
  stops at once: `the domains vip ... is held by another node`). By hand on a member, `--domain` or `--all` still reads
  the glue and the registrar's word, never writes;
- the registrar writes the minute's `follow_domains` makes, the steps a removal finishes with;
- the admin page's requests (`domains.check`, `domains.set-glue`, `domains.buy`): a member leaves them queued for the holder;
- a purchase (`hearth domains buy` refuses on a member: run it on the holder).

The database locks stay as a second guard. `sudo hearth domains ...` from a master (the operator's box) runs on the
holder (`hearth fleet`: a feature's verb runs on the node that holds its vip). `hearth domains` status and the admin
facts say `vip <address> held here` or `held elsewhere: standing by`.

**The registrar accounts travel with the join.** Every member needs the same accounts, or a failover leaves the new
holder unable to read or write: `hearth export` carries `features.registrar.providers` with each account's API key
and the pins (`features.registrar.domains`), `hearth import` writes the key root-only to
`/etc/hearth/secrets/registrar-<name>.key` and the settings beside it (and turns registrar on when the exporting node
had it on). So: add the account on one member (`sudo hearth registrar provider add ...`), then
`sudo hearth export` there `| sudo hearth import` on each other member. The doctor on a member names an account
another member has and it lacks (from the fleet's facts, written every minute): `domains: the registrar account main
is on dom-b but not here ...`. Namecheap whitelists the address the call comes from, and so does a Porkbun key with an
IP allowlist: every member's way out (the edges' public addresses, for a node behind them) must be on it. A Porkbun
key file's two lines travel together.

## The table is the source

Every feature that needs the realm's domain list reads **the config plus the table** (`Hearth::Domains::Source`):

| reader | what it takes from the table |
|---|---|
| mail (`Hearth::Mail::domains`: Postfix's domains, the own-domain rule, DKIM keys and their records, MX/SPF/DMARC) | rows that serve `mail`, in `added`, `glue-pending` or `active` -- a domain being removed is no mail domain any more |
| dns (`Hearth::DNS::zones`, the fleet listener's DNS-01 names) | rows that serve `dns`, in any state but gone -- a zone stays served while it is being removed; rows that serve `names` get `mail.<domain>` at the public addresses |
| certificates (the realm bundles' `domains-N`) | the zones and mail domains above, without every row that is not `active` and delegated to the realm: one added or glue-pending (Let's Encrypt cannot validate it yet), one handed back to the registrar, one removing or removed (it falls off its bundle at the next renewal) |
| the login and the API (an account's own domain, the From menu) | the mail domains, as mail does |

A row says what the realm does for its domain in `serves` (identity 022): `mail`, `dns`, `names`. `hearth domains import`
records what the config and the nodes' facts do today -- a mail domain gets `mail`, a zone `dns` -- so with the table
filled by the import **every derived list is exactly what it was** (t/88 proves the mail domains, every record of every
zone and the certificate domains equal before and after). A row of stage 1 serves nothing until the import runs again;
no reader takes it. A domain added through the API serves all three.

Web sites stay in the config (`features.web.sites`, `web-sites.yml`): a site is content somebody serves, not something a
domain brings by itself. Neither is the base domain ever taken from the table: its config makes it everything.

How the nodes follow: the dns nodes rewrite their zones every minute (`hearth-dns-refresh.timer`; a dns node alone in its
fleet writes them too, since this release); every node with a database runs `hearth fleet requests run` each minute, which
calls each feature's `follow_domains` -- a mail node whose mail domains changed renders its files again and reloads, as
`hearth apply` would. The database may not answer: the last list read is kept in `/var/lib/hearth/domains-source.json`
and used then, so a mail node never drops a domain because one query failed.

**A DKIM key in a pool** (mail 007): the first mail node that needs a key for a new domain makes it and records it in
`mail.dkim_keys`; every other mail node takes that one instead of making its own, so the pool signs with one key and the
zone publishes one record. A key already on a node's disk is never replaced from there.

**Config domains.** A domain the config names (`features.mail.domains`, `features.dns.zones`) can be assigned,
re-pointed and **removed** here: a removal is a tombstone (identity 023) that subtracts the domain from every list the
config makes too -- the mail domains, the zones, the certificate bundles, the DKIM keys -- on every node, without a
config edit anywhere ("Removing" below). Once every node runs this release and the import has filled `serves`, the
config's entries may go (the table then brings the same lists); until then they are harmless duplicates.

**The tombstone, list by list.** A row in `removing` or `removed` takes its domain out of the lists, config or table:

| list | removing | removed |
|---|---|---|
| mail domains (Postfix, the own-domain rule, the login's and API's mail domains) | out: refused at RCPT with "<domain> was removed from this realm" | out |
| DKIM keys | archived on each mail node (`/var/lib/hearth/dkim-archive/<domain>-<stamp>`), out of the signing tables | archived |
| dns zones (PowerDNS, the fleet listener's DNS-01 names) | still served (the world may still ask) | out: the dns nodes drop the zone, a config zone too |
| certificate bundles | out: leaves its bundle at the next renewal | out |
| `hearth domains import` | never added again (said: "removed, not added again") | never added again |
| web sites (nginx, the edges' routes, the per-node certificate names) | a site whose names are all under the domain is not served; a site that mixes names keeps the others (`hearth web sites` says what was left out) | the same |
| records under the domain (the web nodes' A records, the config's `features.dns.records`, `mail.<domain>`, DNS-01 proofs) | left out of the zone (only SOA and NS stay), quietly | left out with the zone, quietly: no "is not served here" problem, no "publishes records under no zone" note |
| `features.certificates.names` (a `mail.<domain>` line) | asked for nobody, no "under no zone" note | the same |
| blackbox probes of the domain's sites (`PublicVhostDown`) | no probe: the target goes, the alert resolves | the same |

Every one of them asks one helper, `Hearth::Domains::Source::gone` / `is_removed` / `keep_names` (the tombstones, memoed for
20 s per module; a database that does not answer keeps the last list read -- on disk, in the process -- never none). The
web nodes follow within a minute (`hearth-fleet-requests.timer`: the sites' names changed -> rendered again, nginx
reloaded), the dns nodes at their next refresh, the metrics server at its next targets refresh. `hearth domains restore`
brings every one of them back the same way. The base domain is never subtracted (it cannot be removed).

## Adding a domain

```sh
sudo hearth domains add example.org --dry-run                  # every step, nothing written (the registrar read included, where its account is here)
sudo hearth domains add example.org [--registrar main|none] [--owner ann@example.com]
hearth-cli admin domains add example.org [--registrar main] [--owner ann@example.com] [--dry-run]     # or the admin page: Domains -> Add a domain
```

Only a domain the registrar account already holds (to buy one first: "Buying a domain" below; Hearth never renews or
pays for anything else). Refused: not a domain
name, the base domain or a name under it, one of the realm's domains already (or under one), a config domain (import it),
an unknown registrar account or owner. Then:

1. The row is made: state `added`, serves mail, dns and names, the owner (its catch-all `@<domain>` to that account) or no
   user, and a **pending registrar write** (`pending`: set-glue to the realm) with the fleet request `domains.set-glue`.
2. Within a minute the dns nodes serve its zone (SOA, NS, MX, SPF, DMARC, its DKIM record, CAA where Let's Encrypt signs,
   `mail.<domain>`), the mail nodes take its mail and make its DKIM key once, and it joins a `domains-N` certificate
   bundle at that bundle's next order (`features.certificates.batch_minutes`).
3. The node that holds the registrar account (the request, or its own minute) waits until **the realm's nameservers
   answer for the zone** -- SOA at each nameserver's public address -- so the resolvers are never sent to a lame
   delegation; then a read: the account holds the domain, it has not expired, it may be changed; then **the one write**,
   the domain's nameservers set to the realm's (Namecheap `domains.dns.setCustom`, Porkbun `domain/updateNs` after its
   own dry run, with an Idempotency-Key) -- not at all when the registrar names
   them already. State `glue-pending`. A refusal (not the account's, expired, the registrar's error) stops the write with
   its reason on the row and in the doctor; set glue again to retry. Waiting for the zone costs no registrar call.
4. The checker asks 8.8.8.8 and 1.1.1.1 every 5 minutes; when both name the realm's nameservers the state is `active` and
   every administrator gets a mail.

`--registrar none` makes no registrar call at all, ever: for a domain no registrar account of the realm holds -- a test
domain, or one whose registration expired (a name nobody can validate). The row says `no_registrar`, and the lists, its
status and the admin page show it as **TEST (no registrar)**; set glue is refused for it. Once the realm answers for the
zone it is glue-pending, and its words say to set the nameservers at the registrar by hand.

**Certificates follow the state.** A domain goes into a realm certificate bundle only once it is `active` -- both public
resolvers send it to the realm's nameservers, so Let's Encrypt can validate it. One name that cannot validate fails its
bundle's whole order, so an added or glue-pending domain (a TEST domain whose glue never points here among them) waits
outside the bundles; the certificates' own pre-flight sets aside a name whose delegation is not the realm's in any case. `hearth domains add` on the node that holds the account asks
the registrar at once (refusing before any row is made) and tries the write right away; anywhere else the request does it.

## Buying a domain

At a registrar account that registers by API (Porkbun; the fake driver for tests -- Namecheap has no buy), the realm can
buy a domain. It is money, so it is guarded at every step (`Hearth::Domains::Buy`):

**On the admin page** (Domains -> Buy a domain, after the list; an administrator with the second factor): the domain and,
where the realm holds several accounts that register by API, which one -> **Dry run** queues `domains.buy` without
confirm; its page (`/admin/domains/buy?request=N`) repaints until the holder answers, then shows the registrar's words
(available, the price, the TLD's requirements, how it is paid and the account's balance from the registrar's own dry run,
the ceiling and the day's count). When nothing stands in the way (the dry run's last line `ready to buy: <d> for $X at
<account> (quote <uuid>)`), a second step **Buy <domain> for $X** (the quote's first 8 characters shown, the whole in a
hidden field) asks for the domain typed again and queues the order with that price and quote; the holder checks every
guard again. The box says `Buying is off: set features.domains.buy.max_usd` where that older guard is written as 0.

```sh
sudo hearth domains buy newname.example --registrar pb                     # a DRY RUN (the default): nothing bought; it gives a quote
sudo hearth domains buy newname.example --registrar pb --confirm newname.example --cost 9.73 --quote <quote_id>   # the order
hearth-cli admin domains buy newname.example [--registrar pb]              # the API: domains-buy, a dry run queued (request_id)
hearth-cli admin domains buy-status newname.example <request_id>           # domains-buy-status: its words, price and quote_id
hearth-cli admin domains buy newname.example --confirm newname.example --cost 9.73 --quote-id <quote_id>
```

- **The registrar account's cap** (identity 027, "Registrar accounts: caps and who may buy" below) is the ceiling since
  0.134.0: what may be spent at the account in any window of days; the numbers below are the DEFAULT registrar's cap
  where it has none of its own, and an account that is not the default buys nothing until it has a cap.
- **Not off by default (since 0.135).** The gate is **who may buy** (below: deny "all", allow "none" -- nobody but the
  administrators) and the purchase's own steps (the dry run, the quote, the domain typed again); the money is bounded by
  each registrar account's **cap**, **$100 in any 7 days** where none is set ("The cap" below). `features.domains.buy.max_usd`
  is the older guard: WRITTEN (in the config file or the realm's setting) it is the default registrar's ceiling in dollars,
  and a written 0 turns buying there off; NOT written, the default cap holds -- a config file without the key is "not set",
  not "0". To keep buying off, write `max_usd: 0` (or `sudo hearth domains buy-settings --max-usd 0`), or give each
  registrar account a cap. `per_day` (1) orders in any 24 hours at most. **The realm's settings come first**: an
  administrator sets either number for the whole realm on the admin page (Settings -> Buying domains), over the API
  (`set-domains-buy-settings`) or with `sudo hearth domains buy-settings --max-usd <usd> --per-day <N>` (identity.settings:
  `domains_buy_max_usd`, `domains_buy_per_day`; audited `settings.changed`); the node that buys reads them before its config
  file, and `default` puts one back to the config file's. A realm ceiling of 0 turns buying off wherever the config
  allows it. **Changing them asks for a fresh second-factor code** on top of the admin page's step-up or the admin token
  (the page's Code box; the API's `code`; `hearth-cli admin domains buy-settings set` asks for it at the prompt, after its
  step-up): `Hearth::Identity::StepUp` for the purpose `domains.buy-settings` (docs/login.md "A fresh code for one
  action"). `sudo hearth domains buy-settings` on a domains node stays root's, with no code.
- **The TLD first.** The registrar's registration requirements for the TLD are read (Porkbun
  `getRegistrationRequirements`): a TLD it registers only on its website (`.us`, for one) is refused at once, in a
  sentence; for the others the dry run says whether the registrant's address must be validated, whether WHOIS privacy
  is supported, and the term.
- **The registrar's own price.** Its availability answer decides: available, not premium (premium names are not
  registered by the API), its price. The dry run then asks the registrar's own dry run of the order (nothing bought: the
  account's state shows -- an unverified phone and email answer `VERIFICATION_REQUIRED`), and prints it in words with the
  exact line that buys.
- **A quote, typed again.** A dry run with nothing in the way writes a **quote** (identity 025, `identity.domain_quotes`):
  a uuid for that domain at that registrar account at that price, good for **15 minutes and one order**. The real order
  needs `--confirm <domain>`, `--quote <quote_id>` and `--cost <usd>` equal to the quote's price and to the registrar's
  price now (a different price is refused; the registrar refuses a wrong one too: `COST_MISMATCH`), at or under the
  ceiling, and the registrar's dry run passing. A quote that is unknown, used, past its 15 minutes, or for another
  domain, account, term or price is refused in words ("run the dry run again for a new quote"); the order spends it (one
  statement: two orders naming one quote cannot both pass) and links it to its purchase row. Running an unresolved
  order again names the same quote. The quote is no second factor: **a purchase itself asks for no code** (the admin
  token is enough; when people buy for themselves that is another decision).
- **One place, one at a time.** Only on the domains vip holder with the registrar account (`hearth domains buy` refuses on
  a member; the API queues the fleet request `domains.buy` for the holder, carried out only within 15 minutes of the
  ask), one purchase at a time (the advisory lock `hearth.domains.buy`), never by a timer or the checker of its own.
- **Never twice.** The order's Idempotency-Key (a v4 UUID) is written to `identity.domain_purchases` (identity 024, state
  `sent`) **before** the order leaves. If the answer is lost (a timeout, a crash, a failover of the vip), running the same
  command again within 24 hours sends the same key, and the registrar answers the first order instead of making a second;
  the same price and account are required (another body under the key would be refused). A domain bought already answers
  its order and sends nothing. A refusal in words (`INSUFFICIENT_FUNDS`, ...) marks the row `failed`: a new attempt gets a
  new key. An answer lost more than 24 hours ago (the registrar no longer replays the key) is refused until the
  administrator has looked in the account: `sudo hearth domains buy <domain> --mark-failed`, then buy again.
- **Audited**: domain.buy-asked (the API), domain.buy-sent, domain.bought, domain.buy-failed, domain.buy-unknown,
  domain.buy-resent, with the key and the registrar's request id, never a secret.

A bought domain is not served yet: `hearth domains add <domain> --registrar <account>` brings it into the realm (its
zone, mail, certificate, then its nameservers at the registrar). Renewals, transfers and top-ups are not wired.

## Registrar accounts: caps and who may buy

The registrar accounts (features.registrar.providers and a root-only key file each, on the domains nodes; docs/registrar.md)
are administered from the API, hearth-cli and the terminal; the rules an administrator sets live in the realm's database
(identity 027, `identity.registrar_policies`; `Hearth::Domains::Policy`). The API knows the accounts from the domains
nodes' facts (every minute: name, type, the settings that are no secret, whether the key file is there, the config's
problems, the capabilities) -- never a key, never a key file's path.

```sh
hearth-cli admin domains registrars ls                        # registrars: every account, its nodes, cap and spend, allow/deny, the default, the last check
hearth-cli admin domains registrars types                     # registrar-types: what adding each type takes, what each can do
hearth-cli admin domains registrars show pb                   # registrar: one account and its recent purchases
hearth-cli admin domains registrars add pb --type porkbun --wait    # registrar-add: the key asked for at the prompt (two lines for porkbun)
hearth-cli admin domains registrars add nc --type namecheap --user you --client-ip 203.0.113.5    # user/username: letters, digits, . _ @ + - (1-128)
hearth-cli admin domains registrars verify pb                 # registrar-verify: one cheap read at the registrar; status <request_id> shows it
hearth-cli admin domains registrars default pb                # set-registrar-default (a fresh code is asked for)
hearth-cli admin domains registrars cap pb --max-usd 25 --days 7    # set-registrar-cap (0 = no limit; default = $100 in any 7 days)
hearth-cli admin domains registrars allow pb ann@example.com 12     # set-registrar-allow: all | none | default | addresses and ids
hearth-cli admin domains registrars deny pb none                    # set-registrar-deny: all (the default) | none | default | a list
sudo hearth domains registrars ls|types|show|add|verify|default|cap|allow|deny ...   # the same as root on a domains node, no code
```

- **Capabilities** are read from the driver, never guessed: a capability is true when the type's class has the calls
  behind it (`Hearth::Registrar::Provider->capabilities`): verify, list, info, nameservers, set_nameservers, glue,
  set_glue, contacts, set_contacts, search, purchase, tld_rules, auto_renew, renew, transfer. Porkbun: everything but
  auto_renew, renew and transfer; Namecheap: no purchase and no TLD rules either; the fake: verify, list, info,
  nameservers, set_nameservers, search, purchase.
- **Setting one up from the API.** `registrar-add` checks the type and its fields and (porkbun) that the key is a
  pk1_/sk1_ pair, then queues the fleet request `domains.registrar-add` for the domains vip holder with the key **sealed**
  (`Hearth::Registrar::Seal`: AES-256-GCM under a key derived from the realm's login secret, bound to the account's name
  and the request): the holder opens it, writes `/etc/hearth/secrets/registrar-<name>.key` (root, 0600) and the config
  drop-in (what `hearth registrar provider add` does), checks the account once and records the check. The sealed copy is
  removed from the queue the minute the request has run, failed or expired -- by the domains node, and by
  `Hearth::Fleet::Requests` itself whenever a row ends (done, failed, cancelled, or expired by any node's worker, so a realm
  with no domains node up keeps no copy either); list-requests never answers it; the key is never answered, logged or
  audited. A fake account's `state_file` must be a JSON file right under `/var/lib/hearth/`, and `user`/`username` are
  letters, digits and `. _ @ + -` (1 to 128): checked by the API and again by the node that writes the config. The holder needs the registrar feature enabled; the other members of a pool take the
  account with `sudo hearth export | sudo hearth import` (the request's words say so).
- **The default registrar for buying** is the realm's choice (`identity.settings` `domains_default_registrar`), else the
  only account that registers by API. A purchase that names no account uses it (where the node holds it). When a second
  account that buys is added from the API, the default there was (the only one) is made the realm's choice first, so
  buying at it never turns off by surprise.
- **The cap** of an account: what may be spent there in any `days` days (`max_usd`, 0 = no limit). A purchase is refused
  when its price and the window's orders at the account (sent or ordered) would pass it. Not set, an account has the
  DEFAULT cap, **$100 in any 7 days** (since 0.135; before, $0.01 a day: off) -- a catch for a runaway, not the gate: who
  may buy (below: nobody but the administrators by default) and the purchase's own steps are the gate. The default
  registrar's cap not set is the realm's older guard where that is SET -- `domains-buy-settings`' max_usd (the realm's
  setting, else features.domains.buy.max_usd in the config file) a day, 0 = off -- so a realm that set one goes on as it
  was; set nowhere, the default cap holds there too. `domains-buy-settings` answers the default registrar's cap (with every field it
  had, and `registrar`, `days`, `unlimited`, `cap_from` beside them); `set-domains-buy-settings` sets it (an own cap the
  default registrar had gives way). `per_day` stays the realm's count of orders in any 24 hours, whatever the account.
- **Who may buy** at an account (for the accounts' own purchases; `Hearth::Domains::Policy::may_purchase($store,
  $account, $registrar_account)` answers (1) or (0, the reason)): administrators always; anyone else is refused when
  `deny` names them and allowed when `allow` does. Each rule is "all", "none" or a list of addresses and account ids; the
  defaults are allow "none", deny "all" -- **deny wins**, so nobody but the administrators buys until an administrator
  sets deny to none or a list, and allows the account. The fleet request `domains.buy` names the account that asked
  (`asked_by`) as the buyer, so every order is asked this question (the administrator who asked always may).
- **Changing a cap, a rule or the default asks for a fresh second-factor code** on top of the admin token
  (`Hearth::Identity::StepUp`, purpose `registrars.settings`); a bad value is refused before the code is looked at. Every
  change is audited `settings.changed` (name registrar_cap, registrar_allow, registrar_deny or domains_default_registrar,
  from and to in words). `sudo hearth domains registrars ...` stays root's, with no code.

## Assigning

```sh
sudo hearth domains assign example.org ann@example.com     # hearth-cli admin domains assign example.org ann@example.com
sudo hearth domains assign example.org --none              # hearth-cli admin domains assign example.org none
```

The owner and the catch-all move in one step: every `@<domain>` row goes and one to the new owner comes. **No user**
means no catch-all, and the mail servers refuse a message to an address at the domain at RCPT with "Nobody receives mail at
<domain> here: the domain has no owner in this realm" -- an account or an alias row at the exact address still gets its
mail; a catch-all that forwards outside counts as an owner. (The refusal needs the mail role's grant on the table, made
by `hearth apply` on a mail node; until then the domain answers "User unknown" as before.) Audited: `domain.assigned`.

## Set glue: the domain's nameservers

```sh
sudo hearth domains status example.org                                      # its id: the line `id: <uuid>`
sudo hearth domains set-glue example.org suite --confirm example.org --id <uuid>       # setCustom: the realm's nameservers
sudo hearth domains set-glue example.org registrar --confirm example.org --id <uuid>   # setDefault: the registrar's own DNS again
hearth-cli admin domains set-glue example.org suite --confirm example.org --id <uuid>  # domain-set-glue
```

The domain's name and its id to confirm ("The domain's id", above). The write is the node's that holds the registrar account (`domains.set-glue`), with the same
care as on Add. Handed back to the registrar, the domain keeps being served by the realm (zone and mail) and the checks no
longer call its delegation a fault (a doctor note says it is handed back). The base domain's own glue records (ns1/ns2 at
their addresses) are not this: they stay with `hearth registrar glue`, by hand -- the whole realm rides on them.

## Removing

```sh
sudo hearth domains remove example.org --dry-run                                  # what it would do, in words
sudo hearth domains remove example.org --confirm example.org --id <uuid> [--force] [--restore-registrar-dns]
sudo hearth domains restore example.org                                           # within keep_days
hearth-cli admin domains remove example.org --confirm example.org --id <uuid> [--force]   # or the admin page: Domains -> Remove
hearth-cli admin domains restore example.org                                      # or Domains -> Removed -> Restore
```

Refused while an account has its own address at the domain (named: give them another address or delete them first) and
for the base domain. **A config domain is removed like any other**: the removal is a tombstone that overrules the config
on every node. A config domain the table has no row for has no id to confirm with: `sudo hearth domains import` records
it first (the removal's refusal says so). At once: state `removing`,
every alias row at the domain goes (listed in the answer and the audit, and kept in the removal's record for restore),
the mail nodes refuse its mail from the next minute with "<domain> was removed from this realm" and move its DKIM keys to
`/var/lib/hearth/dkim-archive/<domain>-<stamp>`, and it leaves its certificate bundle at the bundle's next renewal --
**the certificate in use is not touched**: it keeps listing the name until the bundle is next ordered (a renewal, or a
new domain joining it), and nothing is revoked. Mailboxes are accounts', never removed here.

The zone stays on the realm's nameservers **until the public resolvers no longer send the domain here** (both name other
nameservers -- an expired domain sits on its registrar's parking nameservers -- or do not know it); then the state is
`removed` and the dns nodes drop the zone at their next refresh, a config zone too. `--force` drops it at the next check
without waiting. The row stays as the tombstone: `domain.removed` in the audit.

**Restore** (`hearth domains restore`, `domain-restore`, Restore on the admin page) undoes a removal until `keep_until`
(`features.domains.keep_days`, 14 days, read where the removal is made): the state it had, its mail from the next minute,
its zone (written anew if it was dropped), its DKIM keys back from the archive (the key its zone published, never a new
one), and the alias rows the removal took (not one whose account is gone or whose address is in use again). A registrar
write the removal queued and that has not been made is called off. `hearth domains import <domain> --undo-remove` does
the same from the import's side. After `keep_until`, `hearth domains add <domain>` brings it back as a new domain (no old
addresses), and the checker **purges** the tombstone (`domain.purged` in the audit) -- but only once no node's config
names the domain any more: the config would bring it back the moment the row went. Until then the doctor notes which
nodes still name it (from the mail and dns nodes' facts, `config_domains` / `config_zones`).

**The registrar.** No registrar is asked by a removal, and the answer says which case it is: the registrar left alone
(it still names the realm's nameservers until someone changes that there), no registrar account recorded, a TEST domain,
or **a registration that has expired at the registrar: only the realm's side is removed**. `--restore-registrar-dns`
hands the DNS back to the registrar (setDefault, by the node that holds the account) as part of the removal -- refused
for a TEST domain, for a domain with no registrar account, and for one whose registration is not in good standing at the
registrar's last word (expired, on hold): a registrar takes no change to such a domain, and an expired one sits on its
parking nameservers already. The node that makes the write refuses it on the same grounds, and the removal goes on
without it.

## Leasing domains

**The realm registers, an account leases.** The realm's operator registers each domain at a registrar, in the realm's
own name, for a term (a year, up to 10): **the realm is always the registrant**, and a domain is never in an end user's
name. An account **leases** from the realm a part of what a domain does -- its mail: the catch-all, every address at it,
the masked addresses -- for a term of whole years. A lease carries no registrar action, no DNS of the account's own, no
transfer and no nameserver or glue control. (Glossary: lease, registrant.) The API and hearth-cli do it; a page comes
later. Schema identity 028; the code is `Hearth::Domains::Account`.

```sh
hearth-cli domains list                              # your personal <local>.<base_domain> first (never removable), then your leases
hearth-cli domains status example.org                # leased by you (until when) / free to lease / leased to someone else (who is not said) / offered to you
hearth-cli domains search '^shop'                    # the realm's pool and your leases, by a short regex
hearth-cli domains lease example.org --years 2       # a pool domain leased to you at once, for 1 year unless asked (free for now)
hearth-cli domains renew example.org --years 1       # extend from where it ends (also in its grace)
hearth-cli domains remove example.org --confirm example.org     # end the lease: back to the realm, mail to it refused
hearth-cli domains give example.org ann@example.com [--note ...]   # offer your lease on: it stays yours until ann accepts (14 days)
hearth-cli domains offers [--all]                    # incoming and outgoing
hearth-cli domains offer accept|decline example.org  # the one it is offered to
hearth-cli domains offer withdraw example.org        # the one who offered it
hearth-cli domains request ask example.org [--message ...] [--years N]   # to its holder, or to the administrators when it is leased to nobody
hearth-cli domains requests [--all]
hearth-cli domains request approve|decline example.org [bob@example.com]   # the holder; approve hands the lease on at once
hearth-cli domains request withdraw example.org      # the asker
hearth-cli domains check example org net             # can the realm register example.org / .net for you? (accounts the registrar settings allow)
hearth-cli domains check-status <request_id>
```

**The term.** A lease runs whole years: 1 unless asked, at most `lease_max_years` (10 -- what a registrar registers for
at most; also how far ahead of today a renewal may reach). `renew` adds years from the current end. The account is mailed
once `lease_reminder_days` (30; 0 = none) before the end. After the end the lease is in its **grace** for
`lease_grace_days` (14): still the account's, renewable. When the grace is over the lease **expires**: the domain goes back
to the realm leased to nobody, mail to it refused exactly as with `remove`, and the account is mailed. `list` and `status`
show `leased_at`, `term_years`, `expires_at`, `grace_until`, `days_left` and the state: active, grace or expired. A domain
an administrator assigned (domain-assign) has no lease row: it has no end and nothing to renew. The clock is kept by every
API call that reads or changes a lease, and once a minute by `hearth fleet requests run` on the domains vip holder
(`Hearth::Domains::follow_leases`, under the advisory lock `hearth.domains.leases`); there is no timer of its own.
Leases are free for now (`price_cents` 0); billing comes later.

**One move, the same as Assigning.** Whatever moves a lease -- a lease from the pool, an accepted offer, an approved
request, a removal, an expiry, the administrator's revoke -- goes through the one assign (above): the holder and the
catch-all move together, `domain.assigned` is audited beside the step's own event (`domain.leased`, `domain.renewed`,
`domain.offer-accepted`, `domain.request-approved`, `domain.released`, `domain.lease-expired`, `domain.revoked`), and
both sides are mailed. The previous holder's own alias rows at the domain (an alias, a blocked address) go with it. An
account whose own address is at the domain blocks the move (409: an administrator moves that account first). The realm's
registration, DKIM, the zone and the certificate stay as they are. Each move runs in one transaction that locks the
domain's row first, so two accepts, two leases or an accept racing a withdrawal cannot both win.

**The personal domain** (`<local>.<base_domain>`, every address at it is the account's for as long as the account is) is
always listed first and can never be removed, offered, renewed or requested.

**The pool.** A domain leased to nobody may be leased by any account in good standing only when the realm says so: the
setting `pool` is `none` by default (nothing is leased from a pool; a request for a domain leased to nobody goes to the
administrators) or `unassigned`. An account leases at most `max_leases` domains (3).

**Offers** hand a lease on with what is left of its term (the same `expires_at`); the lease stays with the giver until
the offer is accepted; one open offer per domain; offers run `offer_days` (14) and then expire (read lazily). An offer
whose lease changed hands meanwhile is void when it is accepted. An administrator offers a lease of a domain leased to
nobody for a term (`admin domains give <domain> <account> --years N`); it begins when the account accepts. An offer to an
address that is no active account of the realm answers one 400, the same whether the address is unknown or the account
is not active, so the answer never tells which addresses are accounts.

**Requests** go to the holder (whose address the asker never sees) or, for a domain leased to nobody, to every
administrator; at most `max_open_requests` (5) open at a time, each runs `request_days` (14). Approving hands the lease on
at once with what is left of its term (asking was the asker's consent); the administrators' approval begins a new lease
of the years the asker asked for (`admin domains answer-request <id> approve|decline`).

**No stream of mail.** Every request and offer mails someone, so: an account makes at most `max_new_per_day` (10)
requests and offers together in any 24 hours (a withdrawal gives none back; 429 beyond it); a domain is asked for again
only `request_days` after the account's last request for it was withdrawn or declined, and offered to the same account
again only `offer_days` after its last offer to it was withdrawn or declined (429, saying from when); and the
administrators are mailed about one account's requests at most 3 times a day -- the rest are made all the same
(`notified` false) and `admin domains requests` lists them.

**The search** takes a small, safe part of a regex: at most 64 characters; letters, digits, `-`; `\.` `\-` `\d`; `.`;
classes `[a-z0-9.-]` (with `^` and ranges); groups `( | )` with no quantifier after them; `^ $`; at most four quantifiers
`? * + {n} {n,} {n,m}` (m up to 63) after a character or a class. No backreferences, no `(?...)`, no lazy or possessive
forms. Perl cannot interrupt one regex match with a signal, so the bound is the grammar (nothing exponential can be
written) plus a half-second clock checked between names.

**A second factor.** An account with one enrolled sends `code` (or `recovery_code`) with remove, give and request
approve, as with changing its recovery address. **Never an app:** an OAuth app's token is refused those three (403),
whether or not the account has a factor -- an app reads leases and may ask for one, but never hands one away (as with
`set-account`; `Hearth::API::Abilities::not_for_apps`).

**Can the realm register a name for you?** `domains check` asks the realm's registrar whether names are free and at
what price, for the accounts that may ask the realm to register through that registrar account
(`Hearth::Domains::Policy::may_register`: with no `registrar` named, the default registrar; the administrators always,
anyone else as that registrar account's allow and deny rules say, below "Registrar accounts") -- a read through
the node that holds the registrar account (the fleet request `domains.available`), never a registration. The realm
registering a new domain for a lease is not built yet: an administrator registers it (domains-buy, above) and offers its
lease; `domains lease` of a name the realm does not hold answers 409 saying so.

**The administrator** (`hearth-cli admin domains ...`): `offers [--state] [--domain]`, `requests`, `give <domain> <account>
[--years N]` (a domain leased to nobody), `revoke <domain> --confirm <domain> [--reason]` (ends an account's lease; for a
domain leased to nobody, withdraws the realm's open offer), `answer-request <id> approve|decline`, `account-settings
show|set` (`--pool none|unassigned`, `--max-leases`, `--max-open-requests`, `--max-new-per-day`, `--offer-days`, `--request-days`) and
`lease-settings show|set` (`--lease-max-years`, `--lease-grace-days`, `--lease-reminder-days`), each `default` to clear;
identity.settings `domains.<name>` over `features.domains.accounts.<name>` over the defaults.

## The fleet requests and who writes

- `domains.check { domain }`: Check now's registrar half (any node with the domains feature).
- `domains.buy { domain, registrar?, years, confirm?, cost?, quote?, asked_at, asked_by }`: the admin ability domains-buy,
  carried out by the holder with the registrar account behind every guard of "Buying a domain" (a dry run without confirm,
  cost and quote -- its last line names the quote; a real order only within 15 minutes of the ask, and only with a quote:
  one asked by an older page or API node is refused, ask again).
- `domains.available { names, registrar?, asked_by }`: the account ability domains-check -- can the realm register these
  names: the registrar's availability answer for at most 10 names, one line each; a read, never a registration (the
  holder with the registrar account).
- `domains.set-glue { domain, to }`: the registrar write, served only where a registrar account is configured
  (`features.registrar.providers`) -- and, in a pool with a vip, only by the holder (both kinds are). The same write is tried every minute by that node (`follow_domains`) and every 5
  minutes by the checker, one node at a time (the advisory lock `hearth.domains.write`), so a request that comes before the
  zone answers is no loss.

Neither the API nor the admin page ever holds a registrar key, and no registrar write runs anywhere but on that node.
Hearth never renews a domain and never pays for anything but a purchase an administrator asked for (below).

## Before the first live write

The registrar writes are built and proven against the fake registrar only. Before Hearth makes its first real one:

1. Pick the node that holds the registrar account (one is enough), enable `domains` and `registrar` there and add the
   account with its key file (`hearth registrar provider add`, docs/registrar.md).
2. Whitelist the address the node's calls leave from at the registrar (Namecheap: Profile -> Tools -> API Access, and
   set `client_ip` to it; Porkbun: the key's IP allowlist at porkbun.com/account/api, no setting here).
3. `sudo hearth domains import` on it (fills `serves`), then `hearth domains add <a spare domain> --dry-run`.
