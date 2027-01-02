# Hearth

Self-hosted **email · DNS · drive · calendar · contacts · notes · SSO** and more — a full home server that installs
as **one package** and turns features on per machine from config. Everything is off until you enable it.

> ⚠️ Early — `hearthd` 0.1 is the skeleton: the config, the CLI, the systemd gating and one proving feature
> (`web` = nginx). The realm's features arrive one by one on top of it. Not for production yet.

## Install

```sh
sudo install -d /etc/apt/keyrings
curl -fsSL https://projects.silverliningsllc.com/apt/silverlinings-archive-keyring.asc \
  | sudo tee /etc/apt/keyrings/silverlinings.asc >/dev/null
echo 'deb [signed-by=/etc/apt/keyrings/silverlinings.asc] https://projects.silverliningsllc.com/apt unstable main' \
  | sudo tee /etc/apt/sources.list.d/silverlinings.list
sudo apt update && sudo apt install hearthd
```

Then enable what you want on that machine:

```sh
hearth features             # what this version knows, with RAM/disk footprints
sudo hearth enable web      # installs nginx, ties it to hearth.target, starts it
hearth status               # what's enabled here and whether it's running (exit 1 if not)
hearth doctor               # every check in one place; hearth logs mail -f follows a feature's journal
sudo hearth fleet status    # every node in fleet.nodes, through its fleet listener, in one table (hearth fleet doctor
                            #  too; sudo hearth fleet key makes the root-only key the nodes allow -- no ssh between nodes)
sudo hearth disable web     # stops + masks it — "off" is asserted, not just unconfigured
sudo hearth forget web      # takes a disabled feature off the machine: its packages (and what only they
                            #  pulled in; never the system's own, openssl or ca-certificates say), the config
                            #  hearth wrote for it; its data stays unless --data
```

Config lives in `/etc/hearth/hearth.conf` (set `realm: example.com`, the realm's base domain; `base_domain:` is the older
spelling and is read the same) plus one drop-in per feature in
`/etc/hearth/config.d/`, written by `hearth enable|disable`. `man hearth` has the rest.

Day two, from any node:

```sh
sudo hearth doctor                 # every check, exit 1 if anything is wrong (the monitor feature mails you when this changes)
sudo hearth fleet status           # every node in fleet.nodes in one table; hearth fleet doctor for their checks
sudo hearth fleet upgrade          # the hearthd upgrade on every node as a job there: one node first, then waves of one node per pool (each upgrade applies itself)
sudo hearth backup drill           # extract the latest archive and read the database dump back
sudo hearth account audit --last 20  # who signed in, what failed, what changed
hearth logs mail -f                # a feature's journal
```

A second machine joins the realm with one pipe (the database node must `features.db.listen` on an
address the others reach):

```sh
ssh node-a 'sudo hearth export' | ssh node-b 'sudo hearth import'   # base_domain, database, secrets, the CA, the DKIM keys, the fleet list and its trust, the skin
ssh node-b 'sudo hearth enable identity login web'                   # the same accounts, the same CA, on node-b
```

A feature with commands of its own, the registrar:

```sh
sudo hearth enable registrar
sudo hearth registrar provider add main --type namecheap --user <login> --client-ip <whitelisted ipv4>
#   or: sudo hearth registrar provider add pb --type porkbun < two-line-key-file   (API key, then secret API key)
#   (the API key is typed at a hidden prompt or piped in -- never on the command line)
sudo hearth registrar provider check main
sudo hearth registrar domains
sudo hearth registrar glue example.org ns1.example.org set 203.0.113.53
sudo hearth registrar ns example.org set ns1.example.org ns2.example.org
```

## What it is

The words: a **realm** is one Hearth installation, named by its base domain; a **domain** is always a DNS
domain name. Every term is in `docs/glossary.md`. The ones people meet most, in short:

- **password** -- the account's password; the server checks it at **sign-in** (with the **second factor**, when the
  account has one). It never decrypts anything.
- **Vault** -- an account's optional stronger protection, shown as `<realm name> Vault` ("MailMasker Vault"): what is
  stored is locked with a key only the person can make, from their **four words**. Chat is private for every account
  with or without it.
- **Entry Code** -- the code that opens the phone app; nothing else does. A gate, not encryption.
- **realm operator** -- whoever runs the realm; cannot read chats.

- **One package (`hearthd`), one version** for the whole realm.
- **Config-gated:** `/etc/hearth/hearth.conf` + `/etc/hearth/config.d/`; everything off by default; no debconf.
- **systemd-native:** `hearth.target` is the boot handle; `hearth-apply.service` reconciles the config before
  it; each enabled daemon stays its own unit, `PartOf=hearth.target`.
- **Generic:** set `base_domain` and it's yours — no hardcoded brand or domain (a test enforces it).
- **Boots clean in a container:** on LXC (Proxmox) the package makes `network-online.target` wait for one
  routable link instead of every one (NICs attached disconnected never come up: two minutes lost at every
  boot otherwise) and skips netplan's unit, which has nothing to do there and failed every boot.
- **Lean:** the install is small; a feature installs its packages only when you `enable` it, and `enable`
  checks the machine's RAM against the enabled features' declared footprints first.
- **Certify, don't pin:** security updates to the underlying daemons always flow; `hearth status` warns when a
  running version is outside the set we've tested.
- **Feature modules:** a feature can bring commands of its own (`hearth <feature> <verb>`); the first is the
  **registrar** -- your domains at Namecheap or Porkbun: list them, set nameservers, create glue records, edit
  contacts, check availability; at Porkbun also buy one, behind a guard (`hearth domains buy`: a dry run first, a
  ceiling, the price typed again, an Idempotency-Key in the database before the order leaves) (`docs/registrar.md`). How to write one: `docs/modules.md`.
- **Domains:** `hearth enable domains` keeps one table of the realm's domains -- owner, registrar, state -- and checks
  each from the outside every few minutes: the delegation at the public resolvers, the registration at the registrar;
  the admin page's Domains, the API and `hearth domains list|status|check|import` (`docs/domains.md`).
- **Billing:** `hearth enable billing` sells add-ons through Stripe -- the catalog synced by lookup key, Checkout links
  the person confirms in a browser (nothing in Hearth can charge), the signed webhook stored once and processed by
  fetching fresh, subscriptions/invoices/entitlements mirrored, a nightly reconcile; test mode until told live
  (`docs/billing.md`).
- **Database:** `hearth enable db` installs PostgreSQL and provisions the realm's role, database and schema
  migrations; `manager: patroni` with a `cluster: { name, vip, members }` block makes a node a member of a Patroni +
  etcd cluster of two to seven nodes -- Hearth writes etcd's and Patroni's configuration in Debian's layout, the
  leader holds the vip, provisions and migrates, the doctor reads the cluster (`docs/db.md`). Every module reaches
  the database through one `database:` block, local, the cluster's vip, or remote.
- **Identity:** `hearth enable identity` applies the accounts/roles/sessions schema; `hearth account add|show|
  disable|deprovision ...` manage accounts. Deprovisioning is one cascading delete by schema rule, checked in CI
  and live (`docs/identity.md`).
- **Web sites from `base_domain`:** the `web` feature writes nginx sites from the config (static roots or
  reverse proxies, `wiki` meaning `wiki.<base_domain>`), a landing page, and the sites other features bring;
  changes are `nginx -t`-checked and rolled back if rejected (`docs/web.md`).
- **Login:** `hearth enable login` runs Hearth's own login service behind nginx at `login.<base_domain>`; one
  session cookie for every site under `base_domain`, `/whoami` for other services, every event audited, forgotten
  passwords and invitations by one-time link, and
  an account page (`/account`: password, alias addresses, sessions) for every user and an admin page (`/admin`: accounts,
  roles, password resets) for the admin role (`docs/login.md`).
- **DNS:** `hearth enable dns` serves `base_domain` with PowerDNS on the realm's database; the records are
  derived from the nameservers, this node's address, the web sites and the config, and rewritten on apply
  (`docs/dns.md`).
- **Mail:** `hearth enable mail` runs Postfix and Dovecot for `base_domain`; every account is a mailbox (Dovecot
  checks the account password), with LMTP delivery, submission over TLS, a self-signed certificate until the
  real one, MX/SPF published by the dns feature, aliases and catch-alls that pause, and -- with `block_link` on -- a
  click-to-block link in mail to an alias, usable from any mail client (`docs/mail.md`).
- **Backups:** `hearth enable backup` runs nightly borg backups of the database dump, `/etc/hearth` and the
  mailboxes to a local or SSH repository, with a keep policy and a status check (`docs/backup.md`).
- **Backup server:** `hearth enable backupserver` makes a machine receive the fleet's backups: one borg repository
  per node over ssh, each node's key confined by `authorized_keys` to its own repository (`command="borg serve
  --restrict-to-repository ...",restrict`), so a taken node cannot touch another's; `hearth backup key` on the node
  and `hearth backupserver add <node>` here replace the hand work (`docs/backupserver.md`).
- **Webmail:** `hearth enable webmail` serves Roundcube at `webmail.<base_domain>` on the local Dovecot/Postfix -- or, on
  the web pool, on the mail pool's vip (`features.webmail.mail_host`, the certificate verified) -- signed
  in through the realm's login (Roundcube is an OAuth client of it, XOAUTH2 to Dovecot: one sign-in for everything),
  provisioned without debconf, PHP-FPM gated like everything else (`docs/webmail.md`).
- **Antispam:** `hearth enable antispam` puts rspamd (with Redis) in front of Postfix: clear junk rejected at SMTP
  time, likely spam marked and filed into Junk by Dovecot, Bayes that learns (`docs/antispam.md`).
- **Monitor:** `hearth enable monitor` runs `hearth doctor` (or `hearth fleet doctor`) every 15 minutes and mails
  you once when the problems change -- broke, changed, or all clear again (`docs/monitor.md`).
- **Certificates:** `hearth enable certificates` issues one certificate for every name the node serves -- from a
  Hearth CA made on the node (install it on your devices: `hearth cert ca`) or from Let's Encrypt through the dns
  feature's DNS-01 answers -- on a node without the dns feature (the edge) through a dns node's fleet listener
  (`fleet.dns`); every site gets :443 and mail serves it too; renewed by a timer (`docs/certificates.md`).
- **Firewall:** `hearth enable firewall` closes input with nftables and opens only what the enabled features listen on
  (the db port only from its allow networks), ssh from `admin_nets`; its own table, so bad-ips and other tables under
  `/etc/nftables.d/` are untouched by a reload (`docs/firewall.md`).
- **Fleet:** `hearth enable fleet` on every node runs the fleet listener: what a node answers to the fleet's masters
  over HTTPS on its fleet address (status, doctor, features; apply and upgrade as jobs), each request signed with the
  master's ed25519 key (`hearth fleet key`, `hearth fleet allow` on the nodes), the node's certificate name pinned on
  first contact (`hearth fleet trust` pins one by hand for a node of another realm). `hearth fleet status|doctor|
  upgrade|apply|ask|run|nodes`, the edge, the metrics server and the monitor all go through it; Hearth never uses ssh
  between nodes. `hearth export | import` carries the trust to a joining node. **The fleet screen**: on a master,
  `hearth-fleet-refresh.timer` asks every node for status and doctor each minute and writes one overview --
  every node, every feature, ok/problem/down, an unreachable node as one red row -- that the admin page shows at
  `login.<bd>/admin/fleet` (the Fleet tile), `hearth fleet overview` prints, and Grafana's home dashboard draws
  from `fleet.prom`. `docs/fleet.md`.
- **Redundancy:** a pool is the nodes of the fleet that run a feature, and a one-server install is a pool of one that
  behaves exactly as before. Where a pool's clients need one address, `vip: <IPv4>` on the feature floats it with
  keepalived (VRRP from stock, installed when first wanted): one instance per vip with rules every member computes
  alone (router id, priority, interface from the address), the feature's health tracked, `nopreempt`, no peer list and no
  VRRP password -- the firewall accepts VRRP on the vip's network instead. The holder is marked in `/run/hearth/vip/`
  so a job that must run once per pool runs on it; `hearth status` says who holds what, the fleet screen carries it.
  Shared storage per feature (`storage: local|shared|auto`), what a pool shares by `export | import`. `docs/redundancy.md`.
- **Deploying a realm behind two edges from zero** -- the order that worked for thirteen nodes, and the lessons. `docs/deploying.md`.
- **Edge:** `hearth enable edge` makes a machine the fleet's front door: nginx passes 443 on by name (TLS stays
  with the node that serves the site), 80 by host, the mail ports and DNS by port, to the nodes that serve them.
  Where things are, the edge asks the nodes (`hearth status --json` through their fleet listeners) at every apply
  and keeps their last answers; routes written in the config win. No certificate, no login, no data on an edge. `docs/edge.md`.
- **bad-ips:** `hearth enable badips` installs [bad-ips](https://projects.silverliningsllc.com/bad-ips/) -- attacks found in the
  logs dropped with nftables and shared between nodes through one list -- and drives it: role, never-block list from
  the firewall and the fleet, a login and schema on the realm database, the nginx rules on the web feature's logs
  (`docs/badips.md`).
- **Notes:** `hearth enable notes` runs the first of the realm's apps, one person's notes at `notes.<base_domain>`
  behind the login: Markdown (rendered by Hearth's own strictly escaping renderer -- no HTML ever gets through),
  notebooks, pinned, searchable, a trash that empties itself, conflict-safe saves, public read-only share links
  that expire or are revoked, plain-text and JSON export, a JSON API; a second node on the same database serves
  the same notes (`docs/notes.md`).
- **Calendar and contacts:** `hearth enable calendar` runs Radicale (CalDAV + CardDAV) behind the login at
  `calendar.<base_domain>`; a phone signs in with the account's email and password, the login service checks it,
  Radicale never sees a password; a web view of Hearth's own at `calendar.<base_domain>/app/` (month, week, day,
  an event form) talks CalDAV to Radicale as the signed-in account; backed up with the mailboxes, removed with
  the account (`docs/calendar.md`).
- **Contacts:** `hearth enable contacts` puts the account's address book on a page at `contacts.<base_domain>` shaped
  like Google Contacts -- Favorites first, then everyone, search, labels with counts, a card per contact to edit, star,
  label and delete, Merge & fix for cards that look like one person, import of a `.vcf` or Google's CSV export, export,
  a trash that empties itself -- over CardDAV to the calendar feature's Radicale as the signed-in account, so the page
  and a phone synced to the account always agree (`docs/contacts.md`).
- **Drive:** `hearth enable drive` gives every account a folder at `drive.<base_domain>`: a page behind the login to
  browse, upload and download, with a trash, public share links for a file or a folder, and sharing with another
  account by its address (read-only, under *Shared with me*), and the same folder as WebDAV (`/dav/`, served by nginx
  itself) that Explorer, Finder, GNOME Files and phone file managers mount with the account's email and password;
  quotas hold for both (`docs/drive.md`).
- **Search:** `hearth enable search` puts one box at `search.<base_domain>` over notes, files, calendar and contacts,
  each asked live on the signed-in account's own behalf -- nothing indexed, nothing copied (`docs/search.md`).
- **Chat:** `hearth enable chat` puts `chat.<base_domain>` behind the login with a Chat tile in every app's launcher;
  for now its one page says when chat comes (`docs/chat.md`).
- **API:** `hearth enable api` puts the realm at `api.<base_domain>` for everything that is not a browser page -- a script,
  a phone, an AI client: sign in and hold a token, the account's own things, and for an administrator the accounts, the
  fleet and the admin page's buttons; every answer JSON, every ability documented on the same address with a cURL and
  a Perl example, `llms.txt` and a Claude Code skill (`docs/api.md`).

- **One look, yours to change:** every app's pages take their header (logo, the app launcher, the account
  menu), footer and stylesheet from one skin; the stock one is dark and self-contained. Drop a logo or a
  stylesheet under `/etc/hearth/theme/default/`, or name a skin of your own, and every site follows at the
  next apply (`docs/theme.md`).
- **Moving in from another system:** accounts with their password hashes, aliases, DKIM keys, files, notes and
  calendars come in through plain formats, one `import` verb per kind, so an older system only needs an exporter
  (`docs/migration.md`; `contrib/homelab-export.pl` is the one for the fleet Hearth replaces).
- **Claude, or any MCP client:** `hearth mcp` speaks the Model Context Protocol on stdin/stdout and offers every
  verb of the enabled features as a tool, generated from the same table `hearth <feature> help` prints -- so a
  new verb is a new tool. `claude mcp add hearth-<node> -- ssh <node> sudo hearth mcp` and Claude Code operates
  the node; read-only until the config opens writes, a few verbs never, every call in the journal
  (`docs/mcp.md`).

See **[DESIGN.md](DESIGN.md)** for the architecture.

## Developing

```sh
prove -l t                      # tests (hermetic: a fake systemd, temp dirs)
dpkg-buildpackage -us -uc -b    # builds ../hearthd_<version>_all.deb
```

Shipped code is Perl (`lib/Hearth/`, `bin/hearth`); feature manifests are `features/<name>.yml`.
License: AGPL-3.0-or-later. Packages: https://projects.silverliningsllc.com/apt/
