# badips -- the distributed ban list, driven by hearth

[bad-ips](https://projects.silverliningsllc.com/bad-ips/) watches the logs for attacks (ssh, Postfix, Dovecot,
nginx probes), drops the offending addresses with nftables, and shares every ban through one
PostgreSQL list so that an address caught on one node is dropped on every node. It is its own
project and package; `hearth enable badips` installs it (from the Hearth apt repo), writes its
**role-mode** configuration from the suite's config and the enabled features, gives it a login and
a schema on the suite database, and gates `bad_ips.service` like every other feature. Every Hearth
node that points at the same suite database shares one list.

```yaml
features:
  badips:
    enabled: true
    role: block                 # block: detect, report, drop (default); watch: block, dry run;
                                # report: detect and report only; off: configured, switched off
    interfaces: [eth6]          # block role: drop on these interfaces only (default: every interface)
    never_block: [203.0.113.0/24]     # never banned, besides what is never banned anyway (below)
    never_block_v6: [2001:db8::/32]
```

## What hearth writes
Under `/usr/local/etc/badips.d/`, root:badips 0640, alongside the package's own `10-80` files:
- `94-role.conf` -- the role (`watch` is `role = block` with `dry_run = 1`), the interfaces.
  Written **before the package is installed**, so its postinst sees role mode and sets up no
  standalone `/usr/local/etc/badips.conf` (that file would shadow the role; hearth refuses to run
  with it there). The name is the one the fleet's orchestrator uses, so on a node that had bad-ips
  from the fleet, hearth's role replaces the fleet's; the orchestrator's `95-fleet.conf` and
  `96-fleet-db.conf` are removed (bad-ips refuses two files setting one key). A role file that is
  nobody's hearth knows is left alone and the apply stops.
- `95-hearth-never-block.conf` -- what is never banned: the private and loopback ranges, the
  firewall feature's `admin_nets` and `trusted_nets`, every address in `fleet.nodes`, the database
  host, and `never_block` / `never_block_v6`.
- `96-hearth-db.conf` -- the suite database as the `badips` login (password in
  `/etc/hearth/secrets/badips.password`; the role and the `badips` schema -- bad-ips's own
  `schema.sql` -- are created on the suite's database wherever it is, as the cluster's superuser when
  it is on another node). Not written for `role: off`. Every node that bans carries the same
  `badips.password` (`hearth export | hearth import`): one whose file does not open the existing role
  is told to import it, never to overwrite it (`docs/db.md`, "Roles of the features on a shared database").
- `97-hearth-rules.conf` -- the rules for what this node runs ("Where to run it", below): the nginx rules
  over every site's log the web feature writes, the login and api daemons' journals, the Postfix and
  Dovecot rules in Hearth's terms when mail is on. No file on a node with none of those.

After writing, `bad_ips --test-config` must accept the result or the apply stops with its words.
A changed file restarts the daemon.

## Where to run it
The edges pass 443, 25, 143 and 993 through as TCP streams and see no application traffic: an edge alone
detects nothing (three production days, no ban). Run it on **every node that sees sign-ins**, in the
`report` role, and keep `block` on the edges: a report from any node lands in the shared list, and every
blocking node drops the address within a minute. In the `report` role bad-ips touches no firewall, so a
node behind the edges needs no interface list -- `features.badips.enabled: true` and `role: report` in
`/etc/hearth/config.d/badips.yml`, then `hearth enable badips` (or `hearth apply`); the `badips.password`
travels with `hearth export | hearth import` like every suite secret, so a pool member joins with it.

What a node detects follows from the features it runs; `97-hearth-rules.conf` carries the rules:
- **web** -- the shipped nginx rules over every site's log the web feature writes here (asked of the web
  module by name: `/var/log/nginx/hearth-<site>.access.log`): probes for files no visitor asks for
  (`.env`, `wp-login.php`, ...; 3 in 10 minutes bans a week) and "not found" floods in the default
  server's log -- the landing's, the catch-all for names that are no site's (50 in 10 minutes, a day).
- **login** -- the daemon writes one journal line per refused sign-in, the form's and HTTP Basic's
  through `/auth` alike: `sign-in failed for <address> from <client>` and `sign-in throttled for <address>
  from <client>`, at warn level in `hearth-login.service`'s journal (docs/login.md, "Brute force"). A
  throttled line means ten failures already came **from that client**, so **one** throttled line in 15
  minutes bans for an hour (an account under attack from elsewhere is throttled for its owner too, but the
  owner's own attempt writes `sign-in refused for <address> from <client>: the account is throttled`, which no
  rule counts -- the victim's address is never banned); plain failures ban at 20 in 10
  minutes (an hour), slower than the throttle, which stays the first line of defence. What was typed into
  the email field is one word in the line (whitespace replaced) and the client's address is always its last
  word, so nothing typed can plant one.
- **api** -- the same two lines from `hearth-api.service` (docs/api.md, "Tokens"), and `token refused from
  <client>` when a call carried a credential that opened nothing -- an unknown, expired, revoked or guessed
  token; nothing is written for a call without any: 30 in 10 minutes bans for an hour.
- **webdav** -- the daemon checks HTTP Basic itself (a password at the login service, or a personal API token)
  and writes `webdav sign-in failed for <address> from <client>` for every request whose credential opened no
  account (docs/webdav.md, "Who is asking"): 20 in 10 minutes bans for an hour (`hearth-webdav-failed`). A
  password still meets the login's own throttle behind it, so this is the slower line, like the login's.
- **mail** -- the shipped Postfix and Dovecot rules in Hearth's terms. Hearth names its Postfix listeners
  `postfix/submission`, `postfix/edge` and `postfix/edge-submission`, and the shipped rules know only
  `postfix/smtpd`, `postfix/submission/smtpd` and `postfix/smtps/smtpd`, so the internet-facing listeners of
  a mail pool would never count: hearth writes `postfix-auth`, `postfix-auth-slow`, `postfix-abuse` and
  `dovecot-auth` anew under their names (a later section with a shipped rule's name replaces it whole) --
  SASL failures on any listener (5 in 10 minutes bans an hour; 10 in a day, a day), SMTP abuse (non-SMTP
  traffic, pipelining before the greeting, relay attempts: 3 in 10 minutes, a day), Dovecot's failed logins
  weighted by their attempts (5 in 10 minutes, an hour). They read `/var/log/mail.log` where rsyslog writes
  it (Ubuntu's default, RFC 3339 stamps); without the file, the journals of `postfix.service` and
  `dovecot.service`.
- **webmail** -- Roundcube signs in through the suite login, so its failures are the login nodes' to see;
  a webmail node contributes the nginx rules over its sites.
- ssh, everywhere: the package's own rules on `ssh.service`'s journal, untouched.

A node with none of these features gets no rules file of hearth's. `hearth badips status` on a reporting
node counts what it reported (`N reported from here`); the drop happens at the edges, the one place it
does anything. Who is never banned is as above -- the private ranges, the fleet, the firewall's networks,
the database host: a failure from one of those is counted and skipped, never reported.

## With the firewall feature
bad-ips keeps its own table (`inet badips`) and the firewall feature its own (`inet hearth`), so
neither reload touches the other; the firewall's `/etc/nftables.conf` includes `/etc/nftables.d/`,
where bad-ips keeps its persistent rules. The firewall's networks are never banned.

## Where a ban comes from (the block role)
The block role records each banned address's country and network owner in the shared list (table
`ip_geo`, shown by the view `offenders`) from DB-IP Lite data that `bad_ips-geo.timer` fetches
monthly into `/var/lib/bad_ips/geo`. Hearth gates that timer with the daemon on the block role only
(it is one of the feature's units there: tied to hearth.target, started with it, masked by `hearth
disable badips`); on any other role a running one is stopped. `hearth badips status` shows when the
data was fetched; until the first fetch `hearth doctor` notes it and bans simply carry no country.
DB-IP Lite is CC BY 4.0: credit <https://db-ip.com> wherever the results are shown.

## Exemptions
An exemption says "do not ban this address or network, whoever reports it, until ...". Every node's
daemon re-reads them each minute. `bad_ips unban` writes one when it lifts a ban (24 h); `hearth
badips exempt` manages them on their own, so a network can be exempted before anything happens to
it:
```
sudo hearth badips exempt                                  # the exemptions still running
sudo hearth badips exempt add 203.0.113.0/24 --days 30 --reason 'the office'
sudo hearth badips exempt add 2001:db8::9 --hours 6
sudo hearth badips exempt remove 203.0.113.0/24            # end them now (kept for `why`)
```
Adding an exemption does not lift a ban already in force: `hearth badips unban <address>` does both.

## Verbs
```
hearth badips status [--json]   role, the daemon, the table, the shared list's counts, the country data
hearth badips test              bad_ips --test-config
hearth badips list [...]        the bans
hearth badips ban <address>     ban fleet-wide
hearth badips unban <address> [--hours N] [--reason TEXT]   lift a ban fleet-wide, exempt for a while
hearth badips why <address>     why it is banned
hearth badips exempt [--json]   the exemptions running
hearth badips exempt add <address|network> [--hours N|--days N] [--reason TEXT]
hearth badips exempt remove <address|network>
```
`hearth disable badips` stops the daemon (and the geo timer), sets `role = off` and removes the
database file. `hearth forget badips` removes the package and hearth's files; the shared list stays
(it is every node's) and so does this node's copy of the badips password unless `--data`.

## Metrics it exposes
No job of its own: bad-ips writes **`badips.prom`** into node_exporter's textfile directory
(`/var/lib/prometheus/node-exporter/`) itself, every `metrics_interval` seconds (30; `features.badips.metrics_interval`,
5-3600), when hearth's role file names the directory -- which it does while metrics are wanted here
(`docs/metrics-exposed.md`). The directory is made `root:badips 0775` so the daemon can write there. Detections,
reports, drops by list and port group, the list's size, the database connection, the feeds' age.
