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
  `schema.sql` -- are created on the node that runs the database). Not written for `role: off`.
  On a node whose database is elsewhere, bring the secret over first (`hearth export | hearth
  import` carries it).
- `97-hearth-rules.conf` -- when the web feature is on: the shipped nginx rules pointed at its logs
  (the landing site is nginx's default server, so its log is the catch-all).

After writing, `bad_ips --test-config` must accept the result or the apply stops with its words.
A changed file restarts the daemon.

## With the firewall feature
bad-ips keeps its own table (`inet badips`) and the firewall feature its own (`inet hearth`), so
neither reload touches the other; the firewall's `/etc/nftables.conf` includes `/etc/nftables.d/`,
where bad-ips keeps its persistent rules. The firewall's networks are never banned.

## Verbs
```
hearth badips status [--json]   role, the daemon, the table, the shared list's counts
hearth badips test              bad_ips --test-config
hearth badips list [...]        the bans
hearth badips ban <address>     ban fleet-wide
hearth badips unban <address> [--hours N] [--reason TEXT]   lift a ban fleet-wide, exempt for a while
hearth badips why <address>     why it is banned
```
`hearth disable badips` stops the daemon, sets `role = off` and removes the database file.
