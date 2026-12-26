# security -- the facts a security review starts from

`hearth security facts` prints what a security review of this node starts from, as one JSON document: what runs,
who may get in, what persists across a reboot, what listens and talks out, what changed, who tried what in the
last day. It reads; it judges nothing and changes nothing. The judging happens somewhere else -- the Hearth
sentry, a Claude analyst on the operator's workstation, reads every node's document through
`hearth fleet security` on a master, compares it with yesterday's, and writes a report. Nothing flows back into
the fleet from that review.

It is a built-in command like `fleet`, not a feature: there is nothing to enable, every node answers.

```
sudo hearth security facts                       one line of counts per section
sudo hearth security facts --json                the whole document
sudo hearth security facts --section os,users    those sections alone
sudo hearth security facts --fresh               ignore the daily cache of the slow parts (dpkg -V, the finds, the apt origin pass)
sudo hearth fleet security                       every node in fleet.nodes, through its listener, one line of counts per node
sudo hearth fleet security --json [<node>...]    every node's document: [ { node, hostname, ok, age, facts } | { node, ok: false, error } ]
sudo hearth fleet ask <node> security            one node's document, as it printed it
```

Root reads everything. A plain user gets what it can read and the rest under `missing`.

## The document

```json
{
  "hearthd": "0.108.0", "hostname": "node1", "node": "node1.example.com", "base_domain": "example.com",
  "at": "2026-12-26T10:15:23Z", "took_ms": 852, "root": true,
  "sections": { "os": {...}, "packages": {...}, "users": {...}, "persistence": {...}, "network": {...}, "files": {...}, "access": {...}, "app": {...} },
  "missing": [ { "section": "app.dns", "why": "needs root (the database password)" } ],
  "cache": { "file": "/var/lib/hearth/security-cache.json", "used": ["origins", "setuid", "verify", "world_writable"], "written": false, "ttl_seconds": 72000 }
}
```

Every section carries `at` (when it was read, ISO 8601 UTC) and `ms` (how long it took). Anything that could not
be read is one entry of `missing` -- `{ section, why }` -- and the section stands without it: not root, a tool
that is not installed, a database that did not answer. The document is never cut short by one failure.

### os
`release` (name, id, version from os-release), `kernel`, `boot_id` (a different one means a reboot since),
`uptime_seconds`, `container` (lxc, ... or null), `reboot_required` (`required`, the `packages` that asked),
`unattended_upgrades` (`installed`, `last_run`, `last_run_age_seconds`), `timezone`.

### packages
`count` and `set_sha256` (the installed set, name and version, hashed -- a hearthd release day changes it on every
node at once), `hearthd` (its version), `not_fully_installed` (half-configured and the like), `held`
(`apt-mark showhold`), `security_updates` (`count`, `packages`: the ones waiting in a -security pocket, counted
hourly by the doctor's machinery), `origins` (one `apt-cache policy` pass over every installed package:
`foreign` lists the ones whose installed version no configured source offers -- installed from a .deb by hand, or
left behind by a source that is gone; `sources` the configured ones), `verify` (`dpkg -V` over a fixed security
set -- openssh-server sudo passwd login libpam-* systemd bash coreutils util-linux nftables hearthd -- plus the
enabled features' packages: `packages` checked, `changed` as `{ path, flags, conffile, why }`, `unexplained`,
`missing_files`. `why` names the writer where Hearth knows it -- its features write over a few package files
(`/etc/nftables.conf`, `/etc/opendkim.conf`, `/etc/radicale/config`, Roundcube's `bootstrap.php` and its password
plugin's config, Postfix's main.cf) and the container host rewrites `container-getty@.service` when a container
starts; `unexplained` is the rest: an edited conffile such as `/etc/ssh/sshd_config` is worth a look, a changed
binary or library is a finding).

### users
`count`, `with_shell` (name, uid, home, shell of every account with a login shell), `uid0` (every account with
uid 0: `root` and nothing else, normally), `password_set` / `password_empty` / `password_locked_count` (from
/etc/shadow: who has a password hash, who has an empty field -- a login with no password -- and how many are
locked; never a hash), `sudo_members` (the members of the sudo, admin and wheel groups where they exist, primary
group included), `sudoers` (`/etc/sudoers` and `/etc/sudoers.d/*`: path, sha256, mode, owner, size, lines --
never a line of them), `authorized_keys` (every `~/.ssh/authorized_keys` and `authorized_keys2` of every account
with a home, root's included: `{ user, path, mode, owner, size, keys: [ { type, bits, fingerprint, comment } ] }`
through `ssh-keygen -lf`), `key_count`, `sshd` (the settings that decide who gets in, as `sshd -T` reports them:
permitrootlogin, passwordauthentication, pubkeyauthentication, kbdinteractiveauthentication,
permitemptypasswords, allowusers, allowgroups, port, ...), `sshd_config` (hashed).

### persistence
`units` -- every unit file and drop-in on disk (`files`), how many a package owns (`owned`), how many Hearth
wrote (`hearth`: the `hearth.target.wants` links, the `*.d/hearth.conf` drop-ins, the monitor's
`hearth-monitor.timer.d/interval.conf`, its transient `hearth-job-*`/`hearth-verb-*`/`hearth-cert-pull-*`
units), and `foreign`: the rest, each with path, sha256,
mode, owner, mtime, the `.wants` links that enable it (`enabled_by`), systemd's `unit_state` and `active`. A
packaged unit a package knows under its `/lib/...` spelling counts as owned (both spellings are asked).
`transient` (the transient units of the moment: Hearth's and `other`), `timers` (`active`), `cron` (`files`:
/etc/crontab, anacrontab, cron.d and the cron.* directories, each hashed with its owning package or none;
`foreign`: the ones no package owns; `user_crontabs`: user, hash, lines), `at_jobs`, `rc_local` (`present`,
hash, `executable`), `ld_so_preload` (`present`, hash -- a classic place to hide a library), `profile_d`
(`files`, `foreign`), `environment` (hashed), `kernel_modules` (`count`, `set_sha256`).

### network
`listening` -- every listening socket from `ss -tulnp`: `{ proto, address, port, pid, process, exe, package,
expected, why }`. `expected` is true when the port is one the node is meant to answer on: the firewall's set
(`Hearth::Firewall->all_ports`: every enabled feature's ports, the exporters, `features.firewall.open`), an
enabled feature's manifest `ports`, the `listen` URL of a feature's daemon, ssh, a daemon of the base system
(systemd, openssh-server, chrony, the resolver, the dhcp client), or a loopback-bound daemon whose package belongs
to an enabled feature (redis behind antispam, opendkim behind mail). `why` says which; `unexpected` lists the
rest -- a socket nobody asked for; `process`/`pid` name the socket's owner -- the daemon, not a child that inherited the socket (since 0.108.4 Hearth's daemons close their listening sockets on exec, so no child holds them). `outbound` -- the established connections (`connections`), how many arrived
at one of this node's listening ports (`inbound`: a client of nginx, the metrics node scraping an exporter, an
ssh session -- not this node's doing), how many of the rest stay inside the suite (`inside`: loopback,
link-local, this node's own networks, `fleet.nodes`/`edges`/`dns`/`metrics`/`ai`, the database host, every
feature's vip and cluster members, and the suite's own public addresses -- `features.dns.public_ip` where the node has
it, and what `<base_domain>` and `login.<base_domain>` resolve to, since a node reaches its own suite through the
gateway (Dovecot's XOAUTH2 check asks `login.<base_domain>`); an IPv4-mapped IPv6 peer `::ffff:a.b.c.d` is read as `a.b.c.d`) and
`outside`: the connections this node opened to anywhere else, aggregated as `{ peer, port, process, pid,
count }`. `nft` -- `firewall_feature` (on or off here), `ruleset_sha256` (of the ruleset's structure: set elements and counters left out, so bad-ips's bans and passing traffic do not move it),
`tables`, `foreign_tables` (anything but `inet hearth` and `inet badips`), `note` (the doctor's words when a
firewall Hearth did not write is loaded) and `drift` (the firewall feature's own: the rules changed with the
config but were not applied, the table is not loaded). `hosts` (hashed, lines), `resolv` (hash, `nameservers`,
`search`), `routes` (`ip -4 route`), `interfaces` (iface, address, prefix).

### files
`setuid` -- every setuid/setgid file on the root filesystem (`find / -xdev`, `lost+found` pruned: on an
unprivileged container the host's root owns it and nothing inside can read it): `count`, `entries` (path, mode,
package), `unowned` (the ones no package owns, with owner, group, size and sha256 -- a copied shell with the bit
set shows here). `world_writable` -- files and directories anyone may write under /etc /usr /var/lib/hearth /srv
/var/www /usr/local /opt (sticky directories apart). `hearth_etc` -- everything under /etc/hearth by name with
mode, owner, group, size and type (`secrets/` included: the names, never a body), `count`, and `loose_modes`: a
private file (secrets/*, fleet/master.key, a tls or ca key, a dkim .private) readable by others.
`temp_executables` -- executables under /tmp, /var/tmp, /dev/shm. `etc_changed_since_apply` -- files under /etc (`/etc/hearth/tls` left out: certificates and bundles renew there by timer between applies)
newer than the last `hearth apply` (the stamp `/run/hearth/applied`): `since`, `count`, `paths`.

### access (the last 24 hours of the journal, at most 20000 lines per source)
`ssh` -- `failed` (total, by source), `invalid_users` (the names tried), `accepted` (total, `sessions`: user,
source, method, key type, fingerprint, count), `preauth_closed_by_source` (scanners that never tried). `last`
-- the last 30 sessions of last(1) where it exists (a release without it says `available: false`). `sudo` --
`by_user` (count, as whom), `commands` (the binaries run, never their arguments), `failures`. `fleet` -- the
fleet listener's audit: `asks` by master and address (total, paths, results), `refused` (from, what, why,
count), `masters_seen` (label, from, at). `mcp` -- the MCP server's `calls`, `tools`, `clients`, `errors`.
`daemons` -- the login, API and webdav daemons' refusals by source, the same lines the badips rules read:
`signin_failed`, `signin_throttled`, `refused_account_throttled`, `token_refused`, `second_factor_wrong`,
`webdav_failed`, `accounts_targeted` (how many distinct accounts were tried).

### app (where the feature runs here)
`identity` -- `accounts` (by status), `audit_24h` (the audit log's events of the last day, counted),
`admins` (email, status, `second_factor` kind or null, `second_factor_required`), `admin_count`,
`admins_without_second_factor`, `admin_second_factor_required` (the suite's setting), `roles` (holders per
role), `tokens` (live tokens by kind), `oauth` (`apps`: the registered OAuth 2.1 apps with id, name, created,
last used, accounts, tokens, who registered them; `suite`: the suite's own clients). `badips` -- `role`,
`interfaces`, `daemon_active`, `bans` (active on the shared list, reported from here), `table_loaded`.
`mail` -- `mail_host`, `domains`, `queue`, `auth_failures` (dovecot and postfix SASL, total and by source),
`relay_denied` (by source: the `554 5.7.1 Relay access denied` an open-relay probe gets), `recipient_rejected`,
`top_senders` (the day's ten busiest envelope senders), `messages_queued`. `web` -- per site: `requests`,
`status_4xx`, `status_5xx`, `by_status`, `top_clients` (counts only, from the last 200000 lines of each access
log). `dns` -- `zones` (name, type, records, serial, a sha256 of every record, `managed` by Hearth or not).

## What it never contains

No file content, ever: files are hashed (sha256) or stat'ed, keys are fingerprinted (`ssh-keygen -lf`), and
everything else is a count or a name. In particular: no key body, no password hash, no token, no line of a
sudoers or cron file, no sudo command's arguments, nothing of what is under `/etc/hearth/secrets/` but the
names and modes of the files there, and `hearth export` is never run. The command set is fixed and runs in list
form under a timeout; nothing read from the node is ever interpolated into a command. `t/73-security.t`
plants a private key, password hashes, a token, a sudoers line, a key blob and a cron payload on a fake root
and asserts that the serialized document carries none of them.

## The cache and --fresh

Four parts are slow enough to keep: `dpkg -V` over forty packages, the two `find`s (setuid over the root
filesystem, world-writable under the system trees) and the `apt-cache policy` pass. They are written to
`/var/lib/hearth/security-cache.json` (root, 0600) and reused for 20 hours; each carries `cached`, `checked`
and `age_seconds` so the reader knows. `--fresh` ignores the cache. Cold, a node takes tens of seconds (sb52:
29 s); warm, about a second. A plain user cannot write the cache and gets a cold run each time.

## Through the fleet

`GET /security` on the fleet listener (docs/fleet.md) runs `hearth --json security facts` -- exactly that
argv, never anything a master sends -- as a transient unit **outside the listener's sandbox**
(`hearth-fleet.service` has `ProtectHome=yes`: a child of the listener would see no `authorized_keys` file at
all), under a 300 s clock, and keeps the document 60 s for every asker whatever `features.fleet.cache_seconds`
says. The audit line is the usual one: `key=hearth-ops41 from=203.0.113.41 GET /security ok exit=0 4200ms`.
`hearth fleet security` asks every node in `fleet.nodes` four at a time (a cold node may take minutes under load; 33
one after the other would be an hour), prints one line of counts per node, and exits 1 when a node did not
answer. The MCP server offers both as read tools (`hearth_security_facts`, `hearth_fleet_security`).

## How the sentry uses it

The collector on the operator's workstation runs `hearth fleet security --json` on a master of each suite,
splits the answer into one file per node, and diffs it against the last run as keyed sets: users, keys (user
and fingerprint), sudoers hashes, sudo members, foreign units and cron files, listeners (proto, address, port,
process), new outbound destinations, the package set and the foreign packages, setuid binaries, world-writable
files, the nft hash, the modes under /etc/hearth, OAuth clients first seen, admins and their second factor. A
non-empty diff wakes the analyst; the Sunday run reads everything. What the analyst gets is this document and
nothing else -- it has no shell, no network and no way back into the fleet.

## Sandboxes and test boxes

On a box where hearthd was installed from a .deb and the code copied over since, `origins.foreign` names
hearthd (the installed version is not the one the apt source offers) and units added since appear under
`persistence.units.foreign` -- true, and what a review should see. A template's leftovers (an nftables
`inet filter` table where the firewall feature is off, a `*.service.d/*.conf` drop-in no package owns) show up
the same way; the sentry's allowlist is where the operator accepts the ones that are meant to be there.
