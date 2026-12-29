# Feature modules

A **feature** is a manifest in `/usr/share/hearth/features/<name>.yml`: packages to install,
systemd units to gate, ports, a RAM/disk footprint, certified daemon versions. The reconcile step
(`hearth apply`) handles all of that generically. A feature that also needs **commands of its own**
names a Perl class in its manifest:

```yaml
name: registrar
summary: Domain registrar API -- domains, nameservers, glue records, contacts
module: Hearth::Registrar
```

Then `hearth registrar <verb> ...` dispatches to that class. `hearth <feature> help` lists the verbs.
A `command:` key puts the verbs under another word (`identity` answers to `hearth account ...`).

## The class

```perl
package Hearth::Registrar;
use parent 'Hearth::Module';

sub verbs ($self) {
    return (
        { name => 'domains', args => '[--provider <name>]', summary => 'every domain, live', code => 'cmd_domains', root => 1 },
        ...
    );
}
sub check ($self)       { return { problems => [...], notes => [...] } }   # for `hearth status`
sub reconcile ($self)   { ...; return ('created the role') }                # after enable/apply, once units run (not at boot)
sub status_text ($self) { return '2 accounts, 1 domain pinned' }           # UNITS column when there are no units
sub cmd_domains ($self, @args) {
    my $o = $self->getopts(\@args, 'provider=s');       # the verb's own options
    die "usage: hearth registrar domains [--provider <name>]\n" if @args;   # usage error -> exit 2
    ...
    if ($self->opt('json')) { $self->json($data); return 0 }               # global --json
    $self->say(table([...], @rows));
    return 0;
}
```

What the base class gives you: `$self->config` (the `Hearth::Config`), `$self->fcfg` (the hash under
`features.<name>` in the effective config), `$self->opt('json'|'dry-run'|'verbose'|...)`, `say`,
`say_err`, `json`, `getopts`, `dry_run`. The CLI (`$self->cli`) has `need_root` and `ensure_enabled`.

Rules the dispatcher enforces:

- A verb runs only when the feature is **enabled** (`hearth enable <feature>`); `help` always works.
- `root => 1` verbs need root (exit 3 otherwise), like `enable`/`disable`.
- `die "usage: ..."` is exit 2; any other `die "...\n"` is exit 1. Carp suffixes are stripped.
- Options: the global parser (`--json`, `--dry-run`, `--verbose`, `--quiet`, `--force`) takes its own and
  **passes unknown options through** to the module, which parses them with `getopts`. Built-in commands
  reject leftovers.
- `check()` runs inside `hearth status` for enabled module features: every *problem* is printed and makes
  status exit 1; a *note* is only printed. Keep `check()` cheap and offline (no API calls).

## Lifecycle hooks

The apply step calls these on a module when they exist. Every one is optional, idempotent, honours
`$self->dry_run`, and returns the list of things it changed (one short phrase each).

| hook | when | for |
|---|---|---|
| `pre_install(@missing)` | before the feature's packages are installed | debconf seeds, a role file the postinst reads |
| `prepare()` | packages present, units not yet started | service accounts, config files, keys |
| `reconcile()` | units running (never at `--boot`) | roles, schemas, reloads, probes |
| `disabled()` | the feature is configured off | undo what only the module knows: a table, a file |
| `forget()` | `hearth forget <feature>`, packages still installed, units stopped | the config the module wrote on the host |
| `data()` | `hearth forget` | what stays unless `--data` (see below) |
| `forget_data()` | `hearth forget --data` | remove what `data()` names |

`data()` returns entries of two kinds: `{ what => 'the mailboxes', path => '/var/mail/vhosts' }` for
something on disk, and `{ what => 'the mail schema', db => 1 }` for something in the realm's database.
The default `forget_data()` removes every *path* entry (a file, or a whole directory) and leaves the rest;
a module overrides it only when removing needs more than that (the db feature drops its cluster with
`pg_dropcluster`). **Database entries are never dropped by the feature that uses them:** the database is
shared by every node of the realm and belongs to the `db` feature -- `hearth forget db --data` on the node
that hosts it is what removes them. A remote repository or anything else not on this machine is listed
without a `path`, so it is mentioned and never touched.

`hearth forget` itself handles the generic part: it asserts the feature off, runs `disabled()` then
`forget()` (then `forget_data()` with `--data`), removes the feature's packages -- except any another
enabled feature names -- together with the auto-installed packages in their dependency tree that nothing
else depends on, lifts hearth's masks -- on the units the module lists now and on every unit the state recorded
as masked for the feature when it was disabled, so a unit a module lists only under a condition (the fleet's
refresh timer while a master key exists) is unmasked even when the condition is gone by then --, forgets the
feature in the state and takes `features.<name>` out of the feature's drop-in.

**What forget never removes.** A feature lists what it needs, and some of that is the system's whatever the
feature (`openssl` on the certificates feature): installing it is harmless, removing it is not -- `apt-get purge
openssl` takes ca-certificates and ssl-cert with it, PostgreSQL through ssl-cert, and the https apt repo is out
of reach. So `hearth forget` removes only what is the feature's own. A package is kept, and the reason printed
(`kept openssl: Priority: important (apt's index)`), when it is Essential, when dpkg or apt's index gives it
Priority required, important or standard, when hearthd itself depends on it, when it is on a short list of
base-system packages by name (openssl, ca-certificates, ssl-cert, perl, apt, dpkg, systemd, the netplan and
network packages, openssh, sudo, curl, rsync, wget, gnupg, python3 and their libraries -- `@NEVER_REMOVE` in
`Hearth::Node`), or when another enabled feature lists it. Before anything goes, apt is asked what the removal
would take along (`apt-get -s`): a package whose removal would take a protected one stays as well, the protected
one named (`kept nginx: removing it would take libnginx-mod-http-dav-ext (another enabled feature uses it)`).
A protected package found among the auto-installed dependencies that would otherwise go is marked manual
(`apt-mark manual`), so a later `apt autoremove` leaves it too.

## Config ownership

A module's settings live under `features.<name>` like everyone else's. When a verb has to **write**
config, it edits the feature's drop-in `/etc/hearth/config.d/<name>.yml` through
`$self->config->update_feature($name, sub ($f) { ... })`, which read-modify-writes the hash under
`features.<name>` in that file and leaves the user's other keys alone. Never write `hearth.conf`.

## Secrets

A secret (API key, password) lives in its **own file** under `/etc/hearth/secrets/` (directory 0700, file
0600, root), named in the config as `<something>_file`. It is read when the call is made
(`Hearth::Util::read_secret`), never printed, never put in an error message, never taken as a command-line
argument: a verb that needs one reads it from **stdin** (`hearth registrar provider add` does) and writes
the file with `Hearth::Util::write_secret`. Tests set `HEARTH_SECRETS_DIR`.

## Other hooks

- `http_sites()` -- the sites the web feature should serve for this module (`{ name, host, root | proxy,
  auth => 1 | 'basic', extra => '<nginx lines>', metrics => '<the daemon>', limit => { zone, rate, burst, paths } }`;
  `docs/web.md`). `metrics` names the daemon whose `/metrics` (a Hearth daemon's own counters) the web feature
  serves to the fleet's metrics node as `/_hearth/metrics/<name>/` on the default server. `limit` asks for a
  request-rate limit per client address on a proxied site, answered 429 as JSON by nginx (`docs/web.md`, "Rate
  limits"): the web feature writes the zones into nginx's http context (`conf.d/hearth-limits.conf`). `balance =>
  'hash' | 'least_conn' | 'round_robin'` asks the edges to share the site's pool of nodes that way (`docs/edge.md`,
  "Balance"; the web feature reports it in `hearth status --json`); `Hearth::Daemon` sets it from
  `features.<name>.balance`, else the module's `default_balance()` (chat: `hash`).
- `firewall_ports()` -- what the firewall opens for it (default: the manifest's `ports`); `{ port, proto, from => [nets] }`
  opens a port to some addresses only (the db feature's 5432 to its `allow` list, the fleet listener's 8470 to the masters).
- `firewall_forward()` -- what the firewall forwards for it (default: nothing): `{ in => <interface>, out => <interface>,
  net => <source network>, masquerade => 0|1, what, comment, nat_comment }` entries; packets from `net` coming in on `in`
  may leave through `out`, masqueraded to this node's address there when asked (`docs/firewall.md`). The edge's gateway
  is the one asker (`docs/edge.md`): the fleet's data network out of the public interface, NATed.
- `tls_names()` / `tls_changed()` -- the names the certificates feature puts into the node certificate for this module
  (the web feature's sites, the mail host, the fleet listener's `<hostname>.<base_domain>`), and what to do when a new
  certificate is in place (reload nginx, restart the listener).
- `backup_paths()` -- directories the backup feature archives (the mailboxes, the calendars); on a pool sharing one storage the module returns them on the vip holder only (mail: `Hearth::VIP::held`).
- `status_extra()` -- extra fields for the feature's row in `hearth status --json` (the web feature adds `hosts`, the names it serves; an edge node asks every node this to learn where the sites are).
- `dns_records()` -- the records the dns feature publishes for this module: `{ zone, name, type, content, ttl }` entries, `zone` defaulting
  to base_domain, `name` `'@'` for the apex or relative to the zone (`hearth1._domainkey`) unless already under it, `content` **undef**
  meaning "at the public address(es)" (the dns node writes one A per `features.dns.public_ip`). Collected from every enabled module into
  `dns_records` of `hearth --json status` (`Hearth::DNS::Records::collect`; the public address travels as the word `@public`), so the dns
  node of the fleet writes them for features that run on other nodes (`docs/dns.md`, "Records from the whole fleet"). Mail publishes its
  MX/SPF/DKIM/DMARC and the mail host's names, web its sites. The dns node files each record **by its name** under the longest zone it
  serves, so `zone` only has to be a zone the name is under: for a host outside base_domain give `Hearth::DNS::Records::home($host, $bd)`
  (its parent domain), as web and mail do; a name under no zone the dns node serves is left out with a doctor note there.
- `account_objects($email, %o)` / `account_purge($email, %o)` -- what an account owns outside the database, for
  `hearth account deprovision` (`docs/identity.md`) and the admin page's `<feature>.purge-account` requests; `%o{account_id}`
  is given when the identity row is gone already (the drive names its folder by the id; mail and calendar by the address and
  accept it). On a shared store the looks and the removal go through the store's owner (`Hearth::Storage::dir_exists`,
  `dir_kb`, `remove_dir`: `runuser` as that user when the process is root and the user exists, in-process otherwise).
- `units()` -- units whose names are only known on the machine (`php8.5-fpm.service`, `patroni@18-main.service`).
- `units_nowait()` -- units among them (or the manifest's) the apply step starts without waiting for: a unit whose
  readiness depends on other nodes (an etcd member of a fresh cluster is not ready before a majority of the members is
  up), where a blocking start would hang the apply until the admin has run it on the others.
- `vip_track()` -- what keepalived tracks for the feature's floating address when `features.<name>.vip` is set
  (`docs/redundancy.md`); default: its first unit runs (`/usr/bin/systemctl is-active --quiet <unit>`, every 2 s, `weight 0`:
  a failure puts the instance in FAULT). A module returns its own `{ script, interval, fall, rise, weight, preempt }` when
  health is more than "the unit runs" (the database: `curl -sf .../leader`, `weight 0, preempt 1`: a member that is not the leader is FAULT, so only a leader ever holds the vip).
- `vip_hosts()` -- the site names reached at the feature's vip, reported as `vips[].hosts` in `hearth --json status`; the edge
  sends those sites to the vip instead of pooling them over the nodes (`docs/edge.md`). Default: the module's `tls_names()`
  when it has them, else the hosts of its `http_sites()` made whole with `base_domain`, else none. The web feature returns
  none (its sites are multi-active); calendar adds the contacts page (it reads this node's Radicale too).
- `health()` -- used by the module's own `check()`; a daemon that runs but does not answer is a problem.

## Metrics

A feature that exposes numbers to the fleet's metrics node declares them in its manifest (`docs/metrics-exposed.md`):

```yaml
metrics:
  - { job: postfix, port: 9154, packages: [prometheus-postfix-exporter], units: [prometheus-postfix-exporter.service] }
  - { job: hearth, via: web, site: notes }     # a daemon reached through nginx: the name of its site (the path follows)
```

While metrics are wanted on the node (`Hearth::Config::metrics_on`) the entries' `packages` and `units` are the
feature's own -- installed, tied and started with it, asserted off when metrics go -- and the firewall opens the
ports to `fleet.metrics`. The module writes what its exporter needs through `Hearth::Exporters` (`dropin` for a
stock exporter's unit, `stub_status` for nginx) and appends `Hearth::Exporters::merge_check($self, $r)` to its
`check()`: an exporter that does not answer is a problem, an unnamed metrics node a note.

## Shared storage

A module whose data on disk a pool of nodes may share (the mailboxes, the drive's files, Radicale's collections, the
backup server's repositories) takes `storage: local | shared | auto` in its config and codes against
`Hearth::Storage` (`docs/redundancy.md`): `shared($self, $path)` says whether the path is to be treated as shared
(the setting, else what `findmnt` finds mounted there); `prepare()` dies with `mount_problem($self, $path)` when it
is to be shared and nothing is mounted there, so the service is never started into an empty mountpoint;
`requires_mounts($self, $unit, $path, $shared)` keeps the `RequiresMountsFor=` drop-in on the unit (and removes it
in `forget()`); `check()` appends `Hearth::Storage::check($self, $path, $user)` (the mode word, the mount, the owner's
uid, a note when `auto` found a network filesystem); the account that owns the files is made with
`ensure_system_user($self, $name, %o)`, which gives it its pinned uid on every node (`Hearth::Daemon` does this for
the daemons' users). Work that must run once per pool asks `Hearth::VIP::held($self)` first. With no `storage` key
and the path on the root filesystem, nothing a module renders or does changes: the pool of one.

## Web apps

A daemon that serves pages (notes, drive, search) subclasses **`Hearth::App`** (a Mojolicious
application) and its controller **`Hearth::App::Controller`**: the hearth config (pinned in tests,
re-read every `config_ttl` seconds when set), the session from the login's cookie or a bearer token
(`current`), stores on one checked database handle (`store_for`, `identity`), the shared helpers
(`login_base`, `stamp`, `human_size`, `size_text`), and the two guards every page has: `signed_in`
(a stranger is sent to the login and comes back; the API gets a 401) and `same_origin` (a POST must
come from a page under base_domain, or carry a bearer token). `health($ok, %more)` is `/healthz`.

## Daemons

A feature that is a daemon of Hearth's own (the login service, notes) is a Mojolicious application
(`Hearth::<Name>::App`, templates in its `__DATA__`) behind `/usr/bin/hearth-<name>` and
`systemd/hearth-<name>.service` (user `hearth-<name>`, group `hearth`, hardened, no `[Install]`:
hearth ties it to `hearth.target`). Its CLI module subclasses **`Hearth::Daemon`**, which brings the
shared half: `prepare()` makes the group and the user and opens the database password to the group,
`health()` reads `/healthz`, `reconcile()` restarts a daemon that still runs an older hearthd, lost
its database, or runs on a **configuration that changed** since Hearth last saw it running (a daemon reads the
config once, at start: `reconcile` records the part it reads -- `base_domain`, `theme`, `database`, the `fleet`
plane, `features.<name>` whole and the other features' `enabled`/`host`/`server` -- in
`/var/lib/hearth/daemons/<name>.config.json` and restarts on a difference, naming the keys: `restarted
hearth-drive (its configuration changed: theme)`; a subclass whose daemon re-reads its config itself sets
`config_restarts` to 0, as the fleet listener does), `check()` validates `listen` and turns a 503 into a problem for doctor, `http_sites()`
brings `<name>.<base_domain>` as a reverse proxy (`site_auth` 1 puts it behind the login), and the two
verbs every daemon has, `status` and `url`. A subclass sets `default_port` and adds its own
(`lib/Hearth/Notes.pm` is the example: schema migrations in `prepare`/`reconcile`, three more verbs;
`lib/Hearth/Drive.pm` adds `service_groups` -- extra groups for the service user -- and a site with
`extra` nginx lines, the WebDAV location). One daemon is different: the fleet listener (`lib/Hearth/Fleet/Listener.pm`)
listens on the node's fleet address over HTTPS with the node certificate, has no nginx site, runs as root, and
keeps its verbs on the top-level `hearth fleet` command -- it overrides `prepare`, `health`, `check`, `http_sites`
and `verbs`, and keeps `Hearth::Daemon`'s `reconcile` (`docs/fleet.md`).

## Testing a module

Everything injectable: `Hearth::Module->new(cli => ..., config => ..., fcfg => ...)` plus whatever your
module takes in `init` (the registrar takes `http`, a code ref, so the tests feed canned API answers and
record every request). `t/04-modules.t` is the dispatcher test with an in-line demo module;
`t/05-registrar.t` is a full example.
