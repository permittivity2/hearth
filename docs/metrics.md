# metrics -- Prometheus and Grafana for the fleet

`hearth enable metrics` on a node makes it **export**: the node exporter answers on its fleet address (:9100)
with the machine's numbers and, through its textfile collector, hearth's own (what the monitor writes: doctor
problems, backup age, certificate days left, the hearthd version, the enabled features). The features that
own an exporter -- mail, db, dns, antispam, web, edge, badips, every Hearth daemon's `/metrics` -- turn it on
when this feature is; what each exposes is in `metrics-exposed.md`.

One node adds **`server: true`** and becomes the fleet's metrics server: stock **Prometheus** scrapes every
exporter the nodes' features declare, **Alertmanager** mails the realm's hostmaster when a rule fires,
the **blackbox** prober asks every site the fleet serves over https (and reads the certificate's expiry
off the connection), and **Grafana** shows the dashboards -- all on the loopback, behind nginx at
`https://metrics.<base_domain>/` for the realm's admins. Prometheus alerts on trends; the doctor
(`hearth doctor`, the monitor feature) stays the alarm for "broken or not".

```yaml
features:
  metrics:
    enabled: true
    server: true                    # this node runs Prometheus, Alertmanager, the prober and Grafana
    retention: 30d                  # how long Prometheus keeps samples (15 s scrapes)
    retention_size: auto            # and at most this much disk for them: auto = half the data directory's filesystem; none; or 4GB
    listen: 198.51.100.11           # the node exporter's address (default: this node's fleet address)
    mail_to: you@example.com        # alerts go here (default: the monitor's mail_to, else hostmaster@<base_domain>)
    mail_from: hearth@example.com   # (default: the monitor's mail_from, else hearth@<base_domain>)
    smtp: 198.51.100.12:25          # the mail server (default: the realm's own, as the monitor mails -- no password)
    smtp_user: alerts@example.com   # a server that wants a password: the user, and the password in
    smtp_password_file: /etc/hearth/secrets/metrics-smtp.password     # a 0600 file, never in the config
    targets_extra:                  # scrape targets outside the fleet (a NAS with a node exporter)
      - { job: node, targets: ['198.51.100.5:9100'], labels: { host: nas } }
    probes_extra: [https://status.example.net/]   # more sites for the prober
fleet:
  nodes: [198.51.100.11, 198.51.100.12]
  metrics: 198.51.100.11            # the metrics node: every node lets it scrape (the server sets this when enabled)
```

## The two roles

**Client (every node).** `prometheus-node-exporter` on `listen:9100`, the textfile collector reading
`/var/lib/prometheus/node-exporter/` -- owned by root, group `hearth-metrics`, group-writable (mode 2775), so the
monitor (root) and any feature whose daemon is in that group can drop a `*.prom` file there (a feature that opened
the directory to its own writer's group first, as badips does for `bad-ips`, keeps it that way: the files get
written either way, and nothing takes turns at the group). The firewall feature
opens 9100 and the other exporter ports to `fleet.metrics` and nobody else. That is all a client does; `hearth
metrics status` there says where it exports to.

**Server (`server: true`).** Needs the web and login features on the same node (the site is behind the login) and
about 450 MB RAM on top of the manifests' numbers (Prometheus ~200, Grafana ~200). The module installs
`prometheus`, `prometheus-alertmanager`, `prometheus-blackbox-exporter` and `grafana` on that node only (a
manifest cannot say "these too, but only there"), writes everything below, and sets `fleet.metrics` to this
node's fleet address if nothing set it before.

## What the server writes

| file | what |
|---|---|
| `/etc/prometheus/hearth/prometheus.yml` | 15 s scrapes; one `file_sd` job per exporter kind the manifests declare, plus `prometheus`, `alertmanager`, `grafana`, `blackbox` (its own) and `blackbox-http` (the probes) |
| `/etc/prometheus/hearth/targets/<job>.json` | the targets per job: for every node of the fleet, every exporter of a feature enabled there, labelled `host` (the node's hostname), `node` (its address), `feature` -- a Hearth daemon's is `<node>:80` with the path nginx serves it at and an `app` label (its site's name); `targets_extra` added |
| `/etc/prometheus/hearth/targets/blackbox-http.json` | `https://<name>/` for every site each node serves (http where a node has no TLS yet), plus `probes_extra` |
| `/etc/prometheus/hearth/rules/*.yml` | the shipped rules (below), copied from `/usr/share/hearth/metrics/rules/`; your own files may sit beside them |
| `/etc/prometheus/hearth/alertmanager.yml`, `.tmpl` | the mail receiver and the wording |
| `/etc/prometheus/hearth/blackbox.yml` | the prober's modules (`https_site`, `http_site`) |
| `/etc/prometheus/hearth/ca-bundle.crt` | the system CA store (`/etc/ssl/certs/ca-certificates.crt`) plus the Hearth CA when this node has one: the prober (and Alertmanager, for a TLS mail server) trusts both, so a site on Let's Encrypt and one on the Hearth CA verify alike in a mixed fleet or during a roll-over (no scrape needs it: every exporter is read over plain http on the fleet plane) |
| `/etc/systemd/system/<unit>.d/hearth-metrics.conf` | each daemon's flags (loopback listeners, the external URLs under the site, the data paths); the packages' `/etc/default/*` stay stock conffiles |
| `/etc/grafana/provisioning/{datasources,dashboards}/hearth.yaml` | the Prometheus data source (uid `hearth-prometheus`) and the dashboards folder |
| `/var/lib/hearth/metrics/fleet.json` | the nodes' last answers |

**How the targets are found.** At every apply, by `hearth metrics targets --refresh`, and every ten minutes
(`hearth-metrics-refresh.timer`), the server asks every other node in `fleet.nodes` `hearth status --json` through
its fleet listener (`docs/fleet.md`: `sudo hearth fleet key` on the metrics server, `hearth fleet allow "<its line>"
--from <its address>` on every node it asks) and reads off its enabled features and the sites its web feature
serves; this node is read locally. A node that does not answer is named with the reason by `hearth metrics targets
--refresh` and in `hearth doctor`. Each feature's manifest says
how it is scraped (`metrics: [{ job: postfix, port: 9154 }]`, or `{ job: hearth, via: web, site: notes }` for a
daemon reached through nginx), and the server writes one target per node and exporter, every one by the node's
fleet address. A node that does not answer keeps its last answer (`hearth metrics status` says so); one that never
answered is not scraped yet. A daemon scraped `via: web` is `<node>:80` with `__metrics_path__` set to
`/_hearth/metrics/<site>/`, the path the node's web feature serves on its default server for the metrics node alone
(`metrics-exposed.md`): no name to resolve, no certificate to trust, and two nodes serving the same site are two
targets (by a name they would be one address, scraped twice while the other never was). Only the **probes** go by
name, since a site's name is what they check: those must resolve from the metrics node (they do wherever the
realm's users resolve them; a lab without DNS puts them in `/etc/hosts`).

**Prometheus** listens on `127.0.0.1:9090` under `/prometheus/`, keeps `retention` of samples in
`/var/lib/prometheus/metrics2` -- and at most `retention_size` of disk for them, whichever bites first. The
default `auto` is half of the filesystem the data directory sits on -- or less: what is left for the samples
after the rest of that filesystem (/usr, the logs, Grafana: everything but the data directory) has its room and
a fifth of the disk stays free, when that is smaller (`df` and the TSDB's `du` on disk at apply time, so every apply recomputes it;
never under 256 MB; the check says when the rest of the disk is the reason). A metrics node on a small root
never fills it: thirty days of a 32-node fleet's samples do not fit an 8 GB root, and half of 8 GB beside 3 GB
of other files does not either. `none` leaves the time retention alone; a size (`4GB`, `20GB`) is passed as
given.

**What a node exports.** The node exporter runs with the textfile collector (the doctor's and the fleet's
numbers) and the systemd collector limited to Hearth's own units and the units of the features enabled on
that node (`--collector.systemd.unit-include`): every unit on a box is five series, and a stock box has
hundreds nobody here reads. Inside a container (`/run/systemd/container`) the collectors that read the
hypervisor's kernel through the shared `/proc` and `/sys` are off -- zfs, diskstats, mdadm, hwmon,
thermal_zone, edac, nvme, rapl, cpufreq, dmi, btrfs, xfs: every pool, dataset, zvol and sensor of the host
showed up as that node's, and times a fleet of containers that was most of the server's series (a 32-node
layout: 243,000 series, 190,000 of them these). A VM or bare metal keeps them all.

**The journal and the apt cache.** Two things that filled the old fleet's root disks are capped on every
Hearth node, metrics or not: hearthd ships `/usr/lib/systemd/journald.conf.d/hearth.conf` (256 MB of
persistent journal in 32 MB files, two months, 64 MB in `/run`; a box that wants more adds a later-sorting
drop-in under `/etc/systemd/journald.conf.d/`), and its apt installs tell apt not to keep the downloaded
packages, with a full `hearth apply` cleaning a cache that still holds any (`cleaned the apt package cache (117
files, 475 MB)`). The disk alerts (`share/metrics/rules/fleet.yml`) are RootDiskFilling (past 85 % for half
an hour), RootDiskGrowingFast (more than 100 MB of free space lost in an hour AND still falling over the last
quarter hour, for half an hour -- a writer that keeps going, not one large write) and RootDiskFillsSoon (at
the pace of the last six hours the filesystem is full within three days and already past half). A log file over
1 GB, by what was written into it (a compressing root may hold it in a sixth of that), is a doctor note on every
node: the journal is capped, a syslog daemon's copy of it rotates weekly and is not, so a daemon that logs every
request fills a small root in a week -- the blackbox exporter did (it logs every probe step at info) and runs with
`--log.level=warn` since 0.89.2. **Alertmanager** on `127.0.0.1:9093` under `/alertmanager/`. **Grafana** on
`127.0.0.1:3000`, configured through `GF_*` variables in its unit drop-in: the signed-in account of the realm from the
`X-Remote-User` header the login's auth_request sets (trusted from this box only), auto sign-up, no login form
of its own, no anonymous access, no analytics, update checks or news, cookies Secure when the site is https.
Everyone who reaches the site is a realm admin, so everyone is a Grafana admin (`GF_USERS_AUTO_ASSIGN_ORG_ROLE=Admin`).

## The site

`metrics.<base_domain>` (the name joins the node certificate like every site's): `/` is Grafana, `/prometheus/`
Prometheus's own UI and API, `/alertmanager/` Alertmanager's. Every path is behind the login **for the admin
role**: a browser signed in to the realm rides the cookie, a stranger is sent to the sign-in page as on every app
site, and the login answers 403 to any account without the `admin` role -- nginx then refuses the request (the web
feature's `role => 'admin'` on the site; the login's `/whoami?role=admin`). A script wanting Prometheus's API signs
in the same way (the login cookie); HTTP Basic is not offered here.

## Alerts and where they go

Alertmanager mails `mail_to` from `mail_from` through `smtp`: by default the realm's own mail server, found as the
monitor finds it (the local Postfix on a mail node, else the mail host, or what `features.login.smtp` names),
plain SMTP on the fleet plane with no password -- a realm address is a local recipient there. With `smtp_user`
set, the password comes from `smtp_password_file` (0600) and TLS is required. The mail reads like the monitor's:
`[hearth] 1 alert firing: HostDown on node-b`, a line per alert with its summary, since when, what to do; a
"resolved" mail when it clears. Critical alerts go after 30 s and repeat every 4 h; warnings wait 5 min, batch for
10 min and repeat daily; a critical on a host silences that host's warnings. `hearth metrics test` sends a test
alert (it resolves itself in five minutes). To silence one: `amtool --alertmanager.url=http://127.0.0.1:9093/alertmanager silence add alertname=HostDown host=node-b -d 24h -c parked`.

The rules (`/usr/share/hearth/metrics/rules/`):

| rule | fires when | severity |
|---|---|---|
| `HostDown` | a node's node exporter down for most of the last 10 min, for 5 min running (an answer one scrape in ten does not reset it) | critical |
| `RootDiskFilling` | the root filesystem past 85 % for 30 min | warning |
| `RootDiskGrowingFast` | more than 100 MB of free space lost in an hour, for 30 min | warning |
| `ExporterDown` | an exporter of an enabled feature down for most of the last 10 min, for 5 min, while the node answers | warning |
| `ExporterFlapping` | a target up and down 6 or more times in 15 min, for 15 min (a crash loop, a port answering every other scrape) | warning |
| `DatabaseDown` | the PostgreSQL exporter down for most of the last 6 min, for 2 min | critical |
| `MailQueueBacklog` | more than 50 messages in a Postfix queue for 30 min | warning |
| `PublicVhostDown` | a site's https probe failing for 5 min (no TLS, a bad certificate, a timeout, a 5xx) | critical |
| `PublicCertExpiringSoon` | the certificate a site serves expires in under 14 days | warning |
| `PublicProbesMissing`, `PublicProbeExporterDown` | nothing is probed / the prober is down | warning |
| `HearthDoctorUnhealthy` | `hearth doctor` reports problems on a node for 15 min | warning |
| `HearthBackupStale` | the last good backup on a node is older than 36 h | warning |
| `HearthVersionSkew` | more than one hearthd version across the fleet for an hour | warning |
| `HearthMonitorSilent` | the monitor on a node has not run the doctor for an hour | warning |
| `HearthCertBundleExpiring` | a certificate bundle installed on a node ends in under 14 days, for an hour (`hearth_cert_bundle_not_after_seconds`) | warning |
| `HearthCertNodeStale` | a node holds an older certificate of a bundle than the realm's newest for 2 h | warning |
| `HearthCertDomainSetAside` | a domain has been set aside from its certificate bundle for 24 h | warning |
| `HearthMailboxOverQuota` | a mailbox has been over its limit for 30 min: it can neither receive nor move mail (`hearth_mail_quota_used_bytes` vs `hearth_mail_quota_bytes`, from `mail.prom`) | warning |
| `HearthMailboxNearlyFull` | a mailbox has used nine tenths of its limit for an hour | warning |
| `DatabaseConnectionsNearLimit` | the database is near its connection limit: more than four fifths of `max_connections` in use for 10 min (`hearth_db_connections_used` vs `hearth_db_max_connections`, from `db.prom`; `db.md` "Connections") | warning |
| `ApiTokenRefusals` | the API on a node refused more than 60 credentials in 10 min: a script looping on a stale token, or somebody guessing (`hearth_api_refused_total`, the hearth-api daemon's own counter; the `token.refused` audit rows name the client addresses; `api.md` "Limits") | warning |
| `ApiSignInThrottles` | the API's sign-in throttle on a node refused more than 20 attempts in 10 min: a password being guessed through the API, or a client whose stored password is wrong and keeps trying (`hearth_api_signin_throttled_total`; the `login.throttled` audit rows say which address and client) | warning |
| `FleetNodeUnreachable` | a node has not answered its fleet listener for 5 min (from the fleet screen's numbers, `hearth_fleet_node_up`) | critical |
| `FleetFeatureNotWell` | a feature on a node is in problem or down on the fleet screen for 15 min (`hearth_fleet_feature_state`) | warning |
| `Watchdog` | always; routed nowhere: its presence proves Prometheus reaches Alertmanager | -- |

## Dashboards

Shipped in `/usr/share/hearth/metrics/dashboards/`, provisioned read-only into Grafana's "Hearth" folder (an
upgrade brings the new versions; copies you make in Grafana are yours): **Fleet overview** (the home dashboard:
every node and every feature on it as a grid -- off, ok, problem, down -- nodes answering, features with
problems, and both over time, from `fleet.prom` on the node that asks the fleet; the admin page at
`login.<base_domain>/admin/fleet` shows the same with the words, `docs/fleet.md`), **Fleet host health**,
**Mail flow** (Postfix and Dovecot), **Database** (PostgreSQL), **DNS** (PowerDNS), **Web and edge** (nginx),
**Hearth daemons** (requests, errors, latency, in flight, uptime per app), **Certificates** (every domain, its bundle, when the certificate ends, which nodes run the newest one; from `certificates.prom`, `docs/certificates.md` "On the metrics page") and **bad-ips**. Only Grafana's
built-in panels (stat, timeseries, table, state timeline), no plugins.

## Verbs, doctor, status

```
hearth metrics status [--json]     the role here; the server: targets up/down per job, alerts firing, versions, retention, disk
hearth metrics targets [--refresh] what the server scrapes and whether each answers (--refresh asks the nodes first)
hearth metrics alerts [--json]     the alerts firing now (exit 1 when any is)
hearth metrics reload              rewrite the configuration and tell Prometheus, Alertmanager and the prober
hearth metrics test                a test alert: a mail to mail_to within a minute
hearth metrics url                 where the dashboards are
```

`hearth doctor` on the server: Prometheus, Alertmanager, the prober and Grafana answering, every target up (a
down one is a problem naming job and instance; down at its last scrape only -- up at the two scrapes before it and down
at no more than one of the last six: a daemon `hearth apply` restarted meets one scrape -- it is a note; a target up now
that went up and down 6 times in 15 minutes is a problem, "target flapping"), rules loaded, a mail receiver configured, and a note "N alerts
firing". On every node: the node exporter answering, and a note when `fleet.metrics` is not set. The verbs marked
read-only are MCP tools too (`hearth mcp`).

## Backup, forget, footprint

The backup feature takes Grafana's `/var/lib/grafana` (its sqlite: users, preferences; small). Prometheus's TSDB
is left out on purpose -- history is not worth the archive; a rebuilt server starts collecting again. `hearth
forget metrics` removes the files above and the drop-ins; `--data` also drops the TSDB, Grafana's database and the
textfile directory. The manifest's footprint is the client's (30 MB); the server role is about 450 MB more.

## Grafana: the one non-stock package

Grafana OSS is AGPL-3.0 (hearthd's licence); the fleet's apt repository carries the official OSS build,
unmodified, with the upstream version and source tag noted for the AGPL source offer -- never Grafana's own
repository, never the Enterprise edition. One major per year, upgraded on purpose after the dashboards are
checked against it; pinned at **13.3.1** now. Everything else here is Debian's: `prometheus`,
`prometheus-alertmanager`, `prometheus-blackbox-exporter`, `prometheus-node-exporter`.
