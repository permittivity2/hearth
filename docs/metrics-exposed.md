# Metrics the nodes expose

Every node of the fleet exposes numbers for one scraper, the fleet's **metrics node** (the `metrics` feature's
server: Prometheus, Alertmanager, Grafana -- `docs/metrics.md`). This page is the exposing half: what each
feature puts on the wire, where, and for whom. Each feature owns its exporter; its manifest declares the job
under `metrics:`, its module writes what the exporter needs, its `check()` reports an exporter that does not
answer. The server builds its scrape targets from these manifests, so there is one list and it is here.

```yaml
fleet:
  metrics: 198.51.100.20     # the metrics node's fleet address: the one address every exporter is opened to
```

**When are the exporters on?** When the `metrics` feature is enabled on the node (`hearth enable metrics`:
the node exporter comes with it, see `docs/metrics.md`). The one switch is `Hearth::Config::metrics_on`;
`hearth metrics` on the server sets `fleet.metrics` for the fleet, which says who may reach what is exposed.
With the switch on, the exporter packages and units of every enabled feature are the feature's own (installed
and started by `hearth enable <feature>` or `hearth apply`, tied to `hearth.target`, shown in `hearth status`),
their configuration is written, and the firewall opens their ports to the metrics node. Switched off, the
configuration goes and the exporter units hearth tied are stopped and masked. Nothing opens or answers
anyone until `fleet.metrics` is set: an exporter nobody may reach is not opened, and the daemons' metrics paths
are denied to everyone. `hearth doctor` notes that state.

## The jobs

| job | feature | where (on the node) | exporter | carries |
|---|---|---|---|---|
| `node` | metrics | `:9100/metrics` | `prometheus-node-exporter` (the `metrics` feature installs it) | the machine: CPU, memory, disks, network -- plus the textfile collector below |
| `postfix` | mail | `:9154/metrics` | `prometheus-postfix-exporter` (stock; reads `/var/log/mail.log` where rsyslog writes one -- the journal reader finds nothing -- and the showq socket) | the queue (`postfix_showq_message_size_bytes_count` by queue), `postfix_smtpd_connects_total`, deliveries (`postfix_smtp_delivery_delay_seconds_count`, `postfix_qmgr_messages_inserted_receipients`), rejects (`postfix_smtpd_messages_rejected_total`), SASL failures (`postfix_smtpd_sasl_authentication_failures_total`), `postfix_up` |
| `dovecot` | mail | `:9166/metrics` | Dovecot's own stats process (OpenMetrics) | `dovecot_auth_success_total`, `dovecot_auth_failure_total` (sign-ins that worked and failed, IMAP and submission alike), `dovecot_imap_command_total{cmd_name=...}` with durations, `dovecot_mail_delivery_total` (LMTP deliveries) |
| `postgres` | db | `:9187/metrics` | `prometheus-postgres-exporter` as a `pg_monitor` role named `prometheus`, peer authentication over the cluster's socket (no password anywhere); the realm's database | `pg_up`, connections, transactions, cache hits, locks, table and index statistics of the realm database, database size |
| `nginx` | web, edge | `:9113/metrics` | `prometheus-nginx-exporter`, reading `stub_status` on `127.0.0.1:8099` (hearth adds it) | `nginx_up`, `nginx_connections_active|accepted|handled|reading|writing|waiting`, `nginx_http_requests_total`. The edge's stream half (443, mail, DNS passed through) has no `stub_status`: what nginx counts there is the :80 half |
| `pdns` | dns | `<fleet address>:8081/metrics` | PowerDNS's built-in webserver (`webserver-allow-from` the metrics node, the loopback and itself; no API, no key) | `pdns_auth_udp_queries`, `pdns_auth_tcp_queries`, answers by rcode, latency, cache hits/misses, backend queries, `pdns_auth_uptime` |
| `rspamd` | antispam | `:11334/metrics` | rspamd's controller (`secure_ip` the metrics node; the firewall keeps the port to it) | `rspamd_scanned_total`, `rspamd_actions_total{type=reject|add header|no action|...}`, `rspamd_learned_total`, `rspamd_spam_count`, `rspamd_ham_count`, connections, `rspamd_build_info` |
| `hearth` | login, notes, drive, calendar, contacts, search, chat, api | `:80/_hearth/metrics/<site>/` on the node's default server, through nginx (any Host) | the daemon itself (`Hearth::App::Metrics`) | `hearth_http_requests_total{app,method,status_class}`, `hearth_http_request_seconds` (a histogram: 5 ms to 5 s), `hearth_http_in_flight{app}`, `hearth_build_info{app,version}`, `process_start_time_seconds`, `process_resident_memory_bytes`; a daemon's own counters beside them -- the API's `hearth_api_refused_total` (credentials that opened nothing) and `hearth_api_signin_throttled_total` (sign-ins the throttle refused), the alerts `ApiTokenRefusals` and `ApiSignInThrottles` read them, and with the billing feature `hearth_billing_webhook_refused_total` (Stripe webhook requests refused, `docs/billing.md`); the chat daemon's `hearth_chat_*` counters and gauges (messages, commits, conversations, limits and caps refused, its sockets and long polls, its LISTEN connection, the realm's devices, conversations, undelivered posts and their oldest age, stored bytes, schema size, open reports -- never a label per person or conversation; `docs/chat.md`), read by the alerts `ChatLiveConnectionDown`, `ChatCleanupStalled`, `ChatLimitsBiting` |

Webmail is PHP (Roundcube) and has no job; its traffic is in `nginx`. The edge is nginx too and has the
`nginx` job; its routes are in `hearth edge routes`.

### The Hearth daemons' `/metrics`
Every Hearth daemon (the login service and every app built on `Hearth::App`) answers `/metrics` on its loopback
port, counted by the dispatch hooks so every request is seen and the daemon's own code is untouched. The
scrape itself is not counted. It is reached through nginx only, and not by the daemon's site: Prometheus cannot
send a Host header of its own, so the metrics node asks the node **by address**, and the web feature renders, on
the node's **default server** (the landing site, which answers whatever Host arrives on `:80` -- and on its
plain-HTTP half when that one otherwise only redirects to https), one location per proxied site with a Hearth
daemon behind it, named after the site:

```
location ^~ /_hearth/metrics/<site>/ { allow <fleet.metrics>; deny all; access_log off; proxy_pass <the daemon>/metrics; }
```

first in the server, so none of the site's guards (the login's `auth_request`) is in its way -- the metrics
node needs no cookie. The daemon's own site answers 404 to `/metrics` (it would otherwise pass straight to the
daemon, for anyone the site admits). Without `fleet.metrics` the locations deny everyone; without a hearth default server
(`features.web.landing` or `default_server` off) there is nowhere to put them, and `hearth doctor` says so. The
server scrapes `http://<node>:80/_hearth/metrics/<site>/` -- the path is fixed by the site's name, so it needs
nothing from the node to know it -- and gets `hearth_build_info` for the version every daemon runs; the target
carries `app=<site>`, so `up{job="hearth",app="login"}` is one series per node that runs it. The manifests say
`via: web` with the `site` (the name of the site the daemon is behind; `Hearth::Features` derives the path); the
calendar site's path leads to the web view's daemon (Radicale, the site's upstream, has none).

### The textfile collector
The node exporter's textfile collector reads `*.prom` from `/var/lib/prometheus/node-exporter/` (the stock
package's directory). Six features write there, each file whole and renamed into place so a scrape never
reads half:

- **`hearth.prom`** -- the monitor, after every check (`hearth monitor run`, the timer): `hearth_doctor_problems`
  (this node's problems at the last run), `hearth_doctor_last_run_seconds` (unix time), `hearth_backup_age_seconds`
  (seconds since the last good backup; absent without the backup feature, or while none has succeeded -- the
  doctor says so), `hearth_cert_days_left{name="node"}` (the node certificate; absent without the certificates
  feature), `hearth_version_info{version="..."} 1`, `hearth_feature_enabled{feature="..."} 1` per enabled feature.
  No label carries a host or domain name: the scrape adds the node. When the check ran this node's own doctor (not
  in fleet mode), also `hearth_security_updates_pending` (the OS's security updates waiting, counted hourly) and
  `hearth_reboot_required` (1 while `/run/reboot-required` exists). Written only when the directory exists
  (the node exporter brought it); a node without it writes nothing and says nothing.
- **`fleet.prom`** -- the fleet feature, on a node that asks the fleet (a master key and `fleet.nodes`), every
  minute with the fleet overview (`hearth fleet overview --write`, `hearth-fleet-refresh.timer`; `fleet.md`):
  `hearth_fleet_node_up{fleet_node,hostname,hearthd}` 1 when the node answered its listener, 0 when not;
  `hearth_fleet_feature_state{fleet_node,hostname,fleet_feature}` 0 off, 1 ok, 2 problem, 3 down (a unit not running), one
  per node and feature of the grid; `hearth_fleet_node_security_updates{fleet_node,hostname}` (the OS's security updates waiting on the node, its
  doctor's hourly count) and `hearth_fleet_node_reboot_required{fleet_node,hostname}` (1 while it needs a reboot) for every
  node whose doctor counted them (it counts as root); `hearth_fleet_overview_seconds`, when it was made. These labels do name
  the nodes asked: that is the point of the series (the Fleet overview dashboard draws the grid from them).
- **`mail.prom`** -- the mail feature, on the node that holds the mail vip, after every `hearth mail usage` (the timer,
  every ten minutes; `mail.md` "Quotas"): `hearth_mail_quota_bytes{account}` (the limit that holds, 0 = unlimited),
  `hearth_mail_quota_used_bytes{account}` and `hearth_mail_quota_messages{account}` as Dovecot last reported them,
  `hearth_mail_quota_default_bytes` (`features.mail.quota`), `hearth_mail_usage_counted_seconds`. The label names the
  account on purpose: the point of the numbers is to say whose mailbox is full (the metrics page is for admins).
- **`db.prom`** -- the db feature, on every node that runs PostgreSQL, at every doctor run (the monitor's timer; `db.md`
  "Connections"): `hearth_db_max_connections` (the limit PostgreSQL runs with), `hearth_db_max_connections_configured`
  (`features.db.max_connections`; a difference is a restart waiting), `hearth_db_connections_used` (the client backends
  open) and `hearth_db_connections{role,client}` (by database role and the client's address; `local` is the socket).
  The `DatabaseConnectionsNearLimit` alert reads the first and third. A Patroni member writes its own copy's numbers.
- **`dns.prom`** -- the dns feature, on every dns node, after every zone sync (`hearth-dns-refresh.timer`, every minute)
  and every `hearth dns dedupe` (`dns.md`, "Several dns nodes writing one zone"): `hearth_dns_duplicate_records{zone}`,
  the rows of each zone that duplicate another (0 when clean). Every dns node of a pool reads the same database, so the
  alert `DNSDuplicateRecords` takes the max by zone.
- **`domains.prom`** -- the domains feature, on every node that has it, after each check run (`hearth-domains-check.timer`,
  every 5 minutes; `domains.md`): `hearth_domain_glue_ok{domain,state}` (both public resolvers send the domain to the
  realm's nameservers), `hearth_domain_registrar_ok{domain}`, `hearth_domain_expiry_days{domain}`,
  `hearth_domain_pending_seconds{domain}` and `hearth_domains_written_timestamp_seconds`. Every such node writes the same
  rows from the table, so the alerts `DomainDelegationWrong`, `DomainRegistrationNotInGoodStanding` and `DomainExpiresSoon`
  take the min or max by domain.
- **`badips.prom`** -- bad-ips itself, every `metrics_interval` seconds (30; `features.badips.metrics_interval`),
  when hearth's role file names the directory (`metrics_dir`): detections, reports pushed, drops by list and by
  port group, the ban list's size, the database connection, the feeds' age. The directory is `root:badips 0775`
  so the daemon can write there; hearth makes it so (and makes the directory if the node exporter's package
  has not yet).

### The firewall
With the firewall feature on, every enabled feature's `metrics` ports (from the manifests: one source, no list
in the firewall) plus the node exporter's 9100 are opened **to `fleet.metrics` alone**, as restricted rules
(`ip saddr { <node>/32 } tcp dport 9154 accept`), never to anyone. Nothing opens until `fleet.metrics` is set.
The exporters themselves listen on every address (the stock packages' default) -- the firewall is the gate,
and `hearth doctor` notes an exporter that answers anyone because the firewall feature is off. A node whose
`trusted_nets` cover the fleet plane already lets every fleet node in; that is the admin's choice there.

### The doctor
Each feature's `check` reports its exporter not answering `/metrics` on this machine as a **problem**, only
while metrics are wanted; `fleet.metrics` unset is a **note** (the exporters answer nobody yet); the firewall
feature off with `fleet.metrics` set is a note per port. `hearth status` shows the exporter units in the
feature's row like any unit of its own.

## Checking by hand
From the metrics node (every other address is refused):
```
curl -s http://<node>:9154/metrics | grep ^postfix_up
curl -s http://<node>:9166/metrics | grep ^dovecot_auth
curl -s http://<node>:9187/metrics | grep ^pg_up
curl -s http://<node>:9113/metrics | grep ^nginx_up
curl -s http://<node>:8081/metrics | grep ^pdns_auth_uptime
curl -s http://<node>:11334/metrics | grep ^rspamd_scanned
curl -s http://<node>/_hearth/metrics/login/ | grep ^hearth_build_info
cat /var/lib/prometheus/node-exporter/hearth.prom          # on the node
```
On the node, `hearth doctor` probes every exporter; `hearth firewall status` lists the ports and whom they are
open to; `hearth web render landing` shows the daemons' locations.

## Files hearth writes for this
- `/etc/systemd/system/<exporter>.service.d/hearth-metrics.conf` -- a drop-in on a stock exporter's unit (the
  nginx exporter's `stub_status` address; the postgres exporter's environment file; the postfix exporter's log file). Removed when metrics
  are not wanted; `hearth forget <feature>` removes it too.
- `/etc/nginx/conf.d/hearth-stub-status.conf` -- nginx's `stub_status` on `127.0.0.1:8099` (web and edge write
  the same text).
- `/etc/hearth/metrics/postgres-exporter.env` -- `DATA_SOURCE_NAME` for the postgres exporter (no secret in it).
- Lines in files hearth already writes: Dovecot's `conf.d/90-hearth.conf` (the stats listener, the metric
  blocks), pdns's `pdns.d/hearth.conf` (`webserver=yes` ...), rspamd's `local.d/worker-controller.inc`
  (`bind_socket`, `secure_ip`), bad-ips's `94-role.conf` (`metrics_dir`, `metrics_interval`).
