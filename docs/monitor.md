# monitor -- doctor on a timer, a mail when something changes

`hearth enable monitor` runs **`hearth doctor` every 15 minutes** (`hearth-monitor.timer`: the first run
5 minutes after the timer starts, then every `interval`) and
sends **one mail when the set of problems changes**: something broke, something more broke, or
everything recovered ("all clear"). No change, no mail -- and the first run after enabling only records
what it sees. Every run is a line in the journal (`hearth logs monitor`) and the current picture is in
`/var/lib/hearth/monitor.yml`.

The monitor watches itself too: `hearth doctor` reports a problem when the last check is older than twice the
interval, or when the timer is active but has no next run (a timer in that state never fires again; `hearth
apply` restarts it). How that can happen: the first check comes from `OnActiveSec=5min` in the unit, every
later one from `OnUnitActiveSec`, and the interval drop-in has to restate the first trigger, because in a
systemd unit an empty `OnUnitActiveSec=` clears every trigger, not just that one. hearthd 0.28 got that
wrong: after a reboot its monitor never ran again, and two test nodes sat a day with a silent monitor.

```yaml
features:
  monitor:
    enabled: true
    mail_to: you@example.com        # default hostmaster@<base_domain>
    mail_from: hearth@example.com   # default hearth@<base_domain>
    interval: 15min                 # a systemd time span: 5min, 1h, 300s
    fleet: true                     # watch every node in fleet.nodes (default true when it is set)
```

## What it watches
- **This node** (default): everything `hearth doctor` checks -- hearth.target, the last apply, every
  enabled feature's units and module checks (mail queue, backup age, certificate expiry, ...), RAM
  against the declared footprints, disk.
- **The fleet**, when `fleet.nodes` is set in the config: `hearth fleet doctor` asks every node over ssh
  (this one included) and an unreachable node is a problem too. The timer runs as root, so root needs a
  way in: `sudo hearth fleet key` makes `/etc/hearth/fleet/id_ed25519` and prints the public half to put
  in `fleet.user`'s `~/.ssh/authorized_keys` on every node (a user with passwordless sudo). Run the
  monitor on one node per fleet (two would mail twice).

## How the mail goes out
Through the suite's mailer: SMTP to the local Postfix when the mail feature is enabled here, else to the
mail host (`mail.<base_domain>:25`, or what `features.login.smtp` names -- an edge or any node without mail
sets that to the mail node's fleet address). Never `sendmail(1)`: on a node without the mail feature it would
queue into a stopped Postfix. When the mail server cannot be reached the alert still goes to the journal and
`hearth monitor status` says so. `hearth monitor test` sends a test mail. The envelope sender is
`mail_from`; the Subject is `[hearth] N problems on <host>` (or `across N nodes`) and `[hearth] all clear`.

## Verbs
```
hearth monitor run              check now and mail if the problems changed (what the timer runs)
hearth monitor status [--json]  the last check, the open problems and since when, the last alert
hearth monitor test             send a test mail to mail_to
```
`hearth status` shows the same in one line (`2 problems since 2026-12-07 03:10 (checked 3 min ago)`).

## Metrics it exposes
After every check the monitor also writes **`hearth.prom`** into node_exporter's textfile directory
(`/var/lib/prometheus/node-exporter/`, when it exists -- the metrics feature's node exporter brings it), whole and
renamed into place: `hearth_doctor_problems`, `hearth_doctor_last_run_seconds`, `hearth_backup_age_seconds` (since
the last good backup), `hearth_cert_days_left{name="node"}`, `hearth_version_info{version}`,
`hearth_feature_enabled{feature}`. The metrics server's rules read these (`docs/metrics-exposed.md`).
