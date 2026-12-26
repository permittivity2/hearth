# The Hearth sentry

A standing security review of a Hearth fleet, run from the operator's workstation: every night a collector gathers
facts from inside the fleet and probes it from the outside, diffs them against the night before, and -- when
something changed, every Sunday in full, or when a security-class alert fires -- hands the run to a Claude analyst
that can read the collection and nothing else. The verdict is mailed to the operator from a dedicated account.

Nothing here is packaged: `contrib/sentry/` is versioned with Hearth and run from a checkout. It needs Hearth's
in-fleet half, `hearth security facts --json` on every node and `hearth fleet security --json` on a master
(`docs/security.md`); until a suite has them the collector falls back to `--transport ssh-each` (each node asked
directly) or `--fake-facts <dir>` (fixtures).

## The shape

```
every node ── hearth security facts --json ── GET /security on the fleet listener
master ── sudo hearth --json fleet security ── all nodes
workstation  collect.pl ── + fleet doctor/overview/nodes, metrics alerts + PromQL, account audit + list, badips, dns zones
                        ── ssh offsite: nmap, openssl s_client, curl -I, dig (AXFR, DNSKEY, NS/MX/TXT/CAA/SPF/DMARC/DKIM, DNSBL)
                        ── ssh jumper: the port-25 dialogue (EHLO, MAIL, RCPT to an outside address, QUIT), nc on 465/110/995
             -> <sentry_dir>/runs/<date>/<suite>/*.json, diff.md against latest/<suite>/
analyse.sh ── claude -p, Read/Glob/Grep only, cwd = runs/<date>, BRIEF.md, budget caps ── report.md -> tracker/security/<date>.md
run.sh ── hearth-cli mail send as the dedicated account ── "[sentry] <date> <verdict>" to the operator
```

Two halves, so the analyst can never change anything: the collector is deterministic Perl with a constant command
table; the analyst only reads what the collector wrote.

## The safety boundary

| actor | may | may not | enforced by |
|---|---|---|---|
| `hearth security facts` (root on a node) | the fixed command list; modes, hashes, fingerprints, counts | emit any file content; `hearth export`; `secrets/*` bodies; certificate bundles | code + its tests' no-secret assertions; `GET /security` is a fixed argv |
| `collect.pl` (the operator's ssh key) | the fixed read verbs on the nodes named in `suites.yml`; the offsite/jumper probes | any write verb, apply, export, interactive ssh | a constant command table (`Sentry::Collect::%VERB`, `@PROM`); `ssh -n -o BatchMode=yes`; every host and address validated by `Sentry::Suites`; nothing a node answered is ever interpolated into a command |
| the outside-in scripts (offsite, jumper) | `nmap -Pn -T3` on a short list and the top 100, TLS handshakes, HEAD requests, DNS questions, a port-25 dialogue that stops at RCPT | UDP scans, nmap scripts, version probes, DATA, anything written | the generated scripts hold only configured values; `t/03` asserts it |
| the analyst (`claude -p`) | Read, Glob, Grep inside `runs/<date>/` | Bash, Write, Edit, WebFetch, WebSearch, MCP, agents, skills, ssh, anything outside the run directory | `--restricted` (no Bash/WebFetch, file tools confined to the cwd, user/project settings ignored) + `--tools "Read,Glob,Grep"` + `--settings claude-settings.json` (a deny list and a PreToolUse hook, `guard-hook.sh`, that exits 2 for any other tool) + `--strict-mcp-config`; `analyse.sh` asserts the run directory is under `runs/` with no symlinks; secrets live outside it |
| the mailer | `mail send` as the dedicated account | read that mailbox; admin abilities; sign in as the operator | a scope-`write` personal token in `sentry-secrets/hearth-cli/tokens/`, 0600 |
| reports | fingerprints, hashes, modes, counts, `path:line` | secrets | construction + the brief's redaction rule + `analyse.sh`'s grep (`BEGIN .*PRIVATE KEY`, `password=`, `token=`): a hit replaces the report with "redacted" and forces `urgent` |

## Files

```
contrib/sentry/
  collect.pl              one collection of one suite -> runs/<date>/<suite>/, the diff, latest/ rotated
  diff.pl                 the diff between two collections by hand
  lib/Sentry/Suites.pm    suites.yml: defaults, validation of every host, address, name and port
  lib/Sentry/Collect.pm   the command table, ssh, the fleet answer normalised, prom, suite.json, summary.json
  lib/Sentry/Outside.pm   the offsite/jumper scripts and their parsers (nmap XML, s_client, headers, dig, DNSBL, the relay dialogue)
  lib/Sentry/Diff.pm      the keyed sets, the allowlist, diff.md
  analyse.sh              the analyst: claude -p over runs/<date>, fenced; report.md, the tracker copy, state.json
  run.sh                  nightly | weekly | tick | wake <alert> | collect-only; the mail
  status.sh               where things stand: last runs, verdicts, spend, timers
  install.sh              enable the user timers (refuses while the secrets are missing or not 0600)
  guard-hook.sh           the PreToolUse hook: Read/Glob/Grep or exit 2
  claude-settings.json    the analyst's deny list + the hook (passed with --settings; __SENTRY_DIR__ filled in by analyse.sh)
  BRIEF.md                the analyst's brief (appended to the system prompt)
  suites.example.yml      the configuration, with example values
  systemd/                hearth-sentry-nightly.{service,timer} (05:00), hearth-sentry-tick.{service,timer} (hourly)
  t/                      prove -l contrib/sentry/t
```

Outside the repository (nothing in it is secret, nothing here is):

```
~/claude/hearth/sentry/            0700   suites.yml, allowlist.yml, runs/<date>/<suite>/, latest/<suite>/, state.json
~/claude/hearth/sentry-secrets/    0700   env (CLAUDE_CODE_OAUTH_TOKEN=...), hearth-cli/ (the dedicated account's profile and token)
~/claude/hearth/tracker/security/  0700   a copy of every report, <date>.md
```

## Configuration: `suites.yml`

Copy `suites.example.yml` to `<sentry_dir>/suites.yml` (0600). Top level: `sentry_dir`, `secrets_dir`,
`tracker_security_dir`, `mail_to`, `mail_from_profile` (the hearth-cli profile, a base domain), `offsite` and
`jumper` (ssh aliases), `analyst.enabled`, `budgets`/`models`/`max_turns` per mode (nightly, weekly, wake,
baseline), `wake_alerts`, `wake_cooldown_hours`, `urgent_dedupe_hours`, `dnsbl`. Per suite: `enabled`,
`base_domain`, `transport` (`fleet` with a `master`, or `ssh-each` with `nodes`), `metrics_node`, `identity_node`,
`dns_node`, `badips_node` (ssh targets as ssh takes them), `edges` (the public IPv4 addresses the probes may touch),
`expected_public_tcp`, `expected_public_udp`, `filtered_expected`, `extra_probe_ports`, `sites` (labels under the
base domain or full names), `probe_apex`, `zones` (named here, never taken from a collection), `dkim_selectors`,
`nodes_expected`. Every value is validated on load; a host with a shell character, a site with punctuation or a
port that is not one refuses the whole file.

## The daily flow

- **05:00** `hearth-sentry-nightly.timer` -> `run.sh nightly`: `collect.pl` for every enabled suite (production
  and the test estate take about 10-20 minutes together, most of it nmap). Then: a first collection -> the
  **baseline** analysis (an inventory, model opus); Sunday -> the **weekly** analysis (opus, cap 12 USD); any suite
  with a non-empty diff or a collection error -> the **nightly** analysis (sonnet, cap 2 USD); otherwise one log
  line, "clean", and no mail. The mail: `[sentry] <date> <verdict>` with the verdict, the counts, the report path,
  the cost and the report's first page.
- **Hourly** `hearth-sentry-tick.timer` -> `run.sh tick`: `hearth metrics alerts --json` on every metrics node; an
  alert from `wake_alerts` firing while the last analysis is older than `wake_cooldown_hours` -> `run.sh wake
  <alert>`: a collection and the **wake** analysis (sonnet, cap 4 USD), mailed at once; the same urgent findings
  are not mailed twice within `urgent_dedupe_hours`.
- **`analyst.enabled: false`** (the default until the token exists): `run.sh` collects and diffs, then mails each
  suite's `diff.md` itself (`[sentry] <date> <suite>: <n> changes`), nothing when every diff is empty, and a short
  "all quiet" line on Sundays so weekday silence stays informative.
- Weekdays with nothing to say produce no mail. The Sunday mail always arrives.

## The first run: the baseline

The first collection of a suite has nothing to compare against: `diff.md` lists the whole inventory as "added"
and the analyst (if on) writes an inventory-style report in `baseline` mode. Read it and accept the expected items
into `allowlist.yml` -- the operator's key on every node, the operator in `sudo`, the masters' key labels, the
sites' certificates -- so the second night's diff is empty:

```yaml
- match: { suite: production, node_glob: "*", section: keys, key: "gardner SHA256:*" }
  why: the operator's key on every node
  added: 2026-12-26
  by: gardner
```

`match` takes `suite` (or `*`), `node_glob`, `section` (or `*`) and `key` (globs). Matching items appear in the
diff's **Known** group with their `why` -- shown every time they change, never hidden, never counted as a change.
Tune `expected_public_tcp`/`extra_probe_ports` until two consecutive quiet nights diff empty.

## Running things by hand

```
contrib/sentry/collect.pl --suite example.com                    # one suite now (the real suites.yml names them)
contrib/sentry/collect.pl --suite sandbox --transport ssh-each --no-outside
contrib/sentry/collect.pl --suite sandbox --fake-facts contrib/sentry/t/fixtures/facts-a --no-outside
contrib/sentry/diff.pl --suite production --before 2026-12-26 --after 2026-12-27
contrib/sentry/analyse.sh ~/claude/hearth/sentry/runs/2026-12-27 nightly example.com,sandbox --dry-run
contrib/sentry/run.sh collect-only
contrib/sentry/status.sh
journalctl --user -u 'hearth-sentry-*' -f
```

`collect.pl` exits 0 when the diff is empty, 1 on changes, 2 on collection errors. Every run directory holds
`fleet-security.json`, `nodes/<host>.json`, `fleet-doctor.json`, `fleet-overview.json`, `fleet-nodes.json`,
`alerts.json`, `prom.json`, `audit.json`, `accounts.json`, `badips.json`, `badips.txt`, `zones.json`,
`outside.json`, `suite.json`, `summary.json`, `errors.json`, `diff.json`, `diff.md`, and after an analysis
`analysis.json`, `report.md`.

## The shape the diff reads

Every `nodes/<host>.json` is the document `hearth security facts --json` writes (`docs/security.md`): a frame
(`hearthd`, `hostname`, `node`, `at`, `missing[]`) around eight `sections` -- `os`, `packages`, `users`, `persistence`,
`network`, `files`, `access`, `app`. `Sentry::Diff::_facts_sets` reduces them to keyed sets: `users` (with_shell: name ->
uid, shell), `uid0`, `password_empty`, `keys` (user + fingerprint), `sudoers` (path -> hash, mode, owner), `sudo_members`
(group:user), `sshd` (the effective settings), `units` (foreign unit files and transient units), `timers` (active),
`cron` (files -> hash + package/FOREIGN, user crontabs), `rc_local`, `ld_so_preload`, `profile_d`, `at_jobs`,
`kernel_modules`, `listeners` (proto:address:port:process -> expected/UNEXPECTED), `outbound` (peer:port -> process;
additions only), `nft` (ruleset hash, foreign tables, drift), `network_files` (hosts/resolv hashes, nameservers),
`routes`, `packages` (the set hash; not-fully-installed), `held`, `foreign_packages`, `verify` (dpkg -V), `setuid`
(path -> mode, package/UNOWNED), `world_writable`, `hearth_modes` (`/etc/hearth` entries, loose secrets),
`temp_executables`, `etc_changed`, `fleet_askers` (who asked the listener), `fleet_refused`, `ssh_accepted` (user, source,
method, key), `admins`, `oauth_clients`, `role_counts`, `token_counts`, `badips`, `zones`, `os`. Suite-level: `alerts`,
`accounts`, `admins`, `prom` (rows of the queries marked `diff`), `zones`, `badips`, and from `outside.json`:
`outside_ports`, `top100`, `dns_service`, `recursion`, `axfr`, `dns_records`, `tls`, `tls11`, `cert_expiry`, `headers`,
`http_redirect`, `dnsbl`, `relay`, `mail_ports`. `t/fixtures/facts-*/` are documents of that shape.

## Install

1. `claude setup-token` once; put `CLAUDE_CODE_OAUTH_TOKEN=...` into `<secrets_dir>/env` (0600). A user service at
   05:00 has no desktop session or keyring, so the token travels by `EnvironmentFile`.
2. The dedicated account (a plain user of the suite, e.g. `security-review@<base_domain>`):
   `HEARTH_CLI_CONFIG=<secrets_dir>/hearth-cli hearth-cli login`, then `hearth-cli tokens create --name sentry
   --scope write --expires-days 3650`, the personal token into `tokens/<base_domain>.json` (0600), the sign-in
   session ended. Scope `write` cannot reach admin abilities; the sentry never reads that mailbox.
3. `suites.yml` and an empty `allowlist.yml` (`---` then `[]`) in `<sentry_dir>` (0700).
4. `contrib/sentry/install.sh --check`, then `contrib/sentry/install.sh`: links the units into
   `~/.config/systemd/user/`, `daemon-reload`, `enable --now` both timers. Lingering must be on
   (`loginctl enable-linger`). The script refuses while a secret file is missing or not 0600.
5. The first night is the baseline; accept the expected items into the allowlist; flip `analyst.enabled: true`.

## Costs and runtime

Sonnet on diffs (cap 2 USD a night), opus weekly (cap 12), wake (cap 4): typically 40-60 USD a month, at worst
about 120; `status.sh` shows the spend this month from `state.json`. A collection: the in-fleet verbs take a few
seconds each; `fleet security` on a cold fleet of 33 nodes about 2.5 minutes; the outside-in set is dominated by
nmap's filtered ports (a few minutes per edge at `-T3`); a whole night for two suites stays under the unit's
45-minute timeout. `nmap -T3` on a short list is gentle, but an edge's bad-ips may still notice the probing box:
after the first run check `sudo hearth badips why <offsite address>` on the block node, and exempt the box if it
was banned (`hearth badips exempt add`).
