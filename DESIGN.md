# Hearth — design

A greenfield rewrite of a 47-package self-hosted suite into **one** config-gated package.

## Principles
- **One package (`hearthd`), one version.** All code ships everywhere; what *runs* is config, not what's installed.
- **Config is the source of truth.** `/etc/hearth/hearth.conf` ends with `include /etc/hearth/config.d/`
  (drop-ins override). Everything off by default. No debconf.
- **CLI is the interface:** `hearth enable|disable|start|stop|status <feature>`.
- **systemd:** a `hearth.target` + a `hearth-apply` step (NOT a oneshot wrapper); disabled features are
  masked/stopped; a `hearth status` CLI gives the human view.
- **Lean install + install-on-enable** for heavy stock daemons (keeps small nodes small).
- **Generic / product-grade:** `base_domain` (default `example.com`) drives every name/URL/cert/template; a CI
  check forbids hardcoded brands/domains.
- **Design for deletability:** uniform `account_id` + `ON DELETE CASCADE` (or an owned-objects manifest) so
  `hearth account deprovision <email>` is a clean cascade; enforced in CI.
- **Certify, don't pin, underlying daemons:** run on any version, let security updates flow, warn when a
  running version is outside the tested-certified set.

## Migration (coexist with the current fleet)
Strangler, not a flag-day: new nodes run Hearth alongside the old fleet, services move one at a time (shared
Patroni DB; per-service VIP/DNS cutover). Identity (`api` schema) is shared in place via a shared JWT signing
key + shared revocation store. See the design tracker for the full plan, schema classification, and gotchas.
