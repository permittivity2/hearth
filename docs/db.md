# db -- PostgreSQL for the suite

`hearth enable db` installs PostgreSQL, gates its unit under `hearth.target`, and -- once the
cluster is online -- provisions what the suite needs: a `hearth` role with a random password
(stored in `/etc/hearth/secrets/db.password`, root-only), a `hearth` database, the
`schema_migrations` bookkeeping table, and every module's pending schema migrations. It then
writes the connection block every other module uses:

```yaml
# /etc/hearth/config.d/database.yml
database:
  host: 127.0.0.1
  port: 5432
  name: hearth
  user: hearth
  password_file: /etc/hearth/secrets/db.password
```

Point that block at a remote cluster or a pgbouncer by hand when the data lives elsewhere; the
local `db` feature then stays off.

## Managers

`features.db.manager` picks who owns postgres on this node:

- **systemd** (default): the distribution's `postgresql` package and `postgresql.service`; the
  cluster's instance unit (`postgresql@18-main.service`) is `PartOf` it, so stopping the one stops
  the other. Hearth provisions the role and database here.
- **patroni**: an HA node. Hearth gates `patroni.service`, keeps the stock `postgresql.service`
  **masked** (Patroni manages the postgres process itself), installs `patroni` on enable, and does
  **not** create roles -- set `database:` by hand for the cluster's VIP/pgbouncer.

```yaml
features:
  db:
    enabled: true
    manager: patroni
```

## Verbs

```
sudo hearth db status            clusters on this machine + a live connection probe (exit 1 if it fails)
sudo hearth db psql [args]       psql as the suite's role (password from the secret file, never on argv)
sudo hearth db psql --superuser  psql as postgres on the local cluster
sudo hearth db init              what enable does: role, database, config block, migrations (idempotent)
sudo hearth db migrate [module]  apply pending schema migrations
```

## Schema migrations

A module ships `/usr/share/hearth/schema/<module>/NNN_<slug>.sql` (001, 002, ...). Each file is
applied once, in order, in its own transaction, and recorded in `schema_migrations (module,
version, name, applied_at)`. Never edit an applied file -- add the next number. `hearth apply`
and `hearth db migrate` apply what is pending; a failure stops at the last good version and names
the file. Modules are applied with `identity` first, then the rest in name order: every other schema
may reference `identity.accounts` (the §K rule), so on a fresh database it has to be there already.

## Footprint

Declared 256 MB RAM / 300 MB disk. `hearth enable db` refuses on a machine that cannot fit the
enabled features' total (override with `--force`).

## Metrics it exposes
The **`postgres`** job on `:9187` (`docs/metrics-exposed.md`): `prometheus-postgres-exporter`, installed and gated
with the feature while metrics are wanted. It runs as the OS user `prometheus` and connects over the cluster's
socket, where `pg_hba`'s `local all all peer` admits an OS user as the role of the same name -- so hearth makes a
role `prometheus` with `pg_monitor` (read-only statistics) and there is no password anywhere; the connection
string is in `/etc/hearth/metrics/postgres-exporter.env`, read by a drop-in on the exporter's unit. Only on the
node that runs the cluster (manager `systemd`); on a Patroni node the doctor notes that the role is yours to make.
