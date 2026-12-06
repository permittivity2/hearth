# Hearth

Self-hosted **email · DNS · drive · calendar · notes · SSO** and more — a full home-server suite that installs
as **one package** and turns features on per machine from config. Everything is off until you enable it.

> ⚠️ Early scaffold — under active development, not ready to run yet.

## Install (once published)

```sh
sudo install -d /etc/apt/keyrings
curl -fsSL https://projects.silverliningsllc.com/apt/silverlinings-archive-keyring.asc \
  | sudo tee /etc/apt/keyrings/silverlinings.asc >/dev/null
echo 'deb [signed-by=/etc/apt/keyrings/silverlinings.asc] https://projects.silverliningsllc.com/apt unstable main' \
  | sudo tee /etc/apt/sources.list.d/hearth.list
sudo apt update && sudo apt install hearthd
```

Then enable what you want on that machine:

```sh
hearth enable dovecot      # installs + configures + starts the feature
hearth status              # what's enabled here, and its health
hearth disable dovecot
```

## What it is
- **One package (`hearthd`), one version** for the whole suite.
- **Config-gated:** `/etc/hearth/hearth.conf` + `/etc/hearth/config.d/`; everything off by default.
- **Generic:** set `base_domain` and it's yours — no hardcoded brand or domain.
- **Lean:** the install is small; a feature installs its dependencies only when you `enable` it.

See **[DESIGN.md](DESIGN.md)** for the architecture.

## Status
Pre-release scaffold. License: TBD. Packages: https://projects.silverliningsllc.com/apt/
