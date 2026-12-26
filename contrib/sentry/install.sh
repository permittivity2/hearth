#!/bin/bash
# install.sh -- enable the Hearth sentry's timers under systemd --user on this workstation (README.md "Install").
#
#   install.sh [--check]      --check: verify everything and enable nothing
#
# Refuses unless the secrets are in place and private: sentry-secrets/env (0600, holds CLAUDE_CODE_OAUTH_TOKEN) and
# the dedicated account's hearth-cli token file (0600); the state directories 0700; claude, jq, hearth-cli, ssh present.
# Then links the four units into ~/.config/systemd/user/, reloads, enables both timers and prints their state.
set -euo pipefail
HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
CONFIG=${SENTRY_CONFIG:-$HOME/claude/hearth/sentry/suites.yml}
CHECK=0; [ "${1:-}" = --check ] && CHECK=1
cfg() { perl -I"$HERE/lib" -MSentry::Suites -e 'my $c = Sentry::Suites::load($ARGV[0]); my $v = $c; $v = ref $v eq "HASH" ? $v->{$_} : undef for split /\./, $ARGV[1]; print ref $v eq "ARRAY" ? join(" ", @$v) : $v // ""' "$CONFIG" "$1"; }
fail=0
bad() { echo "  NOT OK  $*"; fail=1; }
ok()  { echo "  ok      $*"; }
mode_of() { stat -c %a "$1"; }

echo "Hearth sentry -- install check ($CONFIG)"
[ -f "$CONFIG" ] && ok "config $CONFIG" || bad "no config at $CONFIG (copy suites.example.yml)"
SENTRY_DIR=$(cfg sentry_dir); SECRETS=$(cfg secrets_dir); PROFILE=$(cfg mail_from_profile)
for d in "$SENTRY_DIR" "$SECRETS" "$SECRETS/hearth-cli"; do
    if [ ! -d "$d" ]; then bad "$d is not a directory"; elif [ "$(mode_of "$d")" != 700 ]; then bad "$d is mode $(mode_of "$d"), not 0700"; else ok "$d 0700"; fi
done
mkdir -p "$SENTRY_DIR/runs" "$SENTRY_DIR/latest"; chmod 0700 "$SENTRY_DIR/runs" "$SENTRY_DIR/latest"
[ -f "$SENTRY_DIR/allowlist.yml" ] && ok "allowlist.yml" || bad "$SENTRY_DIR/allowlist.yml missing (an empty list: printf -- '---\\n[]\\n')"
ENV="$SECRETS/env"
ANALYST_ON=$(cfg analyst.enabled)
if [ ! -f "$ENV" ]; then bad "$ENV missing (0600; holds CLAUDE_CODE_OAUTH_TOKEN=... from 'claude setup-token' once the analyst is on)"
elif [ "$(mode_of "$ENV")" != 600 ]; then bad "$ENV is mode $(mode_of "$ENV"), not 0600"
elif grep -qE '^CLAUDE_CODE_OAUTH_TOKEN=.+' "$ENV"; then ok "$ENV 0600 with a token"
elif [ "$ANALYST_ON" = 1 ] || [ "$ANALYST_ON" = true ]; then bad "$ENV has no CLAUDE_CODE_OAUTH_TOKEN= line and analyst.enabled is true"
else ok "$ENV 0600 without a token (the analyst is off: the diffs are mailed, no Claude run)"; fi
TOK="$SECRETS/hearth-cli/tokens/$PROFILE.json"
if [ ! -f "$TOK" ]; then bad "$TOK missing (HEARTH_CLI_CONFIG=$SECRETS/hearth-cli hearth-cli login as the dedicated account, then a personal write token)"
elif [ "$(mode_of "$TOK")" != 600 ]; then bad "$TOK is mode $(mode_of "$TOK"), not 0600"
else ok "$TOK 0600"; fi
for t in claude jq ssh hearth-cli perl systemctl; do command -v "$t" >/dev/null && ok "$t found" || bad "$t not installed"; done
perl -MYAML::XS -e1 2>/dev/null && ok "YAML::XS" || bad "perl YAML::XS (libyaml-libyaml-perl) missing"
[ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null)" = yes ] && ok "lingering on (timers run without a session)" || bad "lingering off: loginctl enable-linger $USER"
for u in hearth-sentry-nightly.service hearth-sentry-nightly.timer hearth-sentry-tick.service hearth-sentry-tick.timer; do [ -f "$HERE/systemd/$u" ] && ok "unit $u" || bad "unit $u missing"; done
"$HERE/collect.pl" --help >/dev/null 2>&1 && ok "collect.pl runs" || bad "collect.pl does not run"
if [ "$fail" = 1 ]; then echo "refusing: fix the lines marked NOT OK first"; exit 1; fi
[ "$CHECK" = 1 ] && { echo "check only: nothing enabled"; exit 0; }

UNITS="$HOME/.config/systemd/user"
mkdir -p "$UNITS"
for u in hearth-sentry-nightly.service hearth-sentry-nightly.timer hearth-sentry-tick.service hearth-sentry-tick.timer; do
    ln -sfn "$HERE/systemd/$u" "$UNITS/$u"
done
systemctl --user daemon-reload
systemctl --user enable --now hearth-sentry-nightly.timer hearth-sentry-tick.timer
echo
systemctl --user list-timers --all 'hearth-sentry-*' --no-pager
echo
echo "enabled. Logs: journalctl --user -u 'hearth-sentry-*' -f ; status: $HERE/status.sh ; a run by hand: $HERE/run.sh collect-only"
