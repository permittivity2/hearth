#!/bin/bash
# status.sh -- where the Hearth sentry stands: the last collections per suite, the last analyses and their verdicts,
# the spend this month, the timers, the last journal lines.
set -euo pipefail
HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
CONFIG=${SENTRY_CONFIG:-$HOME/claude/hearth/sentry/suites.yml}
cfg() { perl -I"$HERE/lib" -MSentry::Suites -e 'my $c = Sentry::Suites::load($ARGV[0]); my $v = $c; $v = ref $v eq "HASH" ? $v->{$_} : undef for split /\./, $ARGV[1]; print ref $v eq "ARRAY" ? join(" ", @$v) : $v // ""' "$CONFIG" "$1"; }
SENTRY_DIR=$(cfg sentry_dir)
STATE="$SENTRY_DIR/state.json"
echo "Hearth sentry -- $(date '+%F %H:%M') -- config $CONFIG"
echo "analyst: $([ "$(cfg analyst.enabled)" = 1 ] && echo on || echo 'off (the diffs are mailed)'); mail to $(cfg mail_to) as $(cfg mail_from_profile)"
echo
echo "== last collection per suite"
for s in $(perl -I"$HERE/lib" -MSentry::Suites -e 'print join " ", sort keys %{ Sentry::Suites::load($ARGV[0])->{suites} }' "$CONFIG"); do
    en=$(perl -I"$HERE/lib" -MSentry::Suites -e 'print Sentry::Suites::load($ARGV[0])->{suites}{$ARGV[1]}{enabled} // ""' "$CONFIG" "$s")   # the name holds dots: not through cfg
    last=$(ls -d "$SENTRY_DIR"/runs/*/"$s" 2>/dev/null | sort | tail -1 || true)
    if [ -z "$last" ]; then printf '  %-16s %s\n' "$s" "$([ "$en" = 1 ] && echo 'never collected' || echo 'disabled, never collected')"; continue; fi
    d=$(basename "$(dirname "$last")")
    if [ -f "$last/diff.json" ]; then
        line=$(jq -r 'if .baseline then "baseline" elif .empty then "no change" else "\(.counts.added) added, \(.counts.removed) removed, \(.counts.changed) changed" end + "; known \(.counts.known); errors \(.counts.errors)"' "$last/diff.json")
    else line='no diff.json'; fi
    sec=$(jq -r '.seconds // "?"' "$last/summary.json" 2>/dev/null || echo '?')
    printf '  %-16s %s  %s  (%s s)%s\n' "$s" "$d" "$line" "$sec" "$([ "$en" = 1 ] || echo '  [disabled]')"
done
echo
echo "== last analyses"
if [ -s "$STATE" ]; then
    jq -r '.[-6:] | reverse | .[] | "  \(.at[0:16])  \(.mode | .[0:16] | . + " " * (16 - length))  \(.model)  \(.cost_usd) USD  \(.turns) turns  \(.verdict | .[0:90])"' "$STATE"
    month=$(date +%Y-%m)
    echo "  spend this month: $(jq -r --arg m "$month" '[.[] | select(.at | startswith($m)) | .cost_usd] | add // 0' "$STATE") USD over $(jq -r --arg m "$month" '[.[] | select(.at | startswith($m))] | length' "$STATE") analyses"
else echo '  none yet'; fi
echo
echo "== timers"
systemctl --user list-timers --all 'hearth-sentry-*' 2>/dev/null | sed 's/^/  /' || echo '  (systemd --user not reachable)'
echo
echo "== last journal lines"
journalctl --user -u 'hearth-sentry-*' -n 12 --no-pager -o short 2>/dev/null | sed 's/^/  /' || echo '  (no journal)'
[ -d "$SENTRY_DIR/outbox" ] && [ -n "$(ls -A "$SENTRY_DIR/outbox" 2>/dev/null)" ] && { echo; echo "== mail that could not be sent waits in $SENTRY_DIR/outbox:"; ls -1 "$SENTRY_DIR/outbox" | sed 's/^/  /'; }
exit 0
