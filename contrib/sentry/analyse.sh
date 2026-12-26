#!/bin/bash
# analyse.sh -- the Hearth sentry's analyst: one `claude -p` over a run directory, fenced three ways, its report
# written beside the data and copied into the tracker. README.md "The analyst".
#
#   analyse.sh <run_dir> <mode> <suite,...> [--model <m>] [--max-budget-usd <n>] [--max-turns <n>] [--alert <name>] [--dry-run]
#
#   run_dir   <sentry_dir>/runs/<date>  (holds <suite>/diff.md, summary.json, ... for every suite collected)
#   mode      nightly | weekly | wake | baseline
#
# The analyst may Read, Glob and Grep inside the run directory and nothing else: --restricted (no Bash, no WebFetch,
# the file tools confined to the cwd, the user/project settings ignored), --tools "Read,Glob,Grep", and the settings
# passed with --settings: a permissions.deny of every other tool plus a PreToolUse hook (guard-hook.sh) that refuses
# whatever is not Read/Glob/Grep. Secrets live outside the run directory (sentry-secrets/), so there is nothing to
# find. Exit 0 clean / 1 findings / 2 urgent / 3 the analysis itself failed.
set -euo pipefail
HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
CONFIG=${SENTRY_CONFIG:-$HOME/claude/hearth/sentry/suites.yml}
log() { printf '%s analyse: %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() { log "$*"; exit 3; }
cfg() { perl -I"$HERE/lib" -MSentry::Suites -e 'my $c = Sentry::Suites::load($ARGV[0]); my $v = $c; $v = ref $v eq "HASH" ? $v->{$_} : undef for split /\./, $ARGV[1]; print ref $v eq "ARRAY" ? join(" ", @$v) : $v // ""' "$CONFIG" "$1"; }

[ $# -ge 3 ] || { echo "usage: analyse.sh <run_dir> <mode> <suite,...> [--model <m>] [--max-budget-usd <n>] [--max-turns <n>] [--alert <name>] [--dry-run]" >&2; exit 3; }
RUN_DIR=$1; MODE=$2; SUITES=$3; shift 3
MODEL=''; BUDGET=''; TURNS=''; ALERT=''; DRY=0
while [ $# -gt 0 ]; do
    case $1 in
        --model) MODEL=$2; shift 2 ;;
        --max-budget-usd) BUDGET=$2; shift 2 ;;
        --max-turns) TURNS=$2; shift 2 ;;
        --alert) ALERT=$2; shift 2 ;;
        --dry-run) DRY=1; shift ;;
        *) die "unknown option $1" ;;
    esac
done
case $MODE in nightly|weekly|wake|baseline) ;; *) die "mode must be nightly, weekly, wake or baseline (got '$MODE')" ;; esac
[[ $SUITES =~ ^[A-Za-z0-9.,-]+$ ]] || die "suites must be names separated by commas"
[ -z "$ALERT" ] || [[ $ALERT =~ ^[A-Za-z][A-Za-z0-9_]*$ ]] || die "an alert name is letters and digits"

SENTRY_DIR=$(cfg sentry_dir); [ -n "$SENTRY_DIR" ] || die "no sentry_dir in $CONFIG"
TRACKER_DIR=$(cfg tracker_security_dir)
MODEL=${MODEL:-$(cfg "models.$MODE")}; BUDGET=${BUDGET:-$(cfg "budgets.$MODE")}; TURNS=${TURNS:-$(cfg "max_turns.$MODE")}
[[ $MODEL =~ ^[a-z0-9][a-z0-9.-]*$ ]] || die "model '$MODEL'?"
[[ $BUDGET =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "budget '$BUDGET'?"
[[ $TURNS =~ ^[0-9]+$ ]] || die "turns '$TURNS'?"

# the run directory: under <sentry_dir>/runs/, a real directory, no symlink in its path or inside it
RUNS=$(realpath -e "$SENTRY_DIR/runs") || die "no runs directory under $SENTRY_DIR"
[ -d "$RUN_DIR" ] || die "run directory $RUN_DIR does not exist"
REAL=$(realpath -e "$RUN_DIR"); NORM=$(realpath -s -m "$RUN_DIR")
[ "$REAL" = "$NORM" ] || die "run directory $RUN_DIR goes through a symlink ($REAL)"
case $REAL in "$RUNS"/*) ;; *) die "run directory $REAL is not under $RUNS" ;; esac
[ -z "$(find "$REAL" -type l -print -quit)" ] || die "a symlink inside $REAL: refusing"
DATE=$(basename "$REAL"); [[ $DATE =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || die "the run directory is not runs/<date>"
IFS=',' read -r -a SUITE_LIST <<< "$SUITES"
for s in "${SUITE_LIST[@]}"; do [ -f "$REAL/$s/diff.md" ] || die "no $s/diff.md in $REAL (collect first)"; done

# the settings with the hook's real path; kept beside the state, outside the run directory
SETTINGS="$SENTRY_DIR/claude-settings.generated.json"
sed "s|__SENTRY_DIR__|$HERE|g" "$HERE/claude-settings.json" > "$SETTINGS.tmp" && mv "$SETTINGS.tmp" "$SETTINGS"
jq -e . "$SETTINGS" >/dev/null || die "the generated settings are not JSON"
[ -x "$HERE/guard-hook.sh" ] || die "$HERE/guard-hook.sh is not executable"

STARTS=''; for s in "${SUITE_LIST[@]}"; do STARTS="$STARTS $s/diff.md and $s/summary.json,"; done
MODE_TEXT=$MODE; [ "$MODE" = wake ] && MODE_TEXT="wake($ALERT)"
PROMPT="Review this collection (suites: ${SUITES//,/, }). Start with${STARTS%,}; then suite.json for the roster and what is expected. Mode: $MODE_TEXT."
CMD=(claude -p --model "$MODEL" --permission-mode dontAsk --permission-prompts none --restricted
     --settings "$SETTINGS" --tools "Read,Glob,Grep" --strict-mcp-config
     --append-system-prompt-file "$HERE/BRIEF.md" --max-turns "$TURNS" --max-budget-usd "$BUDGET"
     --output-format json "$PROMPT")
if [ "$DRY" = 1 ]; then
    echo "cwd: $REAL"
    printf 'command:'; printf ' %q' "${CMD[@]}"; echo
    echo "report: $REAL/report.md; tracker copy: $TRACKER_DIR/$DATE$([ "$MODE" = wake ] && echo "-wake-$ALERT" || true).md"
    exit 0
fi
[ -n "${CLAUDE_CODE_OAUTH_TOKEN:-}${ANTHROPIC_API_KEY:-}" ] || die "no CLAUDE_CODE_OAUTH_TOKEN in the environment (sentry-secrets/env)"
command -v claude >/dev/null || die "claude is not installed here"
command -v jq >/dev/null || die "jq is not installed here"

log "mode $MODE, model $MODEL, budget $BUDGET USD, $TURNS turns, suites $SUITES, cwd $REAL"
OUT="$REAL/analysis.json"
set +e
( cd "$REAL" && timeout --kill-after=30 40m "${CMD[@]}" ) > "$OUT" 2> "$REAL/analysis.stderr"
RC=$?
set -e
chmod 0600 "$OUT" "$REAL/analysis.stderr"
if ! jq -e . "$OUT" >/dev/null 2>&1; then
    log "claude exited $RC without JSON (see $REAL/analysis.stderr)"
    RESULT="(the analysis produced no result: claude exited $RC; $(head -c 300 "$REAL/analysis.stderr" | tr '\n' ' '))"; COST=0; NTURNS=0; IS_ERROR=true
else
    RESULT=$(jq -r '.result // ""' "$OUT"); COST=$(jq -r '.total_cost_usd // 0' "$OUT"); NTURNS=$(jq -r '.num_turns // 0' "$OUT"); IS_ERROR=$(jq -r '.is_error // false' "$OUT")
fi
VERDICT=$(printf '%s\n' "$RESULT" | grep -E '^VERDICT:' | tail -1 | sed -E 's/^VERDICT:[[:space:]]*//')
if [ "$IS_ERROR" = true ]; then VERDICT="error: $(printf '%s' "$RESULT" | head -c 200 | tr '\n' ' ')"
elif [ -z "$VERDICT" ]; then VERDICT="urgent: no verdict (the report has no VERDICT line)"
fi
# nothing that looks like a secret leaves the run directory
if printf '%s\n' "$RESULT" | grep -Eq 'BEGIN .*PRIVATE KEY|password=|token='; then
    log "the report matched the secret pattern: redacted"
    printf '%s\n' "$RESULT" > "$REAL/report.unredacted.md"; chmod 0600 "$REAL/report.unredacted.md"
    RESULT="redacted: the report matched the secret pattern (BEGIN PRIVATE KEY / password= / token=); see $REAL/report.unredacted.md"
    VERDICT="urgent: $VERDICT (report redacted)"
fi
REPORT="$REAL/report.md"
{
    echo "# Hearth sentry -- $DATE -- $MODE_TEXT -- ${SUITES//,/, }"
    echo
    echo "model $MODEL, cost $COST USD, $NTURNS turns, run $REAL"
    echo
    printf '%s\n' "$RESULT"
    echo
    echo "VERDICT: $VERDICT"
} > "$REPORT"
chmod 0600 "$REPORT"
if [ -n "$TRACKER_DIR" ]; then
    mkdir -p "$TRACKER_DIR"; chmod 0700 "$TRACKER_DIR"
    COPY="$TRACKER_DIR/$DATE"; [ "$MODE" = wake ] && COPY="$COPY-wake-$ALERT"; [ "$MODE" = baseline ] && COPY="$COPY-baseline"
    n=''; while [ -e "$COPY$n.md" ]; do n=$(( ${n:-1} + 1 )); done
    cp "$REPORT" "$COPY$n.md"; chmod 0600 "$COPY$n.md"
    log "copied to $COPY$n.md"
fi
STATE="$SENTRY_DIR/state.json"
[ -s "$STATE" ] || echo '[]' > "$STATE"
jq --arg at "$(date -Is)" --arg date "$DATE" --arg mode "$MODE_TEXT" --arg suites "$SUITES" --arg model "$MODEL" --argjson cost "${COST:-0}" --argjson turns "${NTURNS:-0}" --arg verdict "$VERDICT" --arg report "$REPORT" \
   '. + [{at: $at, date: $date, mode: $mode, suites: $suites, model: $model, cost_usd: $cost, turns: $turns, verdict: $verdict, report: $report}]' "$STATE" > "$STATE.tmp" && mv "$STATE.tmp" "$STATE"
chmod 0600 "$STATE"
echo "VERDICT: $VERDICT"
echo "cost $COST USD, $NTURNS turns, report $REPORT"
case $VERDICT in clean*) exit 0 ;; findings*) exit 1 ;; urgent*) exit 2 ;; *) exit 3 ;; esac
