#!/bin/bash
# run.sh -- the Hearth sentry's daily flow (README.md "The daily flow").
#
#   run.sh nightly               collect every enabled suite; Sunday -> the weekly analysis; a non-empty diff -> the nightly
#                                analysis; a first collection -> the baseline inventory; else log "clean".
#                                With analyst.enabled false the diff itself is mailed instead (nothing when empty; a short
#                                "all quiet" on Sundays).
#   run.sh weekly                the same, with the weekly analysis whatever the day
#   run.sh tick                  look at `metrics alerts` on every metrics node; a wake_alerts alert firing and the last
#                                analysis older than wake_cooldown_hours -> run.sh wake <alert>
#   run.sh wake <alert>          collect + analyse in wake mode, mail
#   run.sh collect-only          collect every enabled suite, print the diff lines, no analysis, no mail
#   options: --suite <name> (one suite only), --dry-run (say what would be mailed/analysed, do not)
#
# Mail goes out through hearth-cli as the dedicated account (sentry-secrets/hearth-cli, a write-scope token).
# One run at a time (a lock); logs to stdout/stderr (the journal under systemd --user).
set -euo pipefail
HERE=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
CONFIG=${SENTRY_CONFIG:-$HOME/claude/hearth/sentry/suites.yml}
log() { printf '%s sentry: %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() { log "$*"; exit 3; }
cfg() { perl -I"$HERE/lib" -MSentry::Suites -e 'my $c = Sentry::Suites::load($ARGV[0]); my $v = $c; $v = ref $v eq "HASH" ? $v->{$_} : undef for split /\./, $ARGV[1]; print ref $v eq "ARRAY" ? join(" ", @$v) : $v // ""' "$CONFIG" "$1"; }
scfg() { perl -I"$HERE/lib" -MSentry::Suites -e 'my $v = Sentry::Suites::load($ARGV[0])->{suites}{$ARGV[1]}{$ARGV[2]}; print ref $v eq "ARRAY" ? join(" ", @$v) : $v // ""' "$CONFIG" "$1" "$2"; }   # a suite name holds dots: never through cfg
enabled_suites() { perl -I"$HERE/lib" -MSentry::Suites -e 'print join " ", Sentry::Suites::enabled_suites(Sentry::Suites::load($ARGV[0]))' "$CONFIG"; }

MODE=${1:-}; shift || true
ALERT=''; ONLY=''; DRY=0
case $MODE in
    nightly|weekly|tick|collect-only) ;;
    wake) ALERT=${1:-}; [[ $ALERT =~ ^[A-Za-z][A-Za-z0-9_]*$ ]] || die "wake needs an alert name"; shift ;;
    *) echo "usage: run.sh nightly|weekly|tick|wake <alert>|collect-only [--suite <name>] [--dry-run]" >&2; exit 3 ;;
esac
while [ $# -gt 0 ]; do
    case $1 in
        --suite) ONLY=$2; shift 2 ;;
        --dry-run) DRY=1; shift ;;
        *) die "unknown option $1" ;;
    esac
done

SENTRY_DIR=$(cfg sentry_dir); [ -d "$SENTRY_DIR" ] || die "no sentry_dir $SENTRY_DIR"
SECRETS=$(cfg secrets_dir)
MAIL_TO=$(cfg mail_to); PROFILE=$(cfg mail_from_profile)
ANALYST=$(cfg analyst.enabled)
WAKE_ALERTS=$(cfg wake_alerts); COOLDOWN=$(cfg wake_cooldown_hours); DEDUPE=$(cfg urgent_dedupe_hours)
STATE="$SENTRY_DIR/state.json"
DATE=$(date +%F)
SUITES=$(enabled_suites); [ -n "$ONLY" ] && SUITES=$ONLY
[ -n "$SUITES" ] || die "no enabled suite in $CONFIG"

# one run at a time; the tick gives way, the others wait up to ten minutes
exec 9> "$SENTRY_DIR/.lock"
if [ "$MODE" = tick ]; then flock -n 9 || { log "another run holds the lock; the tick gives way"; exit 0; }
else flock -w 600 9 || die "another run holds the lock for more than ten minutes"; fi

# ---- mail -------------------------------------------------------------------------------------
mail_file() {   # subject, body file
    local subject=$1 body=$2
    if [ "$DRY" = 1 ]; then log "DRY mail to $MAIL_TO: $subject ($(wc -c < "$body") bytes)"; return 0; fi
    [ -n "$MAIL_TO" ] || { log "no mail_to in $CONFIG; not mailing: $subject"; return 0; }
    if ! command -v hearth-cli >/dev/null || [ ! -d "$SECRETS/hearth-cli" ]; then
        mkdir -p "$SENTRY_DIR/outbox"; chmod 0700 "$SENTRY_DIR/outbox"
        local f="$SENTRY_DIR/outbox/$(date +%Y%m%dT%H%M%S)-$(echo "$subject" | tr -c 'A-Za-z0-9' '_' | cut -c1-60).txt"
        { echo "Subject: $subject"; echo; cat "$body"; } > "$f"; chmod 0600 "$f"
        log "hearth-cli or its profile is missing: the mail waits in $f"
        return 0
    fi
    if HEARTH_CLI_CONFIG="$SECRETS/hearth-cli" hearth-cli -p "$PROFILE" mail send --to "$MAIL_TO" --subject "$subject" --text "@$body" >/dev/null 2> "$SENTRY_DIR/.mail.err"; then
        log "mailed: $subject"
    else
        log "mail failed: $subject -- $(head -c 300 "$SENTRY_DIR/.mail.err" | tr '\n' ' ')"
        mkdir -p "$SENTRY_DIR/outbox"; cp "$body" "$SENTRY_DIR/outbox/$(date +%Y%m%dT%H%M%S)-failed.txt"
        return 1
    fi
}

# ---- collection -------------------------------------------------------------------------------
declare -A EXIT CHANGES ERRORS BASELINE
collect_all() {
    for s in $SUITES; do
        log "collecting $s"
        set +e
        "$HERE/collect.pl" --config "$CONFIG" --suite "$s" --date "$DATE" --quiet
        EXIT[$s]=$?
        set -e
        local d="$SENTRY_DIR/runs/$DATE/$s/diff.json"
        if [ -f "$d" ]; then
            CHANGES[$s]=$(jq -r '.counts | (.added + .removed + .changed)' "$d")
            ERRORS[$s]=$(jq -r '.counts.errors' "$d")
            BASELINE[$s]=$(jq -r '.baseline' "$d")
        else
            CHANGES[$s]=0; ERRORS[$s]=1; BASELINE[$s]=0
            log "$s: the collector wrote no diff.json (exit ${EXIT[$s]})"
        fi
        log "$s: exit ${EXIT[$s]}, changes ${CHANGES[$s]}, errors ${ERRORS[$s]}, baseline ${BASELINE[$s]}"
    done
}
any_change() { for s in $SUITES; do [ "${CHANGES[$s]}" != 0 ] || [ "${ERRORS[$s]}" != 0 ] && return 0; done; return 1; }
any_baseline() { for s in $SUITES; do [ "${BASELINE[$s]}" = true ] && return 0; done; return 1; }
counts_line() { local l=''; for s in $SUITES; do l="$l$s: ${CHANGES[$s]} changes, ${ERRORS[$s]} errors; "; done; echo "${l% }"; }

# ---- the analyst ------------------------------------------------------------------------------
last_analysis_epoch() { [ -s "$STATE" ] && jq -r 'map(.at) | max // empty' "$STATE" | xargs -r -I{} date -d {} +%s || true; }
analyse_and_mail() {   # mode
    local mode=$1 rc=0 out verdict report cost
    local suites_csv; suites_csv=$(echo "$SUITES" | tr ' ' ',')
    local args=("$SENTRY_DIR/runs/$DATE" "$mode" "$suites_csv")
    [ "$mode" = wake ] && args+=(--alert "$ALERT")
    [ "$DRY" = 1 ] && args+=(--dry-run)
    set +e
    out=$("$HERE/analyse.sh" "${args[@]}"); rc=$?
    set -e
    if [ "$DRY" = 1 ]; then log "DRY analysis: $out"; return 0; fi
    verdict=$(printf '%s\n' "$out" | grep -E '^VERDICT:' | sed -E 's/^VERDICT:[[:space:]]*//')
    report="$SENTRY_DIR/runs/$DATE/report.md"
    cost=$(printf '%s\n' "$out" | grep -oE 'cost [0-9.]+ USD' | head -1)
    log "analysis ($mode): ${verdict:-no verdict} ($cost, exit $rc)"
    local body="$SENTRY_DIR/runs/$DATE/mail-$mode.txt"
    {
        echo "Hearth sentry -- $DATE -- $mode${ALERT:+ ($ALERT)} -- ${SUITES// /, }"
        echo
        echo "VERDICT: ${verdict:-none}"
        echo "$(counts_line)"
        echo "report: $report  ($cost)"
        echo
        if [ -f "$report" ]; then sed -n '1,120p' "$report"; else echo "(no report was written; see $SENTRY_DIR/runs/$DATE/analysis.stderr)"; fi
    } > "$body"
    chmod 0600 "$body"
    # an urgent verdict about the same findings mails once in the dedupe window (wake mode repeats; the nightly is daily)
    if [ "$mode" = wake ] && [[ $verdict == urgent* ]] && [ -f "$report" ]; then
        local h; h=$(grep -E '^(###|- \*\*)' "$report" | sha256sum | cut -c1-16)
        local last_h last_at; last_h=$(jq -r '.last_urgent.hash // ""' "$SENTRY_DIR/.urgent.json" 2>/dev/null || true); last_at=$(jq -r '.last_urgent.at // 0' "$SENTRY_DIR/.urgent.json" 2>/dev/null || echo 0)
        if [ "$h" = "$last_h" ] && [ $(( $(date +%s) - last_at )) -lt $(( DEDUPE * 3600 )) ]; then log "the same urgent findings were mailed within $DEDUPE h; not again"; return 0; fi
        jq -n --arg h "$h" --argjson at "$(date +%s)" '{last_urgent: {hash: $h, at: $at}}' > "$SENTRY_DIR/.urgent.json"
    fi
    mail_file "[sentry] $DATE ${verdict:-error: no verdict}" "$body" || true
    return 0
}

mail_diffs() {   # the analyst is off: the diffs themselves
    local sent=0
    for s in $SUITES; do
        local d="$SENTRY_DIR/runs/$DATE/$s"
        if [ "${CHANGES[$s]}" != 0 ] || [ "${ERRORS[$s]}" != 0 ]; then
            local body="$d/mail-diff.txt"
            { echo "Hearth sentry -- $DATE -- $s -- the diff against the previous collection (the analyst is off)"; echo; echo "run: $d"; echo; sed -n '1,400p' "$d/diff.md"; } > "$body"
            chmod 0600 "$body"
            local subj="[sentry] $DATE $s: ${CHANGES[$s]} changes"; [ "${ERRORS[$s]}" != 0 ] && subj="$subj, ${ERRORS[$s]} collection errors"
            [ "${BASELINE[$s]}" = true ] && subj="[sentry] $DATE $s: baseline (first collection)"
            mail_file "$subj" "$body" || true
            sent=1
        fi
    done
    if [ "$sent" = 0 ] && [ "$(date +%u)" = 7 ]; then
        local body="$SENTRY_DIR/runs/$DATE/mail-quiet.txt"
        { echo "Hearth sentry -- $DATE -- all quiet: every suite's collection matched the previous one."; echo; counts_line; } > "$body"
        mail_file "[sentry] $DATE all quiet" "$body" || true
    fi
}

# ---- the modes --------------------------------------------------------------------------------
case $MODE in
    collect-only)
        collect_all
        counts_line
        ;;
    nightly|weekly)
        collect_all
        if any_baseline; then amode=baseline
        elif [ "$MODE" = weekly ] || [ "$(date +%u)" = 7 ]; then amode=weekly
        elif any_change; then amode=nightly
        else amode=''; fi
        if [ "$ANALYST" = 1 ]; then
            if [ -n "$amode" ]; then analyse_and_mail "$amode"; else log "clean: no change in any suite, no analysis tonight ($(counts_line))"; fi
        else
            log "the analyst is off (analyst.enabled); mailing the diffs"
            mail_diffs
        fi
        ;;
    wake)
        log "woken by $ALERT"
        collect_all
        if [ "$ANALYST" = 1 ]; then analyse_and_mail wake; else log "the analyst is off; mailing the diffs"; mail_diffs; fi
        ;;
    tick)
        woke=''
        for s in $SUITES; do
            node=$(scfg "$s" metrics_node); [ -n "$node" ] || { log "$s: no metrics_node; nothing to look at"; continue; }
            set +e
            alerts=$(ssh -n -o BatchMode=yes -o ConnectTimeout=10 -- "$node" 'sudo hearth --json metrics alerts' 2>/dev/null | jq -r '.alerts[]?.labels.alertname // .alerts[]?.alertname // empty' 2>/dev/null | sort -u)
            set -e
            [ -n "$alerts" ] || { log "$s: no alert firing"; continue; }
            log "$s: firing: $(echo "$alerts" | tr '\n' ' ')"
            for a in $alerts; do
                for w in $WAKE_ALERTS; do [ "$a" = "$w" ] && woke=$a; done
            done
        done
        if [ -n "$woke" ]; then
            last=$(last_analysis_epoch); now=$(date +%s)
            if [ -n "$last" ] && [ $(( now - last )) -lt $(( COOLDOWN * 3600 )) ]; then
                log "$woke is firing but the last analysis was $(( (now - last) / 60 )) min ago (cooldown $COOLDOWN h); not waking"
            else
                log "$woke is firing: waking the analyst"
                flock -u 9
                exec "$HERE/run.sh" wake "$woke" ${ONLY:+--suite "$ONLY"} $([ "$DRY" = 1 ] && echo --dry-run)
            fi
        fi
        ;;
esac
