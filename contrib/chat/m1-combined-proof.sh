#!/bin/bash
# Hearth Chat M1, both clients against ONE relay: the sandbox half of contrib/chat-web/tests/e2e/combined.mjs (which
# drives a web account in headless Firefox on the operator's box and calls this script over ssh for the terminal
# accounts). On the sandbox (example.com, features.chat.preview: true), in a directory D holding this script and cli/
# (hearth_cli + hearth_chat_cli); the chat core's program from the package hearth-chat (/usr/libexec/hearth-chat/,
# found by the module itself: no HEARTH_CHAT_BIN, so the lookup that skips hearthd's /usr/bin/hearth-chat is proven).
#
#   m1-combined-proof.sh start               < two lines: the web account's password, the canary (never an argument:
#                                             sudo logs its command lines)    accounts, sign-ins, the loopback capture
#   m1-combined-proof.sh h WHO ARGS...        hearth-cli -j ARGS as chat-cli-WHO (bob|cat|dan), passcode from its 0600
#                                             file; message text only ever on standard input (`chat send C -`). bob2 and
#                                             cat2 are a second terminal of bob / cat (the same hearth-cli profile, a
#                                             fresh chat data directory and passcode): setting chat up again, a device
#                                             waiting for approval
#   m1-combined-proof.sh hn WHO ARGS...       the same without the passcode file (the lock's checks)
#   m1-combined-proof.sh follow WHO C SECS    `chat read C --follow` for SECS seconds; nginx's 101s on /api/live counted
#   m1-combined-proof.sh finish               stop the capture; the canary counted in every server-side place and in the
#                                             terminal devices' files
#   m1-combined-proof.sh cleanup              the four accounts deprovisioned (--purge), the work directory removed
#
# Passwords, tokens and passcodes stay in a 0700 directory, never printed, never on a command line.
set -u
D=$(cd "$(dirname "$0")" && pwd)
W=$D/w
CA=/etc/hearth/tls/ca.crt
export PYTHONPATH="$D/cli" HEARTH_CHAT_TEST=1 HEARTH_CHAT_EXTRA_ARGS="--kdf-min" HEARTH_CHAT_NO_ALPHA_NOTICE=1
unset HEARTH_CHAT_BIN
cmd=${1:?command}; shift

# WHO's hearth-cli profile is its account's (bob2 -> bob); its chat device's data directory is its own
H() { local who=$1; shift; HEARTH_CLI_CONFIG="$W/cfg-${who%2}" XDG_DATA_HOME="$W/data-$who" python3 -m hearth_cli.cli -j "$@"; }

case $cmd in
start)
    umask 077
    rm -rf "$W"; mkdir -p "$W"; chmod 700 "$W"
    ( umask 077; IFS= read -r pw; IFS= read -r canary; printf '%s\n' "$pw" > "$W/pw-ann"; printf '%s\n' "$canary" > "$W/canary" )
    [ -s "$W/pw-ann" ] && [ -s "$W/canary" ] || { echo "start: the password and the canary on standard input"; exit 1; }
    date '+%Y-%m-%d %H:%M:%S' > "$W/start"
    # the terminal clients' live connection goes to chat.example.com: the sandbox names it for the run only (cleanup
    # removes the marked line)
    getent hosts chat.example.com > /dev/null || echo "127.0.0.1 chat.example.com # m1-combined-proof" | sudo tee -a /etc/hosts > /dev/null
    sudo hearth account add chat-web-ann@example.com --name "chat web ann" < "$W/pw-ann" > "$W/accounts.log" 2>&1 || { echo "account add ann failed"; exit 1; }
    for who in bob cat dan; do
        head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24 > "$W/pw-$who"; chmod 600 "$W/pw-$who"
        sudo hearth account add "chat-cli-$who@example.com" --name "chat cli $who" < "$W/pw-$who" >> "$W/accounts.log" 2>&1 || { echo "account add $who failed"; exit 1; }
        HEARTH_CLI_CONFIG="$W/cfg-$who" python3 -m hearth_cli.cli login --api https://api.example.com --ca "$CA" "chat-cli-$who@example.com" < "$W/pw-$who" > /dev/null 2>&1 \
            || { echo "hearth-cli login of $who failed"; exit 1; }
    done
    printf 'passphrase:%s xyz\n' "$(head -c 24 /dev/urandom | base64 | tr -dc 'a-z' | head -c 18)" > "$W/pass-bob"
    for who in cat bob2 cat2 dan; do printf 'pin:%s\n' "$(head -c 16 /dev/urandom | od -An -tu4 | tr -dc 0-9 | head -c 8)" > "$W/pass-$who"; done
    chmod 600 "$W"/pass-*
    sudo grep -h 'GET /api/live' /var/log/nginx/*.log 2>/dev/null | grep -c ' 101 ' > "$W/ng0"
    sudo tcpdump -i lo -s 0 -U -w "$W/lo.pcap" 'tcp port 8087 or tcp port 8089 or tcp port 8081 or tcp port 5432' > "$W/tcpdump.out" 2>&1 &
    echo $! > "$W/tcpdump.pid"
    sleep 2
    echo "started: chat-web-ann, chat-cli-bob, chat-cli-cat, chat-cli-dan; capture on lo"
    ;;
h)  who=$1; shift; H "$who" "$@" --passcode-file "$W/pass-$who" ;;
hn) who=$1; shift; H "$who" "$@" < /dev/null ;;
follow)
    who=$1; c=$2; secs=$3
    before=$(sudo grep -h 'GET /api/live' /var/log/nginx/*.log 2>/dev/null | grep -c ' 101 ')
    timeout "$secs" bash -c "HEARTH_CLI_CONFIG='$W/cfg-$who' XDG_DATA_HOME='$W/data-$who' python3 -m hearth_cli.cli chat read '$c' --follow --passcode-file '$W/pass-$who'" > "$W/follow.out" 2>&1
    sleep 2   # nginx writes a WebSocket's access line when it closes
    after=$(sudo grep -h 'GET /api/live' /var/log/nginx/*.log 2>/dev/null | grep -c ' 101 ')
    grep -qF -f "$W/canary" "$W/follow.out" && echo "follow: the canary arrived" || echo "follow: NOTHING arrived"
    echo "follow: nginx upgrades on /api/live during it: $((after - before))"
    ;;
finish)
    START=$(cat "$W/start")
    sudo kill "$(cat "$W/tcpdump.pid")" 2>/dev/null; sleep 1
    # the canary only ever from its file (-f), never on a command line
    n() { local what=$1; shift; local c; c=$("$@" 2>/dev/null | grep -caF -f "$W/canary"); echo "$what: $c"; }
    n "the chat schema's dump" sudo -u postgres pg_dump -d hearth -n chat
    n "the whole database's dump" sudo -u postgres pg_dump -d hearth
    n "the journals since the start" sudo journalctl --since "$START" -o cat
    n "nginx's logs" sudo cat /var/log/nginx/access.log /var/log/nginx/error.log
    n "/var/log (every file)" sudo grep -raF -f "$W/canary" /var/log
    n "the loopback capture" sudo cat "$W/lo.pcap"
    n "the terminal devices' files" bash -c "cat $W/data-*/hearth-chat/*/*/* 2>/dev/null"
    echo "nginx 101 on /api/live since the start: $(( $(sudo grep -h 'GET /api/live' /var/log/nginx/*.log 2>/dev/null | grep -c ' 101 ') - $(cat "$W/ng0") ))"
    echo "capture size: $(sudo stat -c %s "$W/lo.pcap") bytes"
    ;;
cleanup)
    [ -f "$W/tcpdump.pid" ] && sudo kill "$(cat "$W/tcpdump.pid")" 2>/dev/null
    pkill -f "hearth_cli.cli" 2>/dev/null; pkill -f "/usr/libexec/hearth-chat/hearth-chat" 2>/dev/null
    for a in chat-web-ann chat-cli-bob chat-cli-cat chat-cli-dan; do echo "$a@example.com: $(sudo hearth account deprovision "$a@example.com" --purge 2>&1 | tail -1)"; done
    sudo sed -i '/# m1-combined-proof$/d' /etc/hosts
    sudo rm -rf "$W"
    echo "work directory removed; /etc/hosts as before"
    ;;
*) echo "unknown command $cmd" >&2; exit 2 ;;
esac
