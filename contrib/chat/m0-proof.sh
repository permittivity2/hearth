#!/bin/bash
# (Stage M0, for the core's M0 test client of branch main. The M1 client -- an encrypted store behind --passcode-file -- has its
# own proof beside this one: contrib/chat/m1-proof.sh.)
# (Copy hearth-chat-testclient from the hearth-chat-core repo next to this script on a sandbox with chat enabled and
# features.chat.preview: true -- and hearth-api restarted after the enable, so its relay knows chat runs here.)
# Hearth Chat M0 proof on a sandbox (example.com): two throwaway accounts, three devices (ann; bob's phone; bob's second
# device), every byte through the API (api.example.com -> the relay -> chat.example.com -> hearth-chat), then the
# no-plaintext check: the canary sent in the messages must be on the clients and nowhere on the server -- not in the
# chat schema's dump (nor the whole database's), not in the journals, not in nginx's logs, not in a packet capture of the
# loopback hops behind nginx (8087 api, 8089 chat, 8081 login's auth, 5432 database).
# Usage (on the sandbox): bash proof.sh <dir with hearth-chat-testclient>. Passwords and tokens live in a 0700 dir and
# are never printed; the accounts are deprovisioned (--purge) at the end.
set -u
BIN="$1/hearth-chat-testclient"
W=$(mktemp -d /tmp/chat-m0-proof.XXXXXX); chmod 700 "$W"
OUT=$(dirname "$BIN")/results; mkdir -p "$OUT"; : > "$OUT/proof.log"
log() { echo "$*" | tee -a "$OUT/proof.log"; }
run() { log "\$ $*"; "$@" 2>&1 | tee -a "$OUT/proof.log"; return "${PIPESTATUS[0]}"; }
CA=/etc/hearth/tls/ca.crt
API=https://api.example.com/api/v1
CANARY="HEARTH-PLAINTEXT-CANARY-$(head -c 32 /dev/urandom | base64 | tr -dc 'a-z0-9' | head -c 12)"
echo "$CANARY" > "$OUT/canary"
START=$(date '+%Y-%m-%d %H:%M:%S')
log "== chat M0 proof on $(hostname), hearthd $(grep -m1 -o "'[0-9.]*'" /usr/share/perl5/Hearth.pm), start $START, canary $CANARY"

# ---- the capture: the plaintext hops behind nginx (TLS ends there), the login's auth answers, the database
sudo tcpdump -i lo -s 0 -U -w "$W/lo.pcap" 'tcp port 8087 or tcp port 8089 or tcp port 8081 or tcp port 5432' > "$W/tcpdump.out" 2>&1 &
TCPDUMP=$!
sleep 2

# ---- two throwaway accounts and their sign-in tokens (the password on stdin, the token from the API's sign-in)
for who in ann bob; do
    head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24 > "$W/pw-$who"
    sudo hearth account add "chat-m0-$who@example.com" --name "chat m0 $who" < "$W/pw-$who" | tee -a "$OUT/proof.log"
    printf 'machine api.example.com login chat-m0-%s@example.com password %s\n' "$who" "$(cat "$W/pw-$who")" > "$W/netrc-$who"
    curl -sS --resolve api.example.com:443:127.0.0.1 --cacert "$CA" --netrc-file "$W/netrc-$who" -X POST "$API/auth/login" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])' > "$W/token-$who"
    chmod 600 "$W/token-$who"; test -s "$W/token-$who" && log "signed in as chat-m0-$who@example.com (token kept in a 0600 file)"
done
C() { local who=$1 dev=$2; shift 2; run "$BIN" --api "$API" --connect 127.0.0.1 --ca "$CA" --token-file "$W/token-$who" --state "$W/$dev" "$@"; }
field() { sed -n "s/.*$1=\([^ ]*\).*/\1/p" | head -1; }

log; log "== 1. devices register and upload key packages through the API"
C ann ann init --address chat-m0-ann@example.com --label "ann's terminal" --key-packages 5
C bob bob1 init --address chat-m0-bob@example.com --label "bob's phone" --key-packages 5

log; log "== 2. ann starts a conversation with bob; bob joins from the Welcome"
G=$(C ann ann create chat-m0-bob@example.com | awk '/^group /{print $2}')
log "conversation $G"
C bob bob1 sync

log; log "== 3. messages both ways"
C ann ann send "$G" "hello bob, this is ann -- $CANARY-1"
C bob bob1 sync
C bob bob1 send "$G" "hello ann, bob here -- $CANARY-2"
C ann ann sync

log; log "== 4. add a third device (bob's second device): it joins and reads from then on"
C bob bob2 init --address chat-m0-bob@example.com --label "bob's laptop" --key-packages 5
C ann ann add "$G" chat-m0-bob@example.com
C bob bob1 sync
C bob bob2 sync
C bob bob2 send "$G" "bob's second device says hi -- $CANARY-3"
C ann ann sync
C bob bob1 sync
BOB2=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["device_id"])' "$W/bob2/meta.json")

log; log "== 5. a 409: bob's phone refreshes its keys (a commit) while ann, not synced, removes bob's second device"
C bob bob1 update "$G"
C ann ann remove "$G" "$BOB2"

log; log "== 6. after the removal: bob's phone reads, the removed device learns it was removed and reads nothing new"
C ann ann send "$G" "after the removal -- $CANARY-4" --save-ciphertext "$W/after-removal.ct"
C bob bob1 sync
C bob bob2 sync
log "-- bob's second device handed the post-removal ciphertext directly:"
C bob bob2 decrypt "$G" "$W/after-removal.ct"; log "(exit $?: 3 = cannot decrypt)"
log "-- the removed device tries to post:"
C bob bob2 send "$G" "should be refused"; log "(exit $?: 2 = refused by the server)"

log; log "== 7. the long poll: bob's phone waits; ann posts two seconds later"
( sleep 2; "$BIN" --api "$API" --connect 127.0.0.1 --ca "$CA" --token-file "$W/token-ann" --state "$W/ann" send "$G" "live -- $CANARY-5" >> "$OUT/proof.log" 2>&1 ) &
SENDER=$!
T0=$(date +%s.%N); C bob bob1 wait --timeout 25; T1=$(date +%s.%N)
log "the wait answered after $(python3 -c "print(round($T1-$T0,1))") s"
wait "$SENDER"
C ann ann show
C bob bob1 show

# ---- the checks
sleep 2; sudo kill "$TCPDUMP"; sleep 1
log; log "== the no-plaintext check (canary $CANARY)"
python3 - "$CANARY" > "$W/patterns" <<'PY'
import base64, sys
c = sys.argv[1].encode()
# the canary as base64 at each of the three alignments it could sit at inside a longer base64 text
out = []
for pad in range(3):
    b = base64.b64encode(b'\0' * pad + c).decode()
    skip = (pad * 4 + 2) // 3 + 1
    out.append(b[skip:skip + 16])
print(sys.argv[1]); print('\n'.join(out))
PY
log "patterns: the canary and its base64 at three alignments: $(tr '\n' ' ' < "$W/patterns")"
hits() { grep -a -c -F -f "$W/patterns" "$@" 2>/dev/null | awk -F: '{s+=$NF} END {print s+0}'; }
log "clients (must be > 0): ann $(hits "$W/ann/transcript.txt"), bob's phone $(hits "$W/bob1/transcript.txt"), bob's second device $(hits "$W/bob2/transcript.txt")"
sudo -u postgres pg_dump -n chat hearth > "$W/chat.sql"; sudo -u postgres pg_dump hearth > "$W/all.sql"
log "chat schema dump: $(wc -c < "$W/chat.sql") bytes, $(grep -c '^COPY chat\.' "$W/chat.sql") tables, rows in chat.messages: $(sudo -u postgres psql -Atc 'select count(*) from chat.messages' hearth), canary hits: $(hits "$W/chat.sql")"
log "whole database dump: $(wc -c < "$W/all.sql") bytes, canary hits: $(hits "$W/all.sql")"
sudo journalctl --since "$START" --no-pager -o cat > "$W/journal.txt"
log "journals since $START (every unit): $(wc -l < "$W/journal.txt") lines, relayed chat calls logged: $(grep -c 'relay chat ->' "$W/journal.txt"), canary hits: $(hits "$W/journal.txt")"
sudo find /var/log/nginx -type f -newermt "$START" -exec cat {} + > "$W/nginx.txt" 2>/dev/null
log "nginx logs written since: $(wc -l < "$W/nginx.txt") lines, canary hits: $(hits "$W/nginx.txt")"
log "all of /var/log (any file, compressed ones aside): canary hits: $(sudo grep -r -a -l -F -f "$W/patterns" /var/log 2>/dev/null | wc -l)"
sudo chmod 644 "$W/lo.pcap"
log "packet capture of lo (ports 8087, 8089, 8081, 5432): $(wc -c < "$W/lo.pcap") bytes, $(sudo tcpdump -r "$W/lo.pcap" 2>/dev/null | wc -l) packets"
log "  plaintext HTTP seen on the hops (so the capture is not vacuous): '\"client_id\"' $(grep -a -c '"client_id"' "$W/lo.pcap"), 'X-Hearth-Device' $(grep -a -c 'X-Hearth-Device' "$W/lo.pcap"), conversation id $(grep -a -c "$G" "$W/lo.pcap")"
log "  canary hits in the capture: $(hits "$W/lo.pcap")"
log "  the database hop (5432) is TLS (postgres ssl=$(sudo -u postgres psql -Atc 'show ssl'), DBD::Pg sslmode prefer): its bytes are encrypted on the wire; the dumps above cover what it stored"
cp "$W/chat.sql" "$OUT/chat-schema-dump.sql"
sudo cp "$W/lo.pcap" "$OUT/lo.pcap"; sudo chown "$(id -u):$(id -g)" "$OUT/lo.pcap"
for d in ann bob1 bob2; do cp "$W/$d/transcript.txt" "$OUT/transcript-$d.txt" 2>/dev/null; done

# ---- clean up: the accounts (and with them every chat row they own) and the secrets
for who in ann bob; do sudo hearth account deprovision "chat-m0-$who@example.com" --purge 2>&1 | tail -1 | tee -a "$OUT/proof.log"; done
rm -rf "$W"
log "== done $(date '+%H:%M:%S')"
