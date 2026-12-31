#!/bin/bash
# Hearth Chat M1 proof on a sandbox (example.com), with hearth-chat-core's M1 test client (branch m1-core: an encrypted
# store on the device, unlocked by a passcode file; identity keys and signed device lists; message requests).
# Copy hearth-chat-testclient next to this script on a sandbox where chat is enabled with features.chat.preview: true
# (and hearth-api restarted after the enable, so its relay knows chat runs here), then: bash m1-proof.sh <dir>.
#
# What it does, every call through the API (api.example.com -> the relay -> chat.example.com -> hearth-chat :8089):
#   1. two throwaway accounts; ann's terminal and bob's phone register, make their identities, publish their signed lists
#   2. ann looks bob up and starts a conversation: it lands in bob's Requests (the Welcome says request: true); bob
#      accepts it on his device; messages both ways
#   3. a SECOND chat daemon of the same node on 127.0.0.1:8090 (another process, the same database): bob's phone holds a
#      WebSocket and a long poll on it while ann posts through the first one -- NOTIFY wakes the other process
#   4. bob's second device joins (init --join on it, approve on the first): it is added to the conversation and reads on
#   5. ann leaves (a proposal; bob's device commits it): ann's device reads nothing after it
#   6. settings and lookup: bob takes chats only from people he knows; a stranger (cat) is told exists/does not accept
#   7. the no-plaintext check: the canary sent in every message must be on the clients (their encrypted stores read back
#      with `transcript`) and nowhere on the server -- the chat schema's dump, the whole database's dump, a custom-format
#      dump of the chat schema as a backup takes it (uncompressed), PostgreSQL's WAL files, every journal, nginx's logs, all
#      of /var/log, and a loopback capture of the hops behind nginx (8087 api, 8089 and 8090 chat, 8081 login, 5432)
# Passwords, tokens and passcodes live in a 0700 directory and are never printed; the accounts are deprovisioned
# (--purge) and the second daemon stopped at the end.
set -u
BIN="$1/hearth-chat-testclient"
W=$(mktemp -d /tmp/chat-m1-proof.XXXXXX); chmod 700 "$W"
OUT=$(dirname "$BIN")/results; mkdir -p "$OUT"; : > "$OUT/proof.log"
log() { echo "$*" | tee -a "$OUT/proof.log"; }
run() { log "\$ ${*//$W/\$W}"; "$@" 2>&1 | tee -a "$OUT/proof.log"; return "${PIPESTATUS[0]}"; }
CA=/etc/hearth/tls/ca.crt
API=https://api.example.com/api/v1
CANARY="HEARTH-PLAINTEXT-CANARY-$(head -c 32 /dev/urandom | base64 | tr -dc 'a-z0-9' | head -c 12)"
echo "$CANARY" > "$OUT/canary"
START=$(date '+%Y-%m-%d %H:%M:%S')
log "== chat M1 proof on $(hostname), hearthd $(grep -m1 -o "'[0-9.]*'" /usr/share/perl5/Hearth.pm), start $START, canary $CANARY"

# ---- the second chat daemon: the same code and config as hearth-chat.service, as its user, on another port
sudo -u hearth-chat env MOJO_REVERSE_PROXY=1 /usr/bin/hearth-chat daemon -l http://127.0.0.1:8090 > "$W/chat2.out" 2>&1 &
CHAT2=$!
sleep 3
log "second chat daemon on 127.0.0.1:8090: $(curl -s http://127.0.0.1:8090/healthz)"

# ---- the capture: the plaintext hops behind nginx (TLS ends there), the login's auth answers, the database
sudo tcpdump -i lo -s 0 -U -w "$W/lo.pcap" 'tcp port 8087 or tcp port 8089 or tcp port 8090 or tcp port 8081 or tcp port 5432' > "$W/tcpdump.out" 2>&1 &
TCPDUMP=$!
sleep 2

# ---- throwaway accounts and their sign-in tokens (the password on stdin, the token from the API's sign-in)
for who in ann bob cat; do
    head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24 > "$W/pw-$who"
    sudo hearth account add "chat-m1-$who@example.com" --name "chat m1 $who" < "$W/pw-$who" | tee -a "$OUT/proof.log"
    printf 'machine api.example.com login chat-m1-%s@example.com password %s\n' "$who" "$(cat "$W/pw-$who")" > "$W/netrc-$who"
    curl -sS --resolve api.example.com:443:127.0.0.1 --cacert "$CA" --netrc-file "$W/netrc-$who" -X POST "$API/auth/login" \
        | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])' > "$W/token-$who"
    chmod 600 "$W/token-$who"; test -s "$W/token-$who" && log "signed in as chat-m1-$who@example.com (token kept in a 0600 file)"
done
for dev in ann bob1 bob2 cat; do printf 'pin:%s\n' "$(head -c 16 /dev/urandom | od -An -tu4 | tr -dc 0-9 | head -c 8)" > "$W/pass-$dev"; chmod 600 "$W/pass-$dev"; done
C() { local who=$1 dev=$2; shift 2; run "$BIN" --api "$API" --connect 127.0.0.1 --ca "$CA" --token-file "$W/token-$who" --state "$W/$dev" --passcode-file "$W/pass-$dev" --kdf-min "$@"; }
J() { local who=$1; shift; curl -sS --resolve api.example.com:443:127.0.0.1 --cacert "$CA" -H "Authorization: Bearer $(cat "$W/token-$who")" "$@"; }

log; log "== 1. devices register, make their identities, upload key packages"
C ann ann init --address chat-m1-ann@example.com --label "ann's terminal" --key-packages 5
C bob bob1 init --address chat-m1-bob@example.com --label "bob's phone" --key-packages 5
C cat cat init --address chat-m1-cat@example.com --label "cat's terminal" --key-packages 5
BOB1=$(sed -n 's/^device \([^ ]*\) address=chat-m1-bob.*/\1/p' "$OUT/proof.log" | head -1)
log "-- chat-identity of bob as ann sees it: $(J ann "$API/chat/identity/chat-m1-bob@example.com" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("identity_key", len(d["identity_key"]), "chars; device_list", len(d["device_list"]), "chars")')"

log; log "== 2. ann looks bob up and starts a conversation; it lands in bob's Requests; he accepts; messages both ways"
C ann ann lookup chat-m1-bob@example.com
G=$(C ann ann create chat-m1-bob@example.com | awk '/^group /{print $2}')
log "conversation $G"
log "-- bob's Requests on the server: $(J bob "$API/chat/requests" | python3 -c 'import json,sys; print([(r["group_id"] == sys.argv[1], r["added_by"]) for r in json.load(sys.stdin)["requests"]])' "$G")"
C bob bob1 sync
C bob bob1 requests
C bob bob1 accept "$G"
C ann ann send "$G" "hello bob, this is ann -- $CANARY-1"
C bob bob1 sync
C bob bob1 send "$G" "hello ann, bob here -- $CANARY-2"
C ann ann sync

log; log "== 3. the second chat daemon (another process, :8090): bob's phone holds a WebSocket and a long poll there; ann posts through :8089"
CUR=$(curl -sS http://127.0.0.1:8090/api/changes -H "Authorization: Bearer $(cat "$W/token-bob")" -H "X-Hearth-Device: $BOB1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["cursor"])')
cat > "$W/ws.pl" <<'PERL'
use v5.36; use Mojo::UserAgent; use Mojo::IOLoop; use Time::HiRes; use Socket qw(getaddrinfo SOCK_STREAM);
my ($tokfile, $dev, $since, $out, $base, $ca) = @ARGV;
$base //= 'ws://127.0.0.1:8090';
open my $t, '<', $tokfile or die; chomp(my $tok = <$t>); close $t;
my $ua = Mojo::UserAgent->new(inactivity_timeout => 60);
if ($base =~ /^wss:/) {      # through nginx: TLS with the site's name, the connection to this node (curl --resolve)
    $ua->ca($ca);
    my ($err, @info) = getaddrinfo('127.0.0.1', 443, { socktype => SOCK_STREAM });
    $ua->socket_options({ PeerAddrInfo => [ $info[0] ] });
}
open my $fh, '>', $out or die; select((select($fh), $| = 1)[0]);
$ua->websocket("$base/api/live?since=$since" => { Authorization => "Bearer $tok", 'X-Hearth-Device' => $dev } => sub ($u, $tx) {
    print $fh "handshake " . ($tx->res->code // '?') . "\n";
    return Mojo::IOLoop->stop unless $tx->is_websocket;
    $tx->on(message => sub ($tx, $m) { my ($type) = $m =~ /"type":"(\w+)"/; my $n = () = $m =~ /"kind":"app"/g; printf $fh "%.3f frame %s app-items=%d bytes=%d\n", Time::HiRes::time, $type, $n, length $m; Mojo::IOLoop->stop if $type eq 'items' });
});
Mojo::IOLoop->timer(40 => sub { Mojo::IOLoop->stop });
Mojo::IOLoop->start;
PERL
perl "$W/ws.pl" "$W/token-bob" "$BOB1" "$CUR" "$W/ws.out" &
WS=$!
( curl -sS -m 30 "http://127.0.0.1:8090/api/wait?since=$CUR&timeout=25" -H "Authorization: Bearer $(cat "$W/token-bob")" -H "X-Hearth-Device: $BOB1" \
    | python3 -c 'import json,sys,time; d=json.load(sys.stdin); print("%.3f long-poll items=%d" % (time.time(), len(d["items"])))' > "$W/lp.out" ) &
LP=$!
sleep 2
T0=$(date +%s.%N)
C ann ann send "$G" "through the other daemon -- $CANARY-3"
wait "$WS" "$LP"
log "posted at $T0 through :8089; on :8090: $(tr '\n' ';' < "$W/ws.out") $(cat "$W/lp.out")"
log "second daemon's health: $(curl -s http://127.0.0.1:8090/healthz)"
C bob bob1 sync

log; log "== 3b. a WebSocket THROUGH nginx (wss://chat.example.com/api/live: the upgrade on the chat site), held past a heartbeat (30 s), then ann posts"
CUR=$(curl -sS http://127.0.0.1:8090/api/changes -H "Authorization: Bearer $(cat "$W/token-bob")" -H "X-Hearth-Device: $BOB1" | python3 -c 'import json,sys; print(json.load(sys.stdin)["cursor"])')
perl "$W/ws.pl" "$W/token-bob" "$BOB1" "$CUR" "$W/wss.out" wss://chat.example.com "$CA" &
WS=$!
sleep 30
T0=$(date +%s.%N)
C ann ann send "$G" "through nginx -- $CANARY-6"
wait "$WS"
log "posted at $T0; through nginx: $(tr '\n' ';' < "$W/wss.out")"
log "nginx's chat site carries the upgrade: $(sudo grep -l 'location = /api/live' /etc/nginx/sites-available/hearth-chat.conf) ($(sudo grep -c 'proxy_set_header Upgrade' /etc/nginx/sites-available/hearth-chat.conf) Upgrade line)"
C bob bob1 sync

log; log "== 4. bob's second device joins: init --join on it, approve on the first (it goes on the signed list and into the conversation)"
C bob bob2 init --address chat-m1-bob@example.com --label "bob's laptop" --key-packages 5 --join
APPROVE=$(grep -o 'approve [A-Za-z0-9_-]* [A-Za-z0-9+/=]*' "$OUT/proof.log" | tail -1)
BOB2=$(echo "$APPROVE" | awk '{print $2}')
C bob bob1 $APPROVE --label "bob's laptop"
C ann ann sync
C bob bob2 sync
C bob bob2 send "$G" "bob's second device says hi -- $CANARY-4"
C ann ann sync
C bob bob1 sync

log; log "== 4b. bob's laptop is removed while it is away, then added again (a fresh key package): what chat-changes hands it"
C bob bob2 sync
SINCE=$(sudo -u postgres psql -Atc "select acked_seq from chat.cursors where device_id = '$BOB2'" hearth)
log "bob's laptop has acked up to c1.$SINCE, then goes away"
C ann ann send "$G" "before the removal -- $CANARY-7"
C ann ann remove "$G" "$BOB2"
C ann ann send "$G" "while the laptop is out -- $CANARY-8"
C ann ann add "$G" chat-m1-bob@example.com
C ann ann send "$G" "after it is back -- $CANARY-9"
log "-- chat-changes for the laptop since c1.$SINCE (seq kind [removed_devices]), as the server answers it:"
curl -sS --resolve api.example.com:443:127.0.0.1 --cacert "$CA" -H "Authorization: Bearer $(cat "$W/token-bob")" -H "X-Hearth-Device: $BOB2" "$API/chat/changes?since=c1.$SINCE" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); [print("  ", i["seq"], i["kind"], ",".join(i.get("removed_devices") or []), ",".join(i.get("added_devices") or [])) for i in d["items"]]; print("   cursor", d["cursor"], "more", d["more"])' | tee -a "$OUT/proof.log"
log "-- the posts of the conversation in that time, as stored (seq kind):"
sudo -u postgres psql -Atc "select '   c1.' || seq || ' ' || kind from chat.messages where seq > $SINCE order by seq" hearth | tee -a "$OUT/proof.log"
C bob bob2 sync
C bob bob1 sync

log; log "== 5. ann leaves (a proposal); bob's phone commits it; ann reads nothing after"
C ann ann leave "$G"
C bob bob1 sync
C bob bob1 send "$G" "after ann left -- $CANARY-5" --save-ciphertext "$W/after-leave.ct"
C ann ann sync
log "-- ann's device handed the post-leave ciphertext directly:"
C ann ann decrypt "$G" "$W/after-leave.ct"; log "(exit $?: 3 = cannot decrypt)"
C bob bob2 sync

log; log "== 6. settings and lookup: bob takes chats only from people he knows; cat is a stranger"
C bob bob1 settings --who known
C cat cat lookup chat-m1-bob@example.com
C cat cat lookup chat-m1-ann@example.com
C cat cat lookup nobody-at-all@example.com
log "-- cat claims bob's key packages: $(J cat -X POST -H 'Content-Type: application/json' -H "X-Hearth-Device: $(sed -n 's/^device \([^ ]*\) address=chat-m1-cat.*/\1/p' "$OUT/proof.log" | head -1)" -d '{"addresses":["chat-m1-bob@example.com"]}' "$API/chat/keypackages/claim")"
C ann ann show
C bob bob1 show

# ---- the checks
sleep 2; sudo kill "$TCPDUMP"; sleep 1
log; log "== the no-plaintext check (canary $CANARY)"
python3 - "$CANARY" > "$W/patterns" <<'PY'
import base64, sys
c = sys.argv[1].encode()
out = []
for pad in range(3):
    b = base64.b64encode(b'\0' * pad + c).decode()
    skip = (pad * 4 + 2) // 3 + 1
    out.append(b[skip:skip + 16])
print(sys.argv[1]); print('\n'.join(out))
PY
log "patterns: the canary and its base64 at three alignments: $(tr '\n' ' ' < "$W/patterns")"
hits() { grep -a -c -F -f "$W/patterns" "$@" 2>/dev/null | awk -F: '{s+=$NF} END {print s+0}'; }
for d in ann bob1 bob2; do "$BIN" --api "$API" --connect 127.0.0.1 --ca "$CA" --token-file "$W/token-${d%[12]}" --state "$W/$d" --passcode-file "$W/pass-$d" --kdf-min transcript > "$W/transcript-$d.txt" 2>&1; done
log "clients, read back from their encrypted stores (must be > 0): ann $(hits "$W/transcript-ann.txt"), bob's phone $(hits "$W/transcript-bob1.txt"), bob's laptop $(hits "$W/transcript-bob2.txt")"
log "clients' stores on disk (encrypted, must be 0): $(sudo grep -r -a -l -F -f "$W/patterns" "$W/ann" "$W/bob1" "$W/bob2" 2>/dev/null | wc -l) files"
sudo -u postgres psql -Atc 'CHECKPOINT' hearth > /dev/null
sudo -u postgres pg_dump -n chat hearth > "$W/chat.sql"; sudo -u postgres pg_dump hearth > "$W/all.sql"
sudo -u postgres pg_dump -Fc -Z0 -n chat hearth > "$W/chat.dump"
log "chat schema dump: $(wc -c < "$W/chat.sql") bytes, rows in chat.messages: $(sudo -u postgres psql -Atc 'select count(*) from chat.messages' hearth), canary hits: $(hits "$W/chat.sql")"
log "whole database dump: $(wc -c < "$W/all.sql") bytes, canary hits: $(hits "$W/all.sql")"
log "custom-format dump of the chat schema, uncompressed (what a backup takes): $(wc -c < "$W/chat.dump") bytes, canary hits: $(hits "$W/chat.dump")"
WALDIR=$(sudo -u postgres psql -Atc "select setting from pg_settings where name = 'data_directory'" hearth)/pg_wal
log "PostgreSQL's WAL ($WALDIR): $(sudo find "$WALDIR" -maxdepth 1 -type f | wc -l) files, canary hits: $(sudo grep -a -l -F -f "$W/patterns" "$WALDIR"/* 2>/dev/null | wc -l) files"
sudo journalctl --since "$START" --no-pager -o cat > "$W/journal.txt"
log "journals since $START (every unit): $(wc -l < "$W/journal.txt") lines, relayed chat calls logged: $(grep -c 'relay chat ->' "$W/journal.txt"), canary hits: $(hits "$W/journal.txt")"
log "the second daemon's own output: $(wc -l < "$W/chat2.out") lines, canary hits: $(hits "$W/chat2.out")"
sudo find /var/log/nginx -type f -newermt "$START" -exec cat {} + > "$W/nginx.txt" 2>/dev/null
log "nginx logs written since: $(wc -l < "$W/nginx.txt") lines, canary hits: $(hits "$W/nginx.txt")"
log "all of /var/log (any file, compressed ones aside): canary hits: $(sudo grep -r -a -l -F -f "$W/patterns" /var/log 2>/dev/null | wc -l)"
sudo chmod 644 "$W/lo.pcap"
log "packet capture of lo (ports 8087, 8089, 8090, 8081, 5432): $(wc -c < "$W/lo.pcap") bytes, $(sudo tcpdump -r "$W/lo.pcap" 2>/dev/null | wc -l) packets"
log "  plaintext HTTP seen on the hops (so the capture is not vacuous): '\"client_id\"' $(grep -a -c '"client_id"' "$W/lo.pcap"), 'X-Hearth-Device' $(grep -a -c 'X-Hearth-Device' "$W/lo.pcap"), conversation id $(grep -a -c "$G" "$W/lo.pcap"), WebSocket frames on 8090 '\"type\":\"items\"' $(grep -a -c '"type":"items"' "$W/lo.pcap")"
log "  canary hits in the capture: $(hits "$W/lo.pcap")"
log "  the database hop (5432): postgres ssl=$(sudo -u postgres psql -Atc 'show ssl' hearth); the dumps and the WAL above cover what it stored"
cp "$W/chat.sql" "$OUT/chat-schema-dump.sql"
sudo cp "$W/lo.pcap" "$OUT/lo.pcap"; sudo chown "$(id -u):$(id -g)" "$OUT/lo.pcap"

# ---- clean up: the second daemon, the accounts (and with them every chat row they own) and the secrets
sudo kill "$CHAT2" 2>/dev/null; sudo pkill -u hearth-chat -f 'hearth-chat daemon -l http://127.0.0.1:8090' 2>/dev/null
for who in ann bob cat; do sudo hearth account deprovision "chat-m1-$who@example.com" --purge 2>&1 | tail -1 | tee -a "$OUT/proof.log"; done
log "chat rows left of them: $(sudo -u postgres psql -Atc "select count(*) from chat.devices d join identity.accounts a using (account_id) where a.email like 'chat-m1-%'" hearth)"
rm -rf "$W"
log "== done $(date '+%H:%M:%S')"
