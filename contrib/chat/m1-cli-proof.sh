#!/bin/bash
# Hearth Chat M1, the terminal client: two (then three) real hearth-chat devices driven through hearth-cli's chat
# commands (python3-hearth-chat) against the realm's relay on a sandbox (example.com, features.chat.preview: true),
# every call through api.example.com and the live connection through chat.example.com.
#   bash m1-cli-proof.sh DIR      DIR holds hearth-chat, hearth-chat-hooks (built with --features test-hooks: the
#                                 restart rule's boot id from a file) and cli/ (hearth_cli + hearth_chat_cli)
# What it proves: setup with a PIN, a passphrase and the animal grid's canonical form; a message request accepted; text
# both ways (an argument and standard input); read --follow; watch; a second device approved; a group of three; a
# leave; equal safety numbers; the app lock (a wrong passcode, the daily window, `lock`, the restart rule); the alpha
# notice; interactive driven through a pty (start, receive, send, Ctrl-L, unlock at the terminal, Ctrl-Q); then the
# canary technique of m1-proof.sh: the canary on the clients and in none of the devices' files, the chat schema's dump,
# the whole database's dump, the journals, nginx's logs, /var/log, a loopback capture.
# Passwords, tokens and passcodes stay in a 0700 directory, never printed, never on a command line; the accounts are
# deprovisioned (--purge) at the end.
set -u
D=$(cd "$1" && pwd)
W=$(mktemp -d /tmp/chat-cli-proof.XXXXXX); chmod 700 "$W"
OUT=$D/results; mkdir -p "$OUT"; : > "$OUT/proof.log"
CA=/etc/hearth/tls/ca.crt
CANARY="HEARTH-PLAINTEXT-CANARY-CLI-$(head -c 32 /dev/urandom | base64 | tr -dc 'a-z0-9' | head -c 12)"
START=$(date '+%Y-%m-%d %H:%M:%S')
PASS=0; FAIL=0
log() { echo "$*" | tee -a "$OUT/proof.log"; }
ok() { log "ok - $1"; PASS=$((PASS+1)); }
bad() { log "NOT OK - $1"; FAIL=$((FAIL+1)); }
log "== chat M1 CLI proof on $(hostname), $("$D/hearth-chat" --version), start $START, canary $CANARY"

export PYTHONPATH="$D/cli" HEARTH_CHAT_BIN="$D/hearth-chat" HEARTH_CHAT_TEST=1 HEARTH_CHAT_EXTRA_ARGS="--kdf-min" HEARTH_CHAT_NO_ALPHA_NOTICE=1

sudo tcpdump -i lo -s 0 -U -w "$W/lo.pcap" 'tcp port 8087 or tcp port 8089 or tcp port 8081 or tcp port 5432' > "$W/tcpdump.out" 2>&1 &
TCPDUMP=$!
sleep 2

# ---- throwaway accounts, signed in with hearth-cli (the password on standard input), one config dir each
for who in ann bob cat; do
    head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24 > "$W/pw-$who"; chmod 600 "$W/pw-$who"
    sudo hearth account add "chat-cli-$who@example.com" --name "chat cli $who" < "$W/pw-$who" >> "$OUT/proof.log" 2>&1
    HEARTH_CLI_CONFIG="$W/cfg-$who" python3 -m hearth_cli.cli login --api https://api.example.com --ca "$CA" "chat-cli-$who@example.com" < "$W/pw-$who" > /dev/null 2>&1 \
        && log "chat-cli-$who@example.com signed in with hearth-cli (tokens in a 0600 file)" || bad "sign-in of $who"
done
printf 'pin:%s\n' "$(head -c 16 /dev/urandom | od -An -tu4 | tr -dc 0-9 | head -c 8)" > "$W/pass-ann"
printf 'passphrase:%s\n' "$(head -c 24 /dev/urandom | base64 | tr -dc 'a-z ' | head -c 20)xyz" > "$W/pass-bob"
printf 'animals:octopus,owl,frog,dog,camel-spider,lion,ant,turkey\n' > "$W/pass-bob2"
printf 'pin:%s\n' "$(head -c 16 /dev/urandom | od -An -tu4 | tr -dc 0-9 | head -c 7)" > "$W/pass-cat"
chmod 600 "$W"/pass-*
# H WHO DEVICE ARGS...: hearth-cli chat as that account on that device (its own data dir), passcode from its 0600 file
H() { local who=$1 dev=$2; shift 2; HEARTH_CLI_CONFIG="$W/cfg-$who" XDG_DATA_HOME="$W/data-$dev" python3 -m hearth_cli.cli "$@" --passcode-file "$W/pass-$dev"; }
HJ() { local who=$1 dev=$2; shift 2; HEARTH_CLI_CONFIG="$W/cfg-$who" XDG_DATA_HOME="$W/data-$dev" python3 -m hearth_cli.cli -j "$@" --passcode-file "$W/pass-$dev"; }
o() { "$@" > "$W/o" 2>&1; }
has() { grep -qF -- "$1" "$W/o"; }
jget() { grep '^{' "$W/o" | jq -r "$1" | head -1; }

log; log "== 1. setup (the alpha notice and explanation said; a PIN, a passphrase)"
HEARTH_CHAT_NO_ALPHA_NOTICE= H ann ann chat setup --label "ann's terminal" > "$W/o" 2>&1
NOTICE="Hearth Chat is alpha software. Use it at your own risk: messages can be lost, and it can change or break without notice."
[ "$(grep -cxF "$NOTICE" "$W/o")" = 1 ] && has "the server cannot recover them" && has "No external security review" && ok "setup: the alpha notice once and the explanation" || bad "setup notice: $(cat "$W/o")"
has "this terminal is chat device" && ok "ann's terminal is a chat device" || bad "ann setup: $(cat "$W/o")"
o H bob bob chat setup --label "bob's laptop"; has "this terminal is chat device" && ok "bob's laptop is a chat device (passphrase)" || bad "bob setup: $(cat "$W/o")"
o H cat cat chat setup --window every-open; has "this terminal is chat device" && ok "cat (every-open)" || bad "cat setup"
log "data dir modes: $(stat -c '%a %n' "$W/data-ann/hearth-chat" "$W/data-ann/hearth-chat/example.com" "$W/data-ann/hearth-chat/example.com/chat-cli-ann@example.com" "$W"/data-ann/hearth-chat/example.com/*/store "$W"/data-ann/hearth-chat/example.com/*/device.secret | sed "s#$W#\$W#g" | tr '\n' ';')"

log; log "== 2. ann starts a conversation; a message request for bob; accepted; both ways"
o HJ ann ann chat new chat-cli-bob@example.com; G=$(jget 'select(.type=="conversation") | .conversation')
[ -n "$G" ] && ok "conversation $G" || bad "new: $(cat "$W/o")"
o H bob bob chat requests; has "$G" && has "from chat-cli-ann@example.com" && ok "bob's Requests list it" || bad "requests: $(cat "$W/o")"
o H bob bob chat accept "$G"; has "accepted" && ok "bob accepts" || bad "accept: $(cat "$W/o")"
o H ann ann chat send "$G" "hello bob -- $CANARY-1"; has "sent" && ok "ann sends (text as arguments)" || bad "send: $(cat "$W/o")"
o H bob bob chat read "$G"; has "$CANARY-1" && ok "bob reads it" || bad "read: $(cat "$W/o")"
echo "hello ann, from stdin -- $CANARY-2" | H bob bob chat send chat-cli-ann@example.com - > "$W/o" 2>&1; has "sent" && ok "bob answers by address, text from standard input" || bad "send stdin: $(cat "$W/o")"
o H ann ann chat ls; has "(1 new)" && ok "ann's list: one new" || bad "ls: $(cat "$W/o")"

log; log "== 3. read --follow and watch (the live connection)"
NG0=$(sudo grep -h 'GET /api/live' /var/log/nginx/*.log 2>/dev/null | grep -c ' 101 ')
( H ann ann chat read "$G" --follow > "$W/follow.out" 2>&1 ) & FOLLOW=$!
( HJ bob bob chat watch > "$W/watch.out" 2>&1 ) & WATCH=$!
sleep 6
H ann ann chat send "$G" "for the watch -- $CANARY-3" > /dev/null 2>&1
echo "for the follow -- $CANARY-4" | H bob bob chat send "$G" > /dev/null 2>&1
for _ in $(seq 1 30); do grep -qF "$CANARY-4" "$W/follow.out" && grep -qF "$CANARY-3" "$W/watch.out" && break; sleep 1; done
kill "$FOLLOW" "$WATCH" 2>/dev/null; pkill -f "hearth_cli.cli chat read" 2>/dev/null; pkill -f "hearth_cli.cli -j chat watch" 2>/dev/null; pkill -f "hearth-chat .*serve" 2>/dev/null; pkill -f "hearth-chat .*read .*--follow" 2>/dev/null; wait "$FOLLOW" "$WATCH" 2>/dev/null
grep -qF "$CANARY-4" "$W/follow.out" && ok "read --follow printed bob's new message" || bad "follow: $(tail -5 "$W/follow.out")"
grep -qF "$CANARY-3" "$W/watch.out" && ok "watch printed ann's new message" || bad "watch: $(tail -5 "$W/watch.out")"
NG1=$(sudo grep -h 'GET /api/live' /var/log/nginx/*.log 2>/dev/null | grep -c ' 101 ')
[ "$NG1" -gt "$NG0" ] && ok "watch held the live connection (nginx: $((NG1-NG0)) new WebSocket upgrade(s) at chat.example.com/api/live)" || log "note: no WebSocket upgrade in nginx's logs (the long-poll fallback carried it)"

log; log "== 4. bob's second device: setup --join, approved on the first"
o HJ bob bob2 chat setup --label "bob's phone" --join; DEV=$(jget 'select(.type=="pending") | .device'); KEY=$(jget 'select(.type=="pending") | .key')
[ -n "$DEV" ] && ok "bob's phone waits for approval ($DEV)" || bad "join: $(cat "$W/o")"
o H bob bob chat devices approve "$DEV" "$KEY" --label "bob's phone"; has "approved" && ok "approved on bob's laptop" || bad "approve: $(cat "$W/o")"
o H bob bob chat devices; has "WAITING" && bad "a device still waits: $(cat "$W/o")" || ok "chat devices: both approved"
H ann ann chat send "$G" "to both of bob's devices -- $CANARY-5" > /dev/null 2>&1
o H bob bob2 chat read "$G"; has "$CANARY-5" && ok "bob's phone reads on" || bad "phone read: $(cat "$W/o")"

log; log "== 5. a group of three; cat leaves"
o HJ ann ann chat new chat-cli-bob@example.com chat-cli-cat@example.com --name "Proof group $CANARY-name"; G2=$(jget 'select(.type=="conversation") | .conversation')
[ -n "$G2" ] && ok "group $G2" || bad "group: $(cat "$W/o")"
H cat cat chat accept "$G2" > /dev/null 2>&1
o H cat cat chat members "$G2"; [ "$(grep -c 'device(s)' "$W/o")" = 3 ] && ok "cat sees three people" || bad "members: $(cat "$W/o")"
H cat cat chat send "$G2" "cat says hi -- $CANARY-6" > /dev/null 2>&1
o H bob bob chat read "$G2"; has "$CANARY-6" && ok "bob reads cat in the group" || bad "group read: $(cat "$W/o")"
o H cat cat chat leave "$G2"; has "leaving" && ok "cat leaves" || bad "leave: $(cat "$W/o")"
H ann ann chat ls > /dev/null 2>&1; H bob bob chat ls > /dev/null 2>&1
H ann ann chat send "$G2" "after cat left -- $CANARY-7" > /dev/null 2>&1
o H cat cat chat read "$G2"; has "$CANARY-7" && bad "cat still reads" || ok "cat reads nothing after she left"
o H cat cat chat ls; has "[left]" && ok "cat's list says left" || bad "cat ls: $(cat "$W/o")"

log; log "== 6. safety numbers"
o HJ ann ann chat verify chat-cli-bob@example.com; A=$(jget '.number')
o HJ bob bob chat verify chat-cli-ann@example.com --mark; B=$(jget '.number')
[ -n "$A" ] && [ "$A" = "$B" ] && ok "the safety number is the same on both sides (60 digits)" || bad "safety: '$A' vs '$B'"
o H ann ann chat verify chat-cli-bob@example.com; has "▀" && has "hcsn1:" && ok "verify draws the QR code in the terminal" || bad "qr: $(head -3 "$W/o")"

log; log "== 7. the app lock"
o H bob bob chat lock-settings --window daily; has "unlock lasts: daily" && ok "bob: daily" || bad "lock-settings: $(cat "$W/o")"
H bob bob chat unlock > /dev/null 2>&1
HEARTH_CLI_CONFIG="$W/cfg-bob" XDG_DATA_HOME="$W/data-bob" setsid python3 -m hearth_cli.cli chat ls --offline < /dev/null > "$W/o" 2>&1; c=$?
[ $c = 0 ] && has "$G" && ok "within the window and this boot: no passcode needed" || bad "resume: $c $(cat "$W/o")"
echo "boot-after-a-restart-$RANDOM" > "$W/boot"; cp -a "$W/data-bob" "$W/data-bob-restart"
HEARTH_CHAT_BIN="$D/hearth-chat-hooks" HEARTH_CHAT_TEST_BOOT_ID_FILE="$W/boot" HEARTH_CLI_CONFIG="$W/cfg-bob" XDG_DATA_HOME="$W/data-bob-restart" setsid python3 -m hearth_cli.cli chat ls --offline < /dev/null > "$W/o" 2>&1; c=$?
[ $c = 3 ] && has "restarted" && ok "the restart rule: another boot id, the cached unlock refused (exit 3, 'the computer restarted')" || bad "restart: $c $(cat "$W/o")"
printf 'passphrase:not the right one at all\n' > "$W/wrong"; chmod 600 "$W/wrong"
HEARTH_CLI_CONFIG="$W/cfg-bob" XDG_DATA_HOME="$W/data-bob" python3 -m hearth_cli.cli chat ls --offline --passcode-file "$W/wrong" > "$W/o" 2>&1; c=$?
[ $c = 3 ] && has "wrong passcode" && ok "a wrong passcode: exit 3" || bad "wrong: $c $(cat "$W/o")"
H bob bob chat lock > /dev/null 2>&1
HEARTH_CLI_CONFIG="$W/cfg-bob" XDG_DATA_HOME="$W/data-bob" setsid python3 -m hearth_cli.cli chat ls --offline < /dev/null > "$W/o" 2>&1; c=$?
[ $c = 3 ] && ok "after lock the passcode is needed (exit 3)" || bad "lock: $c $(cat "$W/o")"
o H bob bob chat status; has "unlocked" && log "status: $(cat "$W/o")"

log; log "== 8. interactive through a pty (start, receive, send, Ctrl-L, unlock at the terminal, Ctrl-Q)"
cat > "$W/drive.py" <<'PY'
import os, pty, re, select, struct, fcntl, termios, time, sys, subprocess
W, G, CANARY = sys.argv[1], sys.argv[2], sys.argv[3]
env = dict(os.environ, HEARTH_CLI_CONFIG=f"{W}/cfg-ann", XDG_DATA_HOME=f"{W}/data-ann", TERM="xterm")
pid, fd = pty.fork()
if pid == 0:
    os.execvpe("python3", ["python3", "-m", "hearth_cli.cli", "chat", "interactive"], env)
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 120, 0, 0))
buf = b""
def scr():
    return re.sub(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][0-9A-B]|\x1b[=>]", b"", buf)
def pump(t):
    global buf
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.1)
        if r:
            try: buf += os.read(fd, 65536)
            except OSError: return
def expect(s, t=30):
    end = time.time() + t
    while time.time() < end:
        if s.encode() in scr(): return True
        pump(0.3)
    return False
def say(ok, what):
    print(("ok - " if ok else "NOT OK - ") + what, flush=True)
def bob_sends(text):
    e = dict(os.environ, HEARTH_CLI_CONFIG=f"{W}/cfg-bob", XDG_DATA_HOME=f"{W}/data-bob")
    subprocess.run(["python3", "-m", "hearth_cli.cli", "chat", "send", G, "-", "--passcode-file", f"{W}/pass-bob"], input=text.encode(), env=e, capture_output=True)
pin = open(f"{W}/pass-ann").read().strip().split(":", 1)[1]
started = expect("chat-cli-ann@example.com") and expect("alpha")
if b"Chat PIN" in scr():
    os.write(fd, (pin + "\r").encode()); started = expect("alpha")
say(started, "interactive starts (the status line: realm, account, alpha)")
say(expect("live", 30), "interactive's status line says live (curses redraws only what changed: the word is matched)")
os.write(fd, b"\x0e")   # Ctrl-N: select the next conversation until the thread shows the first one
for _ in range(3):
    pump(1)
    if b"hello bob" in scr(): break
    os.write(fd, b"\x0e")
bob_sends(f"to ann's screen -- {CANARY}-8")
say(expect(f"{CANARY}-8", 40), "a message from bob appears on ann's screen (live or polled)")
os.write(fd, f"typed in interactive -- {CANARY}-9\r".encode())
say(expect(f"{CANARY}-9"), "ann sends from the composer")
buf = b""
os.write(fd, b"\x0c")
locked = expect("Hearth Chat is locked")
after = buf.rsplit(b"\x1b[2J", 1)[-1] if b"\x1b[2J" in buf else buf    # what was drawn after the full clear
say(locked and b"\x1b[2J" in buf and CANARY.encode() not in after, "Ctrl-L locks: the terminal cleared, no message drawn after it")
os.write(fd, b"\r")
asked = expect("Chat PIN:")
say(asked, "Enter: hearth-chat asks the PIN at the terminal")
os.write(fd, (pin + "\r").encode())
say(expect(f"{CANARY}-9"), "unlocked: the thread is back")
os.write(fd, b"\x11")
t0 = time.time(); end = t0 + 30; code = None
while time.time() < end:
    p, st = os.waitpid(pid, os.WNOHANG)
    if p: code = os.waitstatus_to_exitcode(st); break
    pump(0.3)
say(code == 0, f"Ctrl-Q quits (exit {code}, {time.time() - t0:.1f} s)")
if code is None: os.kill(pid, 9)
open(f"{W}/interactive.screen", "wb").write(scr())
PY
NI0=$(sudo grep -h 'GET /api/live' /var/log/nginx/*.log 2>/dev/null | grep -c ' 101 ')
python3 "$W/drive.py" "$W" "$G" "$CANARY" > "$W/o" 2>&1
NI1=$(sudo grep -h 'GET /api/live' /var/log/nginx/*.log 2>/dev/null | grep -c ' 101 ')
[ "$NI1" -gt "$NI0" ] && ok "interactive held the live connection through nginx ($((NI1-NI0)) WebSocket upgrade(s))" || bad "interactive: no WebSocket upgrade"
while read -r line; do case "$line" in "ok - "*) ok "${line#ok - }";; "NOT OK - "*) bad "${line#NOT OK - }";; *) log "$line";; esac; done < "$W/o"
o H bob bob chat read "$G"; has "$CANARY-9" && ok "bob reads what ann typed in interactive" || bad "bob read interactive: $(tail -3 "$W/o")"

# ---- the canary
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
hits() { grep -a -c -F -f "$W/patterns" "$@" 2>/dev/null | awk -F: '{s+=$NF} END {print s+0}'; }
for dev in ann bob bob2 cat; do
    case $dev in bob2) who=bob;; *) who=$dev;; esac
    HEARTH_CLI_CONFIG="$W/cfg-$who" XDG_DATA_HOME="$W/data-$dev" python3 -m hearth_cli.cli chat read "$G" --offline --limit 500 --passcode-file "$W/pass-$dev" > "$W/shown-$dev.txt" 2>&1
    HEARTH_CLI_CONFIG="$W/cfg-$who" XDG_DATA_HOME="$W/data-$dev" python3 -m hearth_cli.cli chat read "$G2" --offline --limit 500 --passcode-file "$W/pass-$dev" >> "$W/shown-$dev.txt" 2>&1
done
CL="ann $(hits "$W/shown-ann.txt"), bob $(hits "$W/shown-bob.txt"), bob's phone $(hits "$W/shown-bob2.txt"), cat $(hits "$W/shown-cat.txt")"
[ "$(hits "$W/shown-ann.txt")" -gt 0 ] && [ "$(hits "$W/shown-bob.txt")" -gt 0 ] && ok "the canary on the clients, read back from their encrypted stores: $CL" || bad "clients: $CL"
F=$(grep -r -a -l -F -f "$W/patterns" "$W"/data-* 2>/dev/null | wc -l)
[ "$F" = 0 ] && ok "the devices' files (store, device.secret, lock): 0 files with the canary ($(find "$W"/data-* -type f | wc -l) files)" || bad "the canary in $F device files"
N=$(grep -r -a -l -F "Proof group" "$W"/data-* 2>/dev/null | wc -l); [ "$N" = 0 ] && ok "no conversation name in clear in the devices' files" || bad "a name in clear"
sudo -u postgres psql -Atc 'CHECKPOINT' hearth > /dev/null
sudo -u postgres pg_dump -n chat hearth > "$W/chat.sql"; sudo -u postgres pg_dump hearth > "$W/all.sql"
[ "$(hits "$W/chat.sql")" = 0 ] && ok "chat schema dump: 0 hits ($(wc -c < "$W/chat.sql") bytes, $(sudo -u postgres psql -Atc 'select count(*) from chat.messages' hearth) rows in chat.messages)" || bad "chat dump hits $(hits "$W/chat.sql")"
[ "$(hits "$W/all.sql")" = 0 ] && ok "whole database dump: 0 hits ($(wc -c < "$W/all.sql") bytes)" || bad "db dump hits"
sudo journalctl --since "$START" --no-pager -o cat > "$W/journal.txt"
[ "$(hits "$W/journal.txt")" = 0 ] && ok "journals since $START: 0 hits ($(wc -l < "$W/journal.txt") lines)" || bad "journal hits"
sudo find /var/log/nginx -type f -newermt "$START" -exec cat {} + > "$W/nginx.txt" 2>/dev/null
[ "$(hits "$W/nginx.txt")" = 0 ] && ok "nginx logs: 0 hits ($(wc -l < "$W/nginx.txt") lines)" || bad "nginx hits"
VL=$(sudo grep -r -a -l -F -f "$W/patterns" /var/log 2>/dev/null | wc -l); [ "$VL" = 0 ] && ok "all of /var/log: 0 files" || bad "/var/log: $VL files"
sudo chmod 644 "$W/lo.pcap"
[ "$(hits "$W/lo.pcap")" = 0 ] && ok "loopback capture (8087 api, 8089 chat, 8081 login, 5432): 0 hits ($(wc -c < "$W/lo.pcap") bytes; X-Hearth-Device seen $(grep -a -c 'X-Hearth-Device' "$W/lo.pcap") times, so not vacuous)" || bad "pcap hits"
[ "$(hits "$W/interactive.screen")" -gt 0 ] && log "(the canary was on interactive's screen, as it should be)"

# ---- clean up
for who in ann bob cat; do sudo hearth account deprovision "chat-cli-$who@example.com" --purge 2>&1 | tail -1 >> "$OUT/proof.log"; done
log "chat devices left of them: $(sudo -u postgres psql -Atc "select count(*) from chat.devices d join identity.accounts a using (account_id) where a.email like 'chat-cli-%'" hearth)"
rm -rf "$W"
log "== done $(date '+%H:%M:%S'): $PASS ok, $FAIL not ok"
[ "$FAIL" = 0 ]
