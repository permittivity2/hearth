"""A fake hearth-chat for the tests of hearth_chat_cli: it answers like the real one (JSON lines, serve) from a little
state in FAKE_CHAT_DIR, and writes what it was given into calls.jsonl there (argv, the token from --token-fd, the
environment's notice switch, standard input) so a test can check how hearth-cli handed things over. It behaves like
hearth-chat 0.3.0 (the device-key release): no passcode, no lock; `setup` asks nothing; `status` says where the key is
kept; unlock/lock/lock-settings/passcode-change answer a `deprecated` note and exit 0; a reset is exit 5 with
`(reason: chat_reset_required)`; a missing key is exit 3, reason device_key_missing (files `fake_no_key`, `fake_reset`,
`fake_old_store`, `fake_old_client` in FAKE_CHAT_DIR switch them on). A token "expired" is refused as the real program
refuses a 401."""

import json
import os
import sys
import time

D = os.environ["FAKE_CHAT_DIR"]


def state():
    try:
        with open(os.path.join(D, "state.json")) as f:
            return json.load(f)
    except OSError:
        return {"records": []}


def save(s):
    with open(os.path.join(D, "state.json"), "w") as f:
        json.dump(s, f)


def log(**kw):
    with open(os.path.join(D, "calls.jsonl"), "a") as f:
        f.write(json.dumps(kw) + "\n")


def out(o, rid=None):
    if rid is not None:
        o["id"] = rid
    sys.stdout.write(json.dumps(o) + "\n")
    sys.stdout.flush()


def incoming(s, rid):
    p = os.path.join(D, "incoming")
    if os.path.exists(p):
        with open(p) as f:
            text = f.read().strip()
        os.unlink(p)
        rec = {"n": len(s["records"]) + 1, "kind": "text", "from": "bob@example.com", "text": text, "conversation": "G1"}
        s["records"].append(rec)
        save(s)
        out(dict(rec, type="message"), rid)
        return True
    return False


def command(words, token, text, rid, as_json):
    s = state()
    cmd, rest = words[0], words[1:]
    if token == "expired":
        msg = "unauthorized: the API refused the token"
        if as_json:
            out({"type": "error", "error": msg, "code": 1, "reason": "unauthorized"}, rid)
        else:
            sys.stderr.write("hearth-chat: " + msg + "\n")
        return 1
    # the realm reset chat (hearthd 0.147.0): as the real program says the server's sentence on a refused call
    if cmd == "wipe-local":
        s["records"] = []
        save(s)
        open(os.path.join(D, "wiped"), "w").close()
        out({"type": "wiped"}, rid)
        if not as_json:
            print("the chats on this terminal are erased. Run `setup` to set chat up again.")
        return 0
    if os.path.exists(os.path.join(D, "fake_reset")) and not os.path.exists(os.path.join(D, "wiped")) and cmd != "setup":
        msg = "POST conversations: 409 Chat has been reset. Set it up again."
        if as_json:
            out({"type": "error", "error": msg, "code": 5, "reason": "chat_reset_required"}, rid)
        else:
            sys.stderr.write("hearth-chat: " + msg + " (reason: chat_reset_required)\n")
        return 5
    if os.path.exists(os.path.join(D, "fake_old_store")) and not os.path.exists(os.path.join(D, "wiped")) and cmd not in ("setup", "status", "words"):
        msg = "the chat store here is from the alpha (words-locked): it is not migrated. hearth-cli chat wipe-local, then set up again"
        if as_json:
            out({"type": "error", "error": msg, "code": 5, "reason": "chat_reset_required"}, rid)
        else:
            sys.stderr.write("hearth-chat: " + msg + " (reason: chat_reset_required)\n")
        return 5
    if os.path.exists(os.path.join(D, "fake_no_key")) and not os.path.exists(os.path.join(D, "wiped")) and cmd not in ("setup", "status", "words"):
        msg = "this terminal's chat key is not in the keyring and not at /x/device.key: its chats cannot be opened. `hearth-cli chat wipe-local`, then set chat up again"
        if as_json:
            out({"type": "error", "error": msg, "code": 3, "reason": "device_key_missing"}, rid)
        else:
            sys.stderr.write("hearth-chat: " + msg + "\n")
        return 3
    if cmd in ("unlock", "lock", "lock-settings", "passcode-change"):
        text = f"`{cmd}` no longer exists: this terminal's chat is opened by its device key"
        out({"type": "deprecated", "command": cmd, "note": text}, rid)
        if not as_json:
            sys.stderr.write(text + "\n")
        return 0
    if cmd == "words":
        out({"type": "words", "words": ["one", "two", "three", "four"]}, rid)
        if not as_json:
            print("one two three four")
        return 0
    if cmd == "setup" and os.path.exists(os.path.join(D, "fake_old_client")):
        msg = "POST devices: 409 This version of chat is out of date: update the app, then set chat up again."
        if as_json:
            out({"type": "error", "error": msg, "code": 1, "reason": "error"}, rid)
        else:
            sys.stderr.write("hearth-chat: " + msg + "\n")
        return 1
    if cmd == "ls":
        out({"type": "conversation", "conversation": "G1", "name": "Lunch", "with": ["bob@example.com"], "unread": 0, "request": False, "active": True}, rid)
    elif cmd == "send":
        s["records"].append({"n": len(s["records"]) + 1, "kind": "text", "mine": True, "from": "ann@example.com", "text": text, "conversation": rest[0]})
        save(s)
        out({"type": "sent", "conversation": rest[0], "n": len(s["records"])}, rid)
        if not as_json:
            print("sent to Lunch")
    elif cmd == "read":
        for r in s["records"]:
            out(dict(r, type="record"), rid)
    elif cmd in ("sync", "wait"):
        if cmd == "wait":
            time.sleep(0.2)
        incoming(s, rid)
    elif cmd == "verify":
        n = "".join(str(i % 10) for i in range(60))
        out({"type": "safety", "address": rest[0], "number": n, "display": " ".join(n[i:i + 5] for i in range(0, 60, 5)), "qr": "hcsn1:" + n, "verified": "--mark" in rest}, rid)
    elif cmd == "setup" and not as_json:
        # as the real one: what alpha means, on standard error, then the work (the realm's round trips), then the result
        sys.stderr.write("What alpha means here: messages can be lost.\n")
        sys.stderr.flush()
        time.sleep(0.2)
        print("setup done (no words, no passcode: the key is kept in the keyring)")
    elif cmd == "status":
        key = "missing" if os.path.exists(os.path.join(D, "fake_no_key")) else "keyring"
        st = {"type": "status", "set_up": True, "format": 3, "old_format": False, "device_key": key, "reset_epoch": 1}
        if key != "missing":
            st.update({"address": "ann@example.com", "device": "dev1", "cursor": "c1.0", "generation": 7})
        if as_json:
            out(st, rid)
        else:
            print(f"chat store: format v3, open; chat key: {key}")
    else:
        out({"type": cmd, "args": rest}, rid)
        if not as_json:
            print(cmd + " done")
    return 0


def main():
    argv = sys.argv[1:]
    as_json = "--json" in argv
    token = None
    if "--token-fd" in argv:
        fd = int(argv[argv.index("--token-fd") + 1])
        with os.fdopen(fd) as f:
            token = f.read().strip()
    opts = ("--realm", "--account", "--api", "--ca", "--token-fd")
    words, i = [], 0
    while i < len(argv):
        if argv[i] in opts:
            i += 2
            continue
        if argv[i] == "--json":
            i += 1
            continue
        words.append(argv[i])
        i += 1
    text = None
    if words and words[0] in ("send", "name"):
        text = sys.stdin.read()
    log(argv=argv, token=token, notice_env=os.environ.get("HEARTH_CHAT_NO_ALPHA_NOTICE"), text=text, words=words)
    if words[0] != "serve":
        return command(words, token, text, None, as_json)
    out({"type": "ready", "version": "fake", "locked": False})
    for line in sys.stdin:
        req = json.loads(line)
        rid = req.get("id")
        op = req.get("op")
        if op == "token":
            token = req["token"]
            log(serve_token=token)
            continue
        if op == "quit":
            return 0
        s = state()
        if op in ("lock", "unlock"):
            out({"type": "deprecated", "op": op, "note": "the chat store has no lock any more (0.3.0)"}, rid)
        elif op == "status":
            command(["status"], token, None, rid, True)
        elif op == "cmd":
            log(serve_cmd=req["args"], text=req.get("text"))
            command(req["args"], token, req.get("text"), rid, True)
        out({"type": "done", "code": 0}, rid)
    return 0


if __name__ == "__main__":
    sys.exit(main())
