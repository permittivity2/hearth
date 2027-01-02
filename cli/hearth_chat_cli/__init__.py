"""hearth_chat_cli: `hearth-cli chat` with the chat core (package python3-hearth-chat; docs/chat.md "hearth-cli chat").

hearth-cli calls register(chat_subparsers, ids=..., prog="hearth-cli") when this module is importable; every command
added here sets func(args, ctx) like hearth-cli's own. They drive hearth-chat (package hearth-chat, the core's Rust
binary) so every byte of crypto stays in Rust: see runner.py for how the token travels. Since hearth-chat 0.3.0 there is no
passcode and no lock: the terminal's chat store is opened by a device key (the keyring, or a 0600 file). Message text is
shown on the terminal only: never in a log, an error, a window title.
"""

import argparse
import json
import os
import sys
import threading
import queue

from . import qr, runner
from .runner import ALPHA_NOTICE, Chat, ChatError, Serve, notice  # noqa: F401 (ALPHA_NOTICE: one constant, re-exported)

__all__ = ["register", "ALPHA_NOTICE"]

# the generated `chat requests` group is replaced by the core's (it answers on this device and on the server)
OWNS = ("requests",)

# the commands gone with the passcode (hearth-chat 0.3.0): they stay so a script does not break -- a note, exit 0, nothing done
GONE = {
    "unlock": "chat on this terminal opens by itself (its device key), so there is nothing to unlock",
    "lock": "chat on this terminal has no lock any more (its device key opens it), so there is nothing to lock",
    "lock-settings": "chat on this terminal has no lock settings any more (no unlock window, no wipe after wrong tries)",
    "passcode": "chat has no passcode any more: nothing is typed to set it up or open it",
}
GONE_TAIL = "A stronger protection, the Vault, comes later."


def _quiet(p):
    """The options of the passcode days, accepted and ignored so an old script does not break (hidden from --help)."""
    for o, kw in (("--passcode-fd", {"type": int}), ("--passcode-file", {}), ("--new-passcode-fd", {"type": int}), ("--new-passcode-file", {}),
                  ("--window", {}), ("--wipe-after", {})):
        p.add_argument(o, help=argparse.SUPPRESS, dest="ignored_" + o.lstrip("-").replace("-", "_"), **kw)
    return p


def register(sub, ids=None, prog="hearth-cli"):
    ids = set(ids or ())
    add = lambda name, help, **kw: _quiet(sub.add_parser(name, help=help, description=kw.pop("description", help), **kw))  # noqa: E731

    p = add("setup", "make this terminal a chat device: nothing is asked (a key is made and kept in the keyring, or in a 0600 file without one; "
                     "--join for a further device of yours). Without --join on an account that has chat already: a new identity, and your devices of the earlier setup are removed")
    p.add_argument("--label", metavar="<name>", help="what your other devices call this one (default: the host name)")
    p.add_argument("--join", action="store_true", help="a further device of an account that has one: prints the line to approve it with")
    p.set_defaults(func=cmd_setup)

    add("status", "this terminal's chat: set up or not, and where its key is kept (keyring, file or missing)").set_defaults(func=simple("status"))
    for word in ("unlock", "lock", "lock-settings"):
        add(word, f"gone since hearth-chat 0.3.0 (answers with a note, exit 0): {GONE[word]}").set_defaults(func=gone(word))
    p = add("passcode", "gone since hearth-chat 0.3.0 (answers with a note, exit 0): chat has no passcode")
    p.add_argument("action", nargs="?", choices=["change"], help="change (ignored)")
    p.set_defaults(func=gone("passcode"))
    p = add("start-again", "the chat key of this terminal is lost or does not open its chats and you have no other device: erase the chats on this terminal, then set up again (hearth-cli chat setup)")
    p.add_argument("--yes", action="store_true", help="do not ask")
    p.set_defaults(func=cmd_start_again)
    add("wipe-local", "erase the chats on this terminal (and its key) without asking, without opening them; then: hearth-cli chat setup").set_defaults(func=simple("wipe-local"))
    add("words", "four new words, made by the core, with a recovery sheet for this account (for the Vault; chat setup does not use them; "
                 "prints them: run it where nobody watches)").set_defaults(func=simple("words"))

    p = add("ls", "your conversations: unread counts, requests, verified people")
    p.add_argument("--offline", action="store_true", help="from this device only, no sync")
    p.set_defaults(func=cmd_ls)
    p = add("requests", "conversations from people you have not chatted with (also: requests accept|decline|block <conversation>)")
    p.add_argument("action", nargs="?", choices=["ls", "accept", "decline", "block"], default="ls", help="ls (the default), accept, decline or block")
    p.add_argument("conversation", nargs="?", metavar="<conversation>", help="for accept, decline, block")
    p.set_defaults(func=cmd_requests)
    for word, about in (("accept", "accept a message request (replying accepts too)"), ("decline", "decline a message request: it goes from this device; the sender is not told"),
                        ("block", "decline a message request and block its starter (not told)")):
        p = add(word, about)
        p.add_argument("conversation", metavar="<conversation>")
        p.set_defaults(func=answer(word))

    p = add("new", "start a conversation: one address is one-to-one, several a group (50 people at most)")
    p.add_argument("addresses", nargs="+", metavar="<address>")
    p.add_argument("--name", metavar="<name>", help="the group's name (it travels encrypted)")
    p.set_defaults(func=cmd_new)
    p = add("send", "send a message: the text as arguments, or '-' (or nothing) for standard input")
    p.add_argument("to", metavar="<conversation|address>", help="a conversation's id, a prefix of it (4+), its name, or an address (the one-to-one conversation)")
    p.add_argument("text", nargs="*", metavar="<text>", help="the message; '-' or none: standard input")
    p.add_argument("--reply", metavar="<message-id>", help="a reply to this message")
    p.set_defaults(func=cmd_send)
    p = add("read", "print a conversation (from this device's encrypted store, after a sync) and mark it read")
    p.add_argument("conversation", metavar="<conversation>")
    p.add_argument("--since", type=int, metavar="<n>", help="only after record n")
    p.add_argument("--limit", type=int, metavar="<n>", help="the last n records (30 by default)")
    p.add_argument("--follow", action="store_true", help="keep printing as messages come")
    p.add_argument("--offline", action="store_true", help="no sync first")
    p.set_defaults(func=cmd_read)
    p = add("watch", "print new messages as they come (live connection, long polls when it is down)")
    p.add_argument("--quiet", action="store_true", help="content-free: only which conversation has something new")
    p.set_defaults(func=cmd_watch)
    p = add("verify", "a person's safety number (and its QR code); compare it with theirs, then --mark")
    p.add_argument("address", metavar="<address>")
    p.add_argument("--mark", action="store_true", help="they match: mark the person verified")
    p.add_argument("--accept-new-identity", action="store_true", help="their identity key changed and you accept the new one")
    p.add_argument("--no-qr", action="store_true", help="the digits and the QR text only")
    p.set_defaults(func=cmd_verify)

    p = add("members", "the people in a conversation (and their devices); old devices of someone who set chat up again are shown apart")
    p.add_argument("conversation", metavar="<conversation>")
    p.set_defaults(func=passthrough("members", ("conversation",)))
    p = add("remove-stale", "take out of a conversation the old devices of people who set chat up again (not on their signed device list)")
    p.add_argument("conversation", metavar="<conversation>")
    p.set_defaults(func=passthrough("remove-stale", ("conversation",)))
    p = add("add", "add people to a group")
    p.add_argument("conversation", metavar="<conversation>")
    p.add_argument("addresses", nargs="+", metavar="<address>")
    p.set_defaults(func=passthrough("add", ("conversation", "addresses")))
    p = add("remove", "remove people from a group (every device of theirs)")
    p.add_argument("conversation", metavar="<conversation>")
    p.add_argument("addresses", nargs="+", metavar="<address>")
    p.set_defaults(func=passthrough("remove", ("conversation", "addresses")))
    p = add("leave", "leave a conversation")
    p.add_argument("conversation", metavar="<conversation>")
    p.set_defaults(func=passthrough("leave", ("conversation",)))
    p = add("name", "name a conversation (the name travels encrypted)")
    p.add_argument("conversation", metavar="<conversation>")
    p.add_argument("name", nargs="+", metavar="<name>")
    p.set_defaults(func=cmd_name)

    p = add("devices", "your chat devices; devices approve <id> <key> puts a new one on your list; devices remove <id>")
    p.add_argument("action", nargs="?", choices=["ls", "approve", "remove"], default="ls")
    p.add_argument("device", nargs="?", metavar="<device-id>")
    p.add_argument("key", nargs="?", metavar="<key>", help="approve: the key the new device printed")
    p.add_argument("--label", metavar="<name>", help="approve: what to call it")
    p.set_defaults(func=cmd_devices)

    p = add("interactive", "the terminal chat: conversations left, the thread right, the composer below (Ctrl-L redraws)")
    p.set_defaults(func=cmd_interactive)
    return sub


def man_entries():
    """(usage, help) of every command register() adds, for hearth-cli(1)'s CHAT section (cli/mkman.py)."""
    ap = argparse.ArgumentParser(prog="hearth-cli chat")
    sub = ap.add_subparsers()
    register(sub)
    out = []
    for name, p in sub.choices.items():
        usage = p.format_usage().replace("usage: ", "").strip()
        usage = " ".join(usage.split())
        out.append((usage, p.description or ""))
    return out


# ---- helpers -----------------------------------------------------------------------------------------------------------

def _fail(e, as_json):
    if as_json:
        sys.stderr.write(json.dumps({"error": e.message}) + "\n")
    else:
        sys.stderr.write(f"hearth-cli: chat: {e.message}\n")
    return e.code or 1


def _start_again(args, ctx):
    """Erase the chats on this terminal without opening them (hearth-chat wipe-local: the store and the device key)."""
    try:
        Chat(ctx, args).run(["wipe-local"], json_mode=bool(getattr(args, "json", False)), retry=False)
    except ChatError:
        pass


def guarded(f):
    def run(args, ctx):
        try:
            return f(args, ctx)
        except ChatError as e:
            if e.reason == runner.RESET_REASON and e.code == runner.RESET_CODE:
                # the realm reset chat (copy deck 9.5), or the store here is an old one: the chats here are gone from the
                # realm's side too, so erase them here and lead to the one-step setup
                _start_again(args, ctx)
                e = ChatError(f"{runner.RESET} Run: hearth-cli chat setup", runner.RESET_CODE, runner.RESET_REASON)
            return _fail(e, getattr(args, "json", False))
    run.__name__ = f.__name__
    return run


def _run(args, ctx, words, text=None):
    chat = Chat(ctx, args)
    code, _ = chat.run(words, text=text, json_mode=bool(getattr(args, "json", False)))
    return code


def simple(word):
    return guarded(lambda args, ctx: _run(args, ctx, [word]))


def passthrough(word, fields):
    def f(args, ctx):
        words = [word]
        for k in fields:
            v = getattr(args, k)
            words += v if isinstance(v, list) else [v]
        return _run(args, ctx, words)
    return guarded(f)


def answer(word):
    return guarded(lambda args, ctx: _run(args, ctx, [word, args.conversation]))


# ---- the commands --------------------------------------------------------------------------------------------------------

def gone(word):
    """unlock, lock, lock-settings, passcode: no lock any more (hearth-chat 0.3.0). A note, exit 0, nothing run."""
    def f(args, ctx):
        text = f"hearth-cli chat {word}: {GONE[word]}. {GONE_TAIL}"
        if getattr(args, "json", False):
            print(json.dumps({"type": "deprecated", "command": word, "note": text}), flush=True)
        else:
            sys.stderr.write(text + "\n")
        return 0
    f.__name__ = "cmd_" + word.replace("-", "_")
    return f


@guarded
def cmd_setup(args, ctx):
    words = ["setup"]
    if getattr(args, "label", None):
        words += ["--label", args.label]
    if args.join:
        words.append("--join")
    notice(args.json)
    return _run(args, ctx, words)


@guarded
def cmd_start_again(args, ctx):
    # the terminal's chat key is lost or does not open its store, and there is no other device to get the chats from
    TEXT = "This erases the chats on this terminal (the ones on your other devices stay) and you set chat up again."
    if not args.yes:
        if not sys.stdin.isatty():
            raise ChatError("start-again asks for a yes at the terminal: add --yes to do it here", 2)
        sys.stderr.write(TEXT + "\nErase the chats on this terminal? [y/N] ")
        sys.stderr.flush()
        if sys.stdin.readline().strip().lower() not in ("y", "yes"):
            raise ChatError("nothing erased", 1)
    return _run(args, ctx, ["wipe-local"])


@guarded
def cmd_ls(args, ctx):
    return _run(args, ctx, ["ls"] + (["--offline"] if args.offline else []))


@guarded
def cmd_requests(args, ctx):
    if args.action == "ls":
        return _run(args, ctx, ["requests"])
    if not args.conversation:
        raise ChatError(f"requests {args.action} <conversation>", 2)
    return _run(args, ctx, [args.action, args.conversation])


@guarded
def cmd_new(args, ctx):
    notice(args.json)
    words = ["new"] + args.addresses
    if args.name:
        words += ["--name", args.name]
    return _run(args, ctx, words)


def _text(parts):
    if parts and parts != ["-"]:
        return " ".join(parts)
    if sys.stdin.isatty():
        sys.stderr.write("(type the message, then Ctrl-D)\n")
    t = sys.stdin.read().rstrip("\n")
    if not t.strip():
        raise ChatError("no message: give the text, or pipe it in", 2)
    return t


@guarded
def cmd_send(args, ctx):
    notice(args.json)
    text = _text(args.text)
    words = ["send", args.to] + (["--reply", args.reply] if args.reply else [])
    return _run(args, ctx, words, text=text)


@guarded
def cmd_name(args, ctx):
    return _run(args, ctx, ["name", args.conversation], text=" ".join(args.name))


@guarded
def cmd_read(args, ctx):
    words = ["read", args.conversation]
    if args.since is not None:
        words += ["--since", str(args.since)]
    if args.limit is not None:
        words += ["--limit", str(args.limit)]
    if args.offline:
        words.append("--offline")
    if not args.follow:
        return _run(args, ctx, words)
    return follow(args, ctx, words)


def _print_record(r, as_json):
    from .tui import UI
    if as_json:
        print(json.dumps(r), flush=True)
    else:
        print(UI._line(r), flush=True)


def follow(args, ctx, words):
    """read --follow: the history once, then the new records as the live connection (or a long poll) brings them --
    the same connection rule as watch and interactive."""
    chat = Chat(ctx, args)
    recs = [o for o in chat.query(words) if o.get("type") == "record"]
    for r in recs:
        _print_record(r, args.json)
    if not recs:
        conv = None
    else:
        conv = recs[-1].get("conversation")
    last = max([r.get("n") or 0 for r in recs] + [args.since or 0])
    s = start_serve(chat)
    stop, wakes = threading.Event(), queue.Queue()
    try:
        if conv is None:        # an empty conversation: its id from the list
            _, lines, _ = s.cmd("ls", "--offline")
            conv = next((o["conversation"] for o in lines if o.get("type") == "conversation" and (o["conversation"] == args.conversation
                         or o["conversation"].startswith(args.conversation) or o.get("name") == args.conversation)), args.conversation)
        wake_thread(chat, s, wakes, stop)
        while True:
            try:
                w = wakes.get(timeout=1)
            except queue.Empty:
                continue
            if w in ("live", "reconnecting", "polling", "connecting"):
                if not args.json:
                    sys.stderr.write(f"({w})\n")
                continue
            _, lines, err = s.cmd("read", conv, "--since", str(last), *([] if w == "wake" else ["--offline"]))
            if err:
                raise ChatError(err.get("error") or "hearth-chat failed", err.get("code") or 1, err.get("reason") or "error")
            for r in lines:
                if r.get("type") == "record":
                    _print_record(r, args.json)
                    last = max(last, r.get("n") or 0)
    except KeyboardInterrupt:
        return 0
    finally:
        stop.set()
        s.close(timeout=2)


@guarded
def cmd_verify(args, ctx):
    chat = Chat(ctx, args)
    words = ["verify", args.address] + (["--mark"] if args.mark else []) + (["--accept-new-identity"] if args.accept_new_identity else [])
    objs = chat.query(words)
    s = next((o for o in objs if o.get("type") == "safety"), None)
    if not s:
        raise ChatError(f"no safety number for {args.address}")
    if args.json:
        print(json.dumps(s))
        return 0
    for o in objs:
        if o.get("type") == "identity-changed":
            print(f"The safety number with {o['address']} changed: their identity key is new." + ("" if o.get("accepted") else " Nothing is sent to them until you accept it (--accept-new-identity)."))
    print(f"Safety number with {s['address']}:")
    groups = s["display"].split()
    for i in range(0, len(groups), 4):
        print("    " + "  ".join(groups[i:i + 4]))
    if not args.no_qr:
        print()
        for line in qr.lines(s["qr"]):
            print("  " + line)
    print(f"\nQR text: {s['qr']}")
    print("Verified." if s.get("verified") else f"Compare it with theirs (in person, or on a call you trust). When they match: hearth-cli chat verify {s['address']} --mark")
    return 0


@guarded
def cmd_devices(args, ctx):
    if args.action == "ls":
        return _run(args, ctx, ["devices"])
    if not args.device:
        raise ChatError(f"devices {args.action} <device-id>", 2)
    if args.action == "approve":
        if not args.key:
            raise ChatError("devices approve <device-id> <key> (the new device printed both)", 2)
        return _run(args, ctx, ["approve", args.device, args.key] + (["--label", args.label] if args.label else []))
    return _run(args, ctx, ["revoke", args.device])


# ---- watch and interactive: one serve process, woken by the live connection ------------------------------------------------

def start_serve(chat, as_json=False):
    s = Serve(chat)
    ready = s.wait_ready()
    if ready is None:
        s.close()
        raise ChatError("hearth-chat did not start")
    st = _status(s)
    if not st.get("set_up"):
        s.close()
        raise ChatError("this terminal is no chat device yet: hearth-cli chat setup", 2)
    if st.get("device_key") == "missing" or not st.get("address"):
        # the store is there but this terminal's key does not open it (or is gone): every call would say so
        s.close()
        raise ChatError("this terminal's chat key is missing or does not open its chats: hearth-cli chat start-again", 3, "device_key_missing")
    return s


def _status(s):
    _, lines, _ = s.request("status")
    return next((o for o in lines if o.get("type") == "status"), {})


def wake_thread(chat, s, wakes, stop, poll_timeout=25):
    """Keeps the live connection (live.Supervisor: the 60 s watchdog, back-off, SIGCONT) and puts into `wakes`:
    "wake" when something may be new, ("events", lines) when a long poll brought and took them, and the state
    "live" | "reconnecting" | "polling" when it changes."""
    import signal
    from .live import Live, Supervisor

    def connect():
        st = _status(s)
        if not st.get("device"):
            raise ValueError("no device")
        return Live(chat.realm, chat.token(), st["device"], st.get("cursor"), ca=chat.ca, connect=os.environ.get("HEARTH_CHAT_LIVE_CONNECT")).open()

    def poll(seconds):
        code, lines, err = s.cmd("wait", "--timeout", str(min(poll_timeout, seconds)))
        if lines:
            wakes.put(("events", lines))
        if err:
            stop.wait(min(seconds, 5))

    def refused():
        try:
            chat.token(fresh=True)
        except ChatError:
            stop.set()

    state = {"v": None}

    def on_state(v):
        if v != state["v"]:
            state["v"] = v
            wakes.put(v)

    sup = Supervisor(connect, lambda: wakes.put("wake"), on_state, poll, stop, on_refused=refused)
    try:
        # a resume from suspend (Ctrl-Z then fg, a laptop waking): the old connection is likely dead, reconnect now
        signal.signal(signal.SIGCONT, lambda *_: sup.kick())
    except ValueError:
        pass        # not the main thread (tests)
    t = threading.Thread(target=sup.run, daemon=True)
    t.start()
    return sup


@guarded
def cmd_watch(args, ctx):
    notice(args.json)
    chat = Chat(ctx, args)
    s = start_serve(chat, args.json)
    names = _names(s)
    stop, wakes = threading.Event(), queue.Queue()

    def show(o):
        if o.get("type") not in ("message", "joined", "members", "removed", "named"):
            return
        c = o.get("conversation", "")
        if o.get("type") == "named":
            names[c] = o.get("name") or names.get(c, "")
        if args.json:
            if args.quiet:
                o = {k: v for k, v in o.items() if k not in ("text", "name", "id")}
            print(json.dumps(o), flush=True)
            return
        label = names.get(c) or c[:8]
        if args.quiet:
            if o.get("type") == "message":
                print(f"new message in {c}", flush=True)
            return
        if o.get("type") == "message":
            print(f"[{label}] {o.get('from')}: {o.get('text', '')}", flush=True)
        elif o.get("type") == "joined":
            print(f"[{label}] {o.get('from')} added you" + (" (a message request: hearth-cli chat accept " + c + ")" if o.get("request") else ""), flush=True)
        elif o.get("type") == "removed":
            print(f"[{label}] this device is no longer in the conversation", flush=True)

    try:
        s.cmd("sync", on_event=show)
        wake_thread(chat, s, wakes, stop)
        while True:
            try:
                w = wakes.get(timeout=1)
            except queue.Empty:
                w = None
            try:
                ev = s.events.get_nowait()
            except queue.Empty:
                ev = None
            if ev and ev.get("type") == "exited":
                raise ChatError("hearth-chat ended")
            if w in ("live", "reconnecting", "polling", "connecting"):
                if not args.json:
                    sys.stderr.write(f"({w})\n")
            elif w == "wake":
                s.cmd("sync", on_event=show)
            elif isinstance(w, tuple):
                for o in w[1]:
                    show(o)
    except KeyboardInterrupt:
        return 0
    finally:
        stop.set()
        s.close(timeout=2)


def _names(s):
    _, lines, _ = s.cmd("ls", "--offline")
    return {o["conversation"]: o.get("name") or "" for o in lines if o.get("type") == "conversation"}


@guarded
def cmd_interactive(args, ctx):
    from . import tui
    return tui.run(Chat(ctx, args), as_json=args.json)
