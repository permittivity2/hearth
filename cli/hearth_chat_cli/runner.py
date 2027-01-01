"""Running hearth-chat (the core's binary) for hearth-cli: every byte of crypto stays in Rust; this side hands over the
profile and the token and shows what comes back.

**How the token travels** (decided for M1, docs/chat.md "hearth-cli chat"): hearth-cli keeps the profile's tokens
(~/.config/hearth-cli/tokens/<realm>.json, 0600) and refreshes them; for each run of hearth-chat it writes the current
access token into a fresh pipe and hands the child the read end (`--token-fd N`, inherited by that child alone). The
token is never on a command line (ps shows those), never in the environment (inherited by every grandchild, readable in
/proc/<pid>/environ for the process's lifetime), never in a second file. A long-running hearth-chat (`serve`) gets a
refreshed token as a `token` line on its standard input when it answers `unauthorized`. hearth-chat never reads
hearth-cli's token file itself: one owner refreshes the tokens, so two programs never race to spend a refresh token.

**The passcode** is never seen here: hearth-chat asks at the terminal (/dev/tty, echo off) or reads the descriptor or
the 0600 file the person named (--passcode-fd / --passcode-file are passed through as they are).

**Message text** goes to the child on standard input (send, name) or in a serve request, never as an argument.
"""

import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone

ALPHA_NOTICE = "Hearth Chat is alpha software. Use it at your own risk: messages can be lost, and it can change or break without notice."
NO_NOTICE_ENV = "HEARTH_CHAT_NO_ALPHA_NOTICE"
PACKAGE = "hearth-chat"

# hearthd 0.147.0 (chat release 1, the alpha reset): the realm answers 409 {code: "chat_reset_required"} with one of these two
# sentences (docs/chat.md "The reset at upgrade"). hearth-chat says the server's sentence in its error line, so that is what
# is matched here; a hearth-chat that reports `reason: chat_reset_required` itself is matched too.
RESET = "Chat has been reset. Set it up again."
OUT_OF_DATE = "This version of chat is out of date: update the app, then set chat up again."
RESET_REASON = "chat_reset_required"


def is_reset(text="", reason=""):
    """Is this error line (or its reason) the realm saying chat was reset (or that this client is too old to set up)?"""
    return reason == RESET_REASON or (RESET in (text or "")) or (OUT_OF_DATE in (text or ""))


def reset_error(text="", setting_up=False):
    """The ChatError for a reset. A device the realm no longer knows (`RESET`) wipes its local chats and sets up again; a
    register refused as out of date is a hearth-chat that does not send `setup_epoch`: nothing to wipe, update it."""
    if setting_up or OUT_OF_DATE in (text or ""):
        return ChatError("this hearth-chat is out of date for this realm (it does not send setup_epoch, which hearthd 0.147.0 requires): "
                         "update the hearth-chat package, then run: hearth-cli chat setup", 4, RESET_REASON)
    return ChatError(RESET, 3, RESET_REASON)


class ChatError(Exception):
    def __init__(self, message, code=1, reason="error"):
        super().__init__(message)
        self.message, self.code, self.reason = message, code, reason


# where the package hearth-chat puts the program: off PATH, because /usr/bin/hearth-chat is hearthd's relay daemon
LIBEXEC = "/usr/libexec/hearth-chat/hearth-chat"


def _native(path):
    """A compiled program (ELF), not a script: hearthd's /usr/bin/hearth-chat is a Perl daemon of the same name."""
    try:
        with open(path, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def binary():
    """The hearth-chat program: HEARTH_CHAT_BIN (tests, a build from source), else the package's in /usr/libexec, else
    one on PATH that is the chat core's program (never hearthd's relay daemon, which has the same name)."""
    b = os.environ.get("HEARTH_CHAT_BIN")
    if not b:
        for c in (LIBEXEC, shutil.which("hearth-chat")):
            if c and os.access(c, os.X_OK) and _native(c):
                b = c
                break
    if not b:
        raise ChatError(f"the chat core's program is not installed: sudo apt install {PACKAGE}", 2)
    return b


def notice(as_json, err=None):
    """The one-line alpha notice on standard error (not with -j, not with HEARTH_CHAT_NO_ALPHA_NOTICE=1)."""
    if as_json or os.environ.get(NO_NOTICE_ENV) == "1":
        return False
    (err or sys.stderr).write(ALPHA_NOTICE + "\n")
    return True


def _expiring(tokens, margin=120):
    until = (tokens or {}).get("expires_at")
    if not isinstance(until, str):
        return False
    try:
        t = datetime.strptime(until, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    return (t - datetime.now(timezone.utc)).total_seconds() < margin


class Chat:
    """One profile's device: the realm, the account, the API, the token (from ctx.session())."""

    def __init__(self, ctx, args=None):
        self.ctx = ctx
        self.session = ctx.session()
        if not self.session.tokens:
            raise ChatError("not signed in: hearth-cli login <email>", 2)
        entry = ctx.entry or {}
        self.realm = ctx.profile
        self.account = (self.session.tokens.get("email") or entry.get("email") or "").lower()
        if not self.account:
            raise ChatError("the profile names no account: hearth-cli login <email>", 2)
        self.api = entry["api"].rstrip("/") + "/api/v1"
        self.ca = entry.get("ca")
        self.passcode_fd = getattr(args, "passcode_fd", None) if args else None
        self.passcode_file = getattr(args, "passcode_file", None) if args else None
        self.new_passcode_fd = getattr(args, "new_passcode_fd", None) if args else None
        self.new_passcode_file = getattr(args, "new_passcode_file", None) if args else None

    def token(self, fresh=False):
        if fresh or _expiring(self.session.tokens):
            new = self.session._refresh()
            if not new:
                raise ChatError("signed out: hearth-cli login", 2)
        return self.session.tokens["token"]

    def argv(self, json_mode, token_fd=None, passcode=True):
        a = [binary()]
        if json_mode:
            a.append("--json")
        a += ["--realm", self.realm, "--account", self.account, "--api", self.api]
        if self.ca:
            a += ["--ca", self.ca]
        if token_fd is not None:
            a += ["--token-fd", str(token_fd)]
        if passcode:
            if self.passcode_fd is not None:
                a += ["--passcode-fd", str(self.passcode_fd)]
            if self.passcode_file:
                a += ["--passcode-file", self.passcode_file]
        if self.new_passcode_fd is not None:
            a += ["--new-passcode-fd", str(self.new_passcode_fd)]
        if self.new_passcode_file:
            a += ["--new-passcode-file", self.new_passcode_file]
        # tests only (the sandbox proof): a resolver override, the minimum key derivation, another data directory -- read
        # only when HEARTH_CHAT_TEST=1 says this is a test, so nothing in a person's environment can add arguments to the
        # program that holds their keys
        extra = os.environ.get("HEARTH_CHAT_EXTRA_ARGS") if os.environ.get("HEARTH_CHAT_TEST") == "1" else None
        if extra:
            a += extra.split()
        return a

    def _fds(self, token_r):
        fds = [token_r]
        for fd in (self.passcode_fd, self.new_passcode_fd):
            if fd is not None:
                fds.append(int(fd))
        return tuple(fds)

    def env(self):
        e = dict(os.environ)
        e[NO_NOTICE_ENV] = "1"      # hearth-cli says it once itself (setup's explanation is the child's, never silenced)
        return e

    def run(self, words, text=None, json_mode=False, capture=False, retry=True):
        """One run of hearth-chat. Its standard output goes to ours (capture=False) or comes back as JSON objects
        (capture=True); its errors are said on standard error. Answers (exit code, [objects])."""
        tok = self.token()
        r, w = os.pipe()
        os.write(w, (tok + "\n").encode())
        os.close(w)
        # what we said so far (the alpha notice) goes out before anything of the child's
        for f in (sys.stdout, sys.stderr):
            f.flush()
        try:
            p = subprocess.Popen(self.argv(json_mode or capture, token_fd=r) + list(words), pass_fds=self._fds(r),
                                 stdin=(subprocess.PIPE if text is not None else subprocess.DEVNULL if capture else None),
                                 stdout=subprocess.PIPE if (capture or json_mode) else None, stderr=subprocess.PIPE, env=self.env())
        finally:
            os.close(r)
        # the child's standard error is said as it comes (setup's explanation before its result, when the two streams
        # share a terminal or a file), but for the line of a refused token: that run is made again with a fresh one, and
        # the line is said only if the second run is refused too
        held = []
        reset_lines = []

        def relay():
            for raw in iter(p.stderr.readline, b""):
                line = raw.decode(errors="replace")
                if is_reset(line):
                    reset_lines.append(line)
                if "unauthorized: the API refused the token" in line and retry:
                    held.append(line)
                    continue
                sys.stderr.write(line)
                sys.stderr.flush()

        t = threading.Thread(target=relay, daemon=True)
        t.start()
        fed = None
        if text is not None:
            def feed():
                try:
                    p.stdin.write(text.encode())
                    p.stdin.close()
                except (BrokenPipeError, OSError):
                    pass
            fed = threading.Thread(target=feed, daemon=True)
            fed.start()
        echoed = []
        if json_mode and not capture:
            # a JSON run is said as it comes, and watched for the realm's reset on the way
            def echo():
                for raw in iter(p.stdout.readline, b""):
                    sys.stdout.write(raw.decode(errors="replace"))
                    sys.stdout.flush()
                    echoed.append(raw)
            et = threading.Thread(target=echo, daemon=True)
            et.start()
            out = b""
            p.wait()
            et.join()
            out = b"".join(echoed)
            capture_view = True
        else:
            out = p.stdout.read() if capture else b""
            capture_view = capture
        p.wait()
        t.join()
        if fed:
            fed.join()
        p.stderr.close()
        if capture or json_mode:
            p.stdout.close()
        objs = []
        if capture_view:
            for line in out.decode(errors="replace").splitlines():
                if line.startswith("{"):
                    try:
                        objs.append(json.loads(line))
                    except ValueError:
                        pass
        unauthorized = bool(held) or (capture and any(o.get("reason") == "unauthorized" for o in objs))
        if unauthorized and retry:
            self.token(fresh=True)
            return self.run(words, text=text, json_mode=json_mode, capture=capture, retry=False)
        for line in held:
            sys.stderr.write(line)
        # the realm reset chat (or does not know this device any more): the caller wipes and says so; a reset seen while
        # `setup` runs means this hearth-chat is too old for the realm (nothing was made here to wipe)
        if p.returncode and (reset_lines or any(is_reset(o.get("error", ""), o.get("reason", "")) for o in objs if o.get("type") == "error")):
            text = (reset_lines[0] if reset_lines else "") or next((o.get("error", "") for o in objs if o.get("type") == "error"), "")
            raise reset_error(text, setting_up=bool(words) and words[0] == "setup")
        return p.returncode, objs

    def query(self, words, text=None):
        """A run whose JSON objects come back; an error line becomes a ChatError."""
        code, objs = self.run(words, text=text, capture=True)
        for o in objs:
            if o.get("type") == "error":
                raise ChatError(o.get("error") or "hearth-chat failed", o.get("code") or code or 1, o.get("reason") or "error")
        if code:
            raise ChatError(f"hearth-chat ended with {code}", code)
        return objs


class Serve:
    """A hearth-chat serve process: one device kept open (interactive, watch). Requests go in as JSON lines; a reader
    thread files the answers by request id; lines with no id (a lock said by the program) go to `events`."""

    def __init__(self, chat, stderr=None):
        self.chat = chat
        self.lock = threading.Lock()
        self.wlock = threading.Lock()
        self.next_id = 0
        self.answers = {}
        self.events = queue.Queue()
        self.p = subprocess.Popen(chat.argv(True, passcode=True) + ["serve"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=stderr, pass_fds=tuple(int(f) for f in (chat.passcode_fd,) if f is not None), env=chat.env())
        self._send({"op": "token", "token": chat.token()})
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.ready = threading.Event()
        self.ready_line = None
        self.reader.start()

    def _send(self, obj):
        with self.wlock:
            try:
                self.p.stdin.write((json.dumps(obj) + "\n").encode())
                self.p.stdin.flush()
            except (BrokenPipeError, ValueError):
                raise ChatError("hearth-chat ended")

    def _read(self):
        for raw in self.p.stdout:
            try:
                o = json.loads(raw)
            except ValueError:
                continue
            if o.get("type") == "ready":
                self.ready_line = o
                self.ready.set()
                continue
            rid = o.get("id")
            if rid is None:
                self.events.put(o)
                continue
            with self.lock:
                self.answers.setdefault(rid, queue.Queue()).put(o)
        self.ready.set()
        self.events.put({"type": "exited"})

    def wait_ready(self, timeout=120):
        self.ready.wait(timeout)
        return self.ready_line

    def request(self, op, args=None, text=None, on_event=None, retry=True):
        """Send one request and collect its answer lines until done/error. Answers (code, [lines], error or None)."""
        with self.lock:
            self.next_id += 1
            rid = self.next_id
            q = self.answers.setdefault(rid, queue.Queue())
        req = {"id": rid, "op": op}
        if args is not None:
            req["args"] = list(args)
        if text is not None:
            req["text"] = text
        self._send(req)
        lines = []
        while True:
            try:
                o = q.get(timeout=1)
            except queue.Empty:
                if self.p.poll() is not None:
                    return 1, lines, {"error": "hearth-chat ended", "reason": "error"}
                continue
            if o.get("type") == "done":
                return o.get("code", 0), lines, None
            if o.get("type") == "error":
                if is_reset(o.get("error", ""), o.get("reason", "")):
                    raise reset_error(o.get("error", ""))
                if o.get("reason") == "unauthorized" and retry:
                    self._send({"op": "token", "token": self.chat.token(fresh=True)})
                    return self.request(op, args, text, on_event, retry=False)
                return o.get("code", 1), lines, o
            if o.get("type") == "locked":
                self.events.put(o)
                continue
            lines.append(o)
            if on_event:
                on_event(o)

    def cmd(self, *words, text=None, on_event=None):
        return self.request("cmd", words, text=text, on_event=on_event)

    def close(self, timeout=5):
        """Quit hearth-chat: a quit line, then the end of its input; one still busy (a long poll) after `timeout`
        seconds is terminated (its state is on disk after every request)."""
        try:
            self._send({"op": "quit"})
            self.p.stdin.close()
        except (OSError, ValueError, ChatError):
            pass
        try:
            self.p.wait(timeout)
        except subprocess.TimeoutExpired:
            self.p.terminate()
            try:
                self.p.wait(3)
            except subprocess.TimeoutExpired:
                self.p.kill()


def wait_backoff(attempt):
    """1, 2, 4 ... 60 s (with a little jitter): the reconnect delay of the live connection."""
    import random
    return min(60, 2 ** min(attempt, 6)) * (0.8 + random.random() * 0.4)


def sleep(s):
    time.sleep(s)
