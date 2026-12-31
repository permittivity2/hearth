"""hearth-cli chat interactive: the terminal chat in curses (standard library; works over ssh, no mouse).

    +-- conversations --+-- the thread -------------------------------------------+
    | > Lunch crew   2  |  12  ann@example.com: see you at noon                    |
    |   bob@...         |  13  you: on my way                                      |
    +-------------------+----------------------------------------------------------+
    | > composer                                                                   |
    | realm . account . live . alpha                                  Ctrl-L lock  |

Keys: Enter sends (or runs a /command), Up/Down or Ctrl-P/Ctrl-N another conversation, PgUp/PgDn the thread's
history, Tab moves between the list and the composer, Esc clears the composer, Ctrl-L locks now, Ctrl-Q quits.
Commands: /new ADDRESS... , /accept, /decline, /block, /members, /remove-stale, /verify, /leave, /name NAME, /add ADDRESS...,
/help, /quit. A resize redraws. Message text is drawn on the screen only: never in the terminal's title, a log or an
error line. Locking clears the screen and drops every message this process held; unlocking asks the passcode at the
terminal (hearth-chat asks it itself, the screen suspended).
"""

import curses
import queue
import sys
import textwrap
import threading
import time

from .runner import ChatError, notice

HELP = "/new ADDR.. /add ADDR.. /accept /decline /block /members /remove-stale /verify /leave /name NAME /quit   Ctrl-L lock  Ctrl-Q quit"


class UI:
    def __init__(self, chat, serve, wakes, stop):
        self.chat, self.s, self.wakes, self.stop = chat, serve, wakes, stop
        self.convs = []
        self.sel = 0
        self.thread = []
        self.scroll = 0
        self.buf = ""
        self.focus = "composer"
        self.mode = "connecting"
        self.locked = False
        self.message = "alpha: messages can be lost; /help for commands"
        self.overlay = None
        self.wipe = False           # the next draw clears the whole terminal (after a lock: no message left on it)

    # ---- data from hearth-chat
    def reload(self, sync=False):
        if self.locked:
            return
        if sync:
            self.s.cmd("sync")
        _, lines, err = self.s.cmd("ls", "--offline")
        if err:
            self._err(err)
            return
        cur = self.current()
        self.convs = [o for o in lines if o.get("type") == "conversation"]
        if cur:
            for i, c in enumerate(self.convs):
                if c["conversation"] == cur:
                    self.sel = i
        self.sel = max(0, min(self.sel, len(self.convs) - 1))
        self.load_thread()

    def load_thread(self):
        c = self.current()
        if not c:
            self.thread = []
            return
        _, lines, err = self.s.cmd("read", c, "--offline", "--limit", "500")
        if err:
            self._err(err)
            return
        self.thread = [o for o in lines if o.get("type") == "record"]
        for cv in self.convs:
            if cv["conversation"] == c:
                cv["unread"] = 0

    def current(self):
        return self.convs[self.sel]["conversation"] if self.convs and 0 <= self.sel < len(self.convs) else None

    def _err(self, err):
        if err.get("reason") == "locked":
            self.lock_now(already=True)
        self.message = err.get("error") or "failed"

    # ---- actions
    def send(self, text):
        c = self.current()
        if not c:
            self.message = "no conversation: /new ADDRESS"
            return
        code, lines, err = self.s.cmd("send", c, text=text)
        if err:
            self._err(err)
        else:
            self.message = "sent"
            self.load_thread()
            self.scroll = 0

    def command(self, line):
        w = line.split()
        cmd, rest = w[0][1:], w[1:]
        c = self.current()
        self.overlay = None
        if cmd in ("quit", "q"):
            return "quit"
        if cmd == "help":
            self.message = HELP
            return None
        if cmd == "new":
            if not rest:
                self.message = "/new ADDRESS..."
                return None
            code, lines, err = self.s.cmd("new", *rest)
            if err:
                self._err(err)
                return None
            g = next((o["conversation"] for o in lines if o.get("type") == "conversation"), None)
            self.reload()
            for i, cv in enumerate(self.convs):
                if cv["conversation"] == g:
                    self.sel = i
            self.load_thread()
            self.message = "conversation started"
            return None
        if not c:
            self.message = "no conversation selected"
            return None
        if cmd in ("accept", "decline", "block", "members", "leave", "remove-stale"):
            code, lines, err = self.s.cmd(cmd, c)
            if err:
                self._err(err)
            elif cmd == "members":
                self.overlay = ["Members:"] + [f"  {o['address']}{' (you)' if o.get('you') else ''}  {len(o.get('devices') or [])} device(s){'  verified' if o.get('verified') else ''}" for o in lines if o.get("type") == "member"]
                old = [o for o in lines if o.get("type") == "stale-device"]
                if old:
                    self.overlay += ["", "Old devices (from before they set chat up again; /remove-stale takes them out):"] + \
                        [f"  {o['address']}  {o.get('device')}" for o in old]
            else:
                self.message = f"{cmd}: done"
                self.reload()
            return None
        if cmd == "add":
            code, lines, err = self.s.cmd("add", c, *rest)
            self._err(err) if err else self.reload()
            return None
        if cmd == "name":
            code, lines, err = self.s.cmd("name", c, text=" ".join(rest))
            self._err(err) if err else self.reload()
            return None
        if cmd == "verify":
            others = self.convs[self.sel].get("with") or []
            if len(others) != 1 and not rest:
                self.message = "/verify ADDRESS (a group has several people)"
                return None
            addr = rest[0] if rest else others[0]
            code, lines, err = self.s.cmd("verify", addr)
            if err:
                self._err(err)
                return None
            sn = next((o for o in lines if o.get("type") == "safety"), {})
            g = (sn.get("display") or "").split()
            self.overlay = [f"Safety number with {addr}:"] + ["  " + "  ".join(g[i:i + 4]) for i in range(0, len(g), 4)] + \
                ["", "Compare it with theirs. hearth-cli chat verify " + addr + " shows the QR code; --mark when they match."]
            return None
        self.message = f"unknown command /{cmd}: /help"
        return None

    def lock_now(self, already=False):
        if not already:
            self.s.request("lock")
        self.locked = True
        # drop what this process holds of the chats
        self.convs, self.thread, self.buf, self.overlay = [], [], "", None
        self.message = "locked"
        self.wipe = True

    def unlock(self, scr):
        curses.endwin()
        sys.stderr.write("\nUnlock Hearth Chat.\n")
        code, _, err = self.s.request("unlock")
        scr.clear()
        curses.doupdate()
        if err:
            self.message = err.get("error") or "still locked"
            return
        self.locked = False
        self.message = "unlocked"
        self.reload(sync=True)

    # ---- drawing
    def draw(self, scr):
        if self.wipe:
            scr.clear()             # a full repaint from an empty terminal, not a difference against the old screen
            self.wipe = False
        else:
            scr.erase()
        h, w = scr.getmaxyx()
        if h < 6 or w < 30:
            scr.addnstr(0, 0, "the window is too small", max(1, w - 1))
            scr.refresh()
            return
        status = f" {self.chat.realm} · {self.chat.account} · {'locked' if self.locked else self.mode} · alpha "
        right = "Ctrl-L lock  Ctrl-Q quit "
        if self.locked:
            msg = ["Hearth Chat is locked.", "", "Press Enter to unlock (the passcode is asked), q to quit."]
            for i, line in enumerate(msg):
                scr.addnstr(h // 2 - 1 + i, max(0, (w - len(line)) // 2), line, w - 1)
            self._status(scr, h, w, status, right)
            scr.refresh()
            return
        lw = min(30, max(16, w // 3))
        body = h - 3
        # the list
        for i, c in enumerate(self.convs[:body]):
            name = c.get("name") or ", ".join(c.get("with") or []) or c["conversation"][:8]
            tag = (" R" if c.get("request") else "") + (f" {c['unread']}" if c.get("unread") else "")
            text = (("> " if i == self.sel else "  ") + name)[: lw - 1 - len(tag)].ljust(lw - 1 - len(tag)) + tag
            attr = curses.A_REVERSE if (i == self.sel and self.focus == "list") else (curses.A_BOLD if i == self.sel else 0)
            scr.addnstr(i, 0, text, lw - 1, attr)
        if not self.convs:
            scr.addnstr(0, 0, "  no conversations", lw - 1)
            scr.addnstr(1, 0, "  /new ADDRESS", lw - 1)
        for y in range(body):
            scr.addch(y, lw - 1, curses.ACS_VLINE)
        # the thread (or an overlay)
        tw = w - lw - 1
        rows = []
        if self.overlay:
            rows = [r[:tw] for r in self.overlay]
        else:
            for r in self.thread:
                rows += textwrap.wrap(self._line(r), tw - 1, subsequent_indent="      ") or [""]
        end = max(0, len(rows) - self.scroll)
        start = max(0, end - body)
        for i, r in enumerate(rows[start:end]):
            scr.addnstr(i, lw, r, tw)
        scr.hline(body, 0, curses.ACS_HLINE, w)
        prompt = "> " + self.buf
        scr.addnstr(body + 1, 0, prompt[-(w - 1):], w - 1)
        self._status(scr, h, w, status, right)
        try:
            scr.move(body + 1, min(len(prompt), w - 2))
        except curses.error:
            pass
        scr.refresh()

    def _status(self, scr, h, w, status, right):
        line = (status + " " + self.message)[: w - len(right) - 1].ljust(w - len(right) - 1) + right
        try:
            scr.addnstr(h - 1, 0, line, w - 1, curses.A_REVERSE)
        except curses.error:
            pass

    @staticmethod
    def _line(r):
        who = "you" if r.get("mine") else (r.get("from") or "?")
        k = r.get("kind")
        if k == "text":
            return f"{r.get('n'):>4}  {who}: {r.get('text', '')}"
        if k == "named":
            return f"{r.get('n'):>4}  -- {who} named it: {r.get('name', '')}"
        if k == "reaction":
            return f"{r.get('n'):>4}  {who} reacted {r.get('emoji', '')}"
        if k == "notice":
            what = r.get("what")
            if what == "members":
                return f"{r.get('n'):>4}  -- {r.get('by')} changed the members"
            if what == "joined":
                return f"{r.get('n'):>4}  -- {r.get('from')} added this device"
            return f"{r.get('n'):>4}  -- {what}"
        return f"{r.get('n'):>4}  ({k})"

    # ---- the loop
    def loop(self, scr):
        curses.curs_set(1)
        curses.raw()            # Ctrl-Q and Ctrl-S reach the program (no flow control); Ctrl-C is a key here
        scr.keypad(True)
        scr.timeout(200)
        self.reload(sync=True)
        while True:
            self.draw(scr)
            try:
                ch = scr.get_wch()
            except curses.error:
                ch = None
            except KeyboardInterrupt:
                return 0
            if ch is not None and self.key(scr, ch) == "quit":
                return 0
            self.pump()

    def pump(self):
        try:
            ev = self.s.events.get_nowait()
        except queue.Empty:
            ev = None
        if ev and ev.get("type") == "locked" and not self.locked:
            self.lock_now(already=True)
        if ev and ev.get("type") == "exited":
            raise ChatError("hearth-chat ended")
        try:
            w = self.wakes.get_nowait()
        except queue.Empty:
            return
        if w in ("live", "polling", "reconnecting", "connecting"):
            self.mode = w
            return
        if self.locked:
            return
        before = {c["conversation"]: c.get("unread", 0) for c in self.convs}
        self.reload(sync=(w == "wake"))
        if any(c.get("unread", 0) > before.get(c["conversation"], 0) for c in self.convs if c["conversation"] != self.current()):
            curses.beep()

    def key(self, scr, ch):
        if self.locked:
            if ch in ("\n", "\r", curses.KEY_ENTER):
                self.unlock(scr)
            elif ch in ("q", "\x11", "\x03"):
                return "quit"
            return None
        if ch == "\x0c":            # Ctrl-L
            self.lock_now()
            return None
        if ch in ("\x11", "\x03"):    # Ctrl-Q, Ctrl-C
            return "quit"
        if ch == curses.KEY_RESIZE:
            curses.update_lines_cols()
            return None
        if ch == "\t":
            self.focus = "list" if self.focus == "composer" else "composer"
            return None
        if ch in (curses.KEY_UP, "\x10") or (self.focus == "list" and ch == "k"):
            self.select(-1)
            return None
        if ch in (curses.KEY_DOWN, "\x0e") or (self.focus == "list" and ch == "j"):
            self.select(1)
            return None
        if ch == curses.KEY_PPAGE:
            self.scroll += 10
            return None
        if ch == curses.KEY_NPAGE:
            self.scroll = max(0, self.scroll - 10)
            return None
        if ch == "\x1b":
            self.buf, self.overlay = "", None
            return None
        if ch in (curses.KEY_BACKSPACE, "\x7f", "\x08"):
            self.buf = self.buf[:-1]
            return None
        if ch in ("\n", "\r", curses.KEY_ENTER):
            if self.focus == "list":
                self.focus = "composer"
                return None
            line, self.buf = self.buf.strip(), ""
            if not line:
                return None
            if line.startswith("/"):
                return self.command(line)
            self.send(line)
            return None
        if isinstance(ch, str) and ch.isprintable():
            self.focus = "composer"
            self.buf += ch
        return None

    def select(self, d):
        if not self.convs:
            return
        self.sel = (self.sel + d) % len(self.convs)
        self.scroll = 0
        self.overlay = None
        self.load_thread()


def run(chat, as_json=False):
    from . import start_serve, wake_thread
    notice(False)       # once, before the screen; the status line says "alpha" from then on
    s = start_serve(chat)
    stop, wakes = threading.Event(), queue.Queue()
    wake_thread(chat, s, wakes, stop, poll_timeout=5)
    ui = UI(chat, s, wakes, stop)
    try:
        return curses.wrapper(ui.loop)
    finally:
        stop.set()
        s.close(timeout=2)
