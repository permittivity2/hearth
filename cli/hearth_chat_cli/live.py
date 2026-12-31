"""The live connection (docs/chat.md "The live connection"): `wss://chat.<realm>/api/live?since=<cursor>` with the
bearer token and X-Hearth-Device, in the standard library alone (RFC 6455: the handshake, text frames, ping/pong, close;
client frames masked). It is a wake-up only: on an `items` frame the caller has hearth-chat fetch from its own cursor
under its lock (the frames are not decrypted here; nothing here holds a key).

The connection rule (the same as the web client's):
- the server sends a frame at least every 25 s (a heartbeat); **no frame for 60 s** = the connection is dead (a
  half-open TCP connection never says so): close it and reconnect at once, the back-off reset, resuming from the cursor
  hearth-chat saved;
- a failed connect backs off 1, 2, 4 ... 60 s with jitter, reset by a connection that works; meanwhile long polls carry
  the messages;
- TCP keepalive on the socket; a resume from suspend (SIGCONT) reconnects at once.
`Supervisor` runs that loop; its clock, sleep and connector are injectable, so the tests need no real 60 s.
"""

import base64
import json
import os
import random
import socket
import ssl
import struct
import threading
import time
from urllib.parse import quote

HEARTBEAT = 25          # the server's heartbeat
WATCHDOG = 60           # no frame for this long: reconnect
BACKOFF_MAX = 60


class LiveError(Exception):
    def __init__(self, message, status=None, retry_after=None, silent=False):
        super().__init__(message)
        self.status, self.retry_after, self.silent = status, retry_after, silent


def backoff(attempt, rnd=random.random):
    """1, 2, 4 ... 60 s, with +-20 % jitter."""
    return min(BACKOFF_MAX, 2 ** min(attempt, 6)) * (0.8 + rnd() * 0.4)


def keepalive(sock):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for name, v in (("TCP_KEEPIDLE", 30), ("TCP_KEEPINTVL", 10), ("TCP_KEEPCNT", 3)):
        if hasattr(socket, name):
            try:
                sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, name), v)
            except OSError:
                pass


class Live:
    def __init__(self, realm, token, device, since, ca=None, connect=None, timeout=30, secure=True, port=None,
                 clock=time.monotonic, tick=1.0, watchdog=WATCHDOG, host=None):
        self.host = host or f"chat.{realm}"
        self.token, self.device, self.since = token, device, since or ""
        self.ca, self.connect_to, self.timeout = ca, connect, timeout
        self.secure, self.port = secure, port or (443 if secure else 80)
        self.clock, self.tick, self.watchdog = clock, tick, watchdog
        self.sock = None
        self.buf = b""
        self.last = None

    def open(self):
        raw = socket.create_connection((self.connect_to or self.host, self.port), timeout=self.timeout)
        keepalive(raw)
        if self.secure:
            ctx = ssl.create_default_context()
            if self.ca:
                ctx.load_verify_locations(self.ca)
            self.sock = ctx.wrap_socket(raw, server_hostname=self.host)
        else:
            self.sock = raw
        key = base64.b64encode(os.urandom(16)).decode()
        req = (f"GET /api/live?since={quote(self.since)} HTTP/1.1\r\nHost: {self.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer {self.token}\r\n"
               f"X-Hearth-Device: {self.device}\r\nUser-Agent: hearth-cli-chat\r\n\r\n")
        self.sock.sendall(req.encode())
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise LiveError("the live connection closed during the handshake")
            head += chunk
        head, self.buf = head.split(b"\r\n\r\n", 1)
        lines = head.decode(errors="replace").split("\r\n")
        try:
            status = int(lines[0].split()[1])
        except (IndexError, ValueError):
            raise LiveError("not an HTTP answer")
        if status != 101:
            ra = next((ln.split(":", 1)[1].strip() for ln in lines if ln.lower().startswith("retry-after:")), None)
            raise LiveError(f"the live connection was refused ({status})", status, int(ra) if ra and ra.isdigit() else None)
        self.sock.settimeout(self.tick)
        self.last = self.clock()
        return self

    def _read_exact(self, n, stop=None):
        while len(self.buf) < n:
            if stop is not None and stop.is_set():
                raise LiveError("stopped")
            if self.clock() - self.last > self.watchdog:
                raise LiveError(f"no frame for {self.watchdog} s: the connection is dead", silent=True)
            try:
                chunk = self.sock.recv(65536)
            except (socket.timeout, TimeoutError):
                continue
            except ssl.SSLWantReadError:
                continue
            if not chunk:
                raise LiveError("the live connection closed")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def send(self, obj, opcode=1):
        payload = json.dumps(obj).encode() if opcode == 1 else obj
        mask = os.urandom(4)
        n = len(payload)
        hdr = bytes([0x80 | opcode])
        if n < 126:
            hdr += bytes([0x80 | n])
        elif n < 65536:
            hdr += bytes([0x80 | 126]) + struct.pack(">H", n)
        else:
            hdr += bytes([0x80 | 127]) + struct.pack(">Q", n)
        self.sock.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def frame(self, stop=None):
        """The next text frame as a dict (pings answered, fragments joined); None at a close. Any frame, a heartbeat
        included, feeds the watchdog; none for `watchdog` seconds raises LiveError(silent=True)."""
        message = b""
        while True:
            b0, b1 = self._read_exact(2, stop)
            op, n = b0 & 0x0F, b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read_exact(2, stop))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read_exact(8, stop))[0]
            mask = self._read_exact(4, stop) if b1 & 0x80 else None
            data = self._read_exact(n, stop)
            self.last = self.clock()
            if mask:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if op == 8:
                return None
            if op == 9:
                self.send(data, opcode=10)
                continue
            if op == 10:
                continue
            message += data
            if b0 & 0x80:
                try:
                    return json.loads(message)
                except ValueError:
                    message = b""

    def close(self):
        try:
            if self.sock:
                try:
                    self.send(b"", opcode=8)
                except OSError:
                    pass
                self.sock.close()
        except OSError:
            pass


class Supervisor:
    """The loop that keeps a live connection: `connect()` answers an open Live (cursor and token fresh each time),
    `on_state(state)` hears live | reconnecting | polling, `on_items()` a wake-up, `poll(seconds)` a long poll while
    the connection cannot be had. `kick()` (SIGCONT, a resume) drops the connection and reconnects at once."""

    def __init__(self, connect, on_items, on_state, poll, stop, clock=time.monotonic, sleep=None, rnd=random.random, on_refused=None):
        self.connect, self.on_items, self.on_state, self.poll, self.stop = connect, on_items, on_state, poll, stop
        self.clock, self.rnd, self.on_refused = clock, rnd, on_refused
        self.sleep = sleep or (lambda s: stop.wait(s))
        self.kicked = threading.Event()
        self.live = None
        self.attempt = 0
        self.history = []           # (event, detail): what happened, for the tests

    def kick(self):
        self.kicked.set()
        lv = self.live
        if lv is not None and lv.sock is not None:
            try:
                lv.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def run_once(self):
        """One connection's life, or one failed attempt and its wait. Answers what happened."""
        self.kicked.clear()
        self.on_state("reconnecting" if self.history else "connecting")
        try:
            self.live = self.connect()
        except (LiveError, OSError, ValueError) as e:
            if getattr(e, "status", None) == 401 and self.on_refused:
                self.on_refused()
            wait = backoff(self.attempt, self.rnd)
            if getattr(e, "retry_after", None):
                wait = max(wait, e.retry_after)
            self.attempt += 1
            self.history.append(("failed", round(wait, 2)))
            self.on_state("polling")
            end = self.clock() + wait
            while not self.stop.is_set() and not self.kicked.is_set() and self.clock() < end:
                self.poll(max(1, min(25, int(end - self.clock()))))
            return "failed"
        self.attempt = 0            # a connection that works resets the back-off
        self.on_state("live")
        self.on_items()             # what came while it was down: fetched from the saved cursor
        try:
            while not self.stop.is_set():
                f = self.live.frame(self.stop)
                if f is None:
                    self.history.append(("closed", None))
                    return "closed"
                if f.get("type") == "items" and f.get("items"):
                    self.on_items()
        except LiveError as e:
            if self.kicked.is_set():
                self.history.append(("kicked", None))
                return "kicked"
            self.history.append(("silent" if e.silent else "dropped", None))
            return "silent" if e.silent else "dropped"
        except OSError:
            self.history.append(("kicked" if self.kicked.is_set() else "dropped", None))
            return "kicked" if self.kicked.is_set() else "dropped"
        finally:
            self.live.close()
            self.live = None
        return "stopped"

    def run(self):
        # silent, closed, dropped or kicked: the next round reconnects at once (a refused connect waited its back-off)
        while not self.stop.is_set():
            self.run_once()
