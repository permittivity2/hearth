"""The live connection (docs/chat.md "The live connection"): `wss://chat.<realm>/api/live?since=<cursor>` with the
bearer token and X-Hearth-Device, in the standard library alone (RFC 6455: the handshake, text frames, ping/pong, close;
client frames masked). It is a wake-up only: on an `items` frame the caller has hearth-chat fetch from its own cursor
under its lock (the frames' items are not decrypted here; nothing here holds a key). Resume = reconnect with the last
cursor; a drop backs off 1, 2, 4 ... 60 s; a refused handshake or no connection at all falls back to long polls."""

import base64
import json
import os
import socket
import ssl
import struct
from urllib.parse import quote


class LiveError(Exception):
    def __init__(self, message, status=None, retry_after=None):
        super().__init__(message)
        self.status, self.retry_after = status, retry_after


class Live:
    def __init__(self, realm, token, device, since, ca=None, connect=None, timeout=60):
        self.host = f"chat.{realm}"
        self.token, self.device, self.since = token, device, since or ""
        self.ca, self.connect_to, self.timeout = ca, connect, timeout
        self.sock = None
        self.buf = b""

    def open(self):
        ctx = ssl.create_default_context()
        if self.ca:
            ctx.load_verify_locations(self.ca)
        raw = socket.create_connection((self.connect_to or self.host, 443), timeout=self.timeout)
        self.sock = ctx.wrap_socket(raw, server_hostname=self.host)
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
        return self

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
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

    def frame(self):
        """The next text frame as a dict (pings answered, fragments joined); None at a close."""
        message = b""
        while True:
            b0, b1 = self._read_exact(2)
            op, n = b0 & 0x0F, b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read_exact(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if b1 & 0x80 else None
            data = self._read_exact(n)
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
                self.send(b"", opcode=8)
                self.sock.close()
        except OSError:
            pass
