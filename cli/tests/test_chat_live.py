"""The live connection's rule (hearth_chat_cli/live.py), the web client's: a frame at least every 25 s from the server;
none for 60 s = dead, reconnect at once with the back-off reset; failed connects back off 1, 2, 4 ... 60 s with jitter,
reset by success; TCP keepalive; a kick (SIGCONT) reconnects at once. A relay stub on the loopback (plain WebSocket)
answers the handshake and then goes silent or sends heartbeats; the clock is a fake, so no test waits 60 s."""

import json
import socket
import struct
import threading
import time

import pytest

from hearth_chat_cli.live import Live, LiveError, Supervisor, backoff


def frame(obj):
    data = json.dumps(obj).encode()
    return bytes([0x81, len(data)]) + data


class Stub:
    """A WebSocket relay stub: 101, a hello, then silence (heartbeat=None) or a heartbeat every `heartbeat` seconds."""

    def __init__(self, heartbeat=None):
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(5)
        self.port = self.srv.getsockname()[1]
        self.heartbeat = heartbeat
        self.conns = []
        self.stop = threading.Event()
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while not self.stop.is_set():
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            self.conns.append(c)
            threading.Thread(target=self.talk, args=(c,), daemon=True).start()

    def talk(self, c):
        head = b""
        while b"\r\n\r\n" not in head:
            head += c.recv(4096)
        c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n" + frame({"type": "hello", "cursor": "c1.0", "heartbeat": 25}))
        while self.heartbeat and not self.stop.is_set():
            time.sleep(self.heartbeat)
            try:
                c.sendall(frame({"type": "heartbeat"}))
            except OSError:
                return

    def close(self):
        self.stop.set()
        self.srv.close()
        for c in self.conns:
            c.close()


class Clock:
    """Fake time: every reading moves it on by `step` seconds."""

    def __init__(self, step):
        self.t, self.step = 0.0, step

    def __call__(self):
        self.t += self.step
        return self.t


def live(stub, clock, tick=0.02):
    return Live("example.test", "tok", "dev1", "c1.0", secure=False, port=stub.port, host="127.0.0.1", clock=clock, tick=tick).open()


def test_silence_for_60_seconds_is_a_dead_connection():
    stub = Stub(heartbeat=None)
    try:
        lv = live(stub, Clock(step=10))
        assert lv.frame()["type"] == "hello"
        t0 = time.time()
        with pytest.raises(LiveError) as e:
            lv.frame()
        assert e.value.silent and "60" in str(e.value)
        assert time.time() - t0 < 5, "a fake clock: no real minute"
    finally:
        stub.close()


def test_heartbeats_keep_it_alive():
    stub = Stub(heartbeat=0.1)
    try:
        lv = live(stub, Clock(step=4))          # ~5 readings between heartbeats: 20 fake seconds, under the 60
        seen = [lv.frame()["type"] for _ in range(6)]
        assert seen[0] == "hello" and seen[1:] == ["heartbeat"] * 5
    finally:
        stub.close()


def test_tcp_keepalive_is_on():
    stub = Stub()
    try:
        lv = live(stub, Clock(step=1))
        assert lv.sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE) == 1
    finally:
        stub.close()


class FakeLive:
    def __init__(self, script):
        self.script = list(script)
        self.sock = None

    def frame(self, stop=None):
        x = self.script.pop(0)
        if isinstance(x, Exception):
            raise x
        return x

    def close(self):
        pass


def test_backoff_doubles_to_60_with_jitter():
    assert [round(backoff(a, lambda: 0.5)) for a in range(8)] == [1, 2, 4, 8, 16, 32, 60, 60]
    assert 0.8 <= backoff(0, lambda: 0.0) <= 0.8 and backoff(0, lambda: 1.0) == pytest.approx(1.2)


def test_supervisor_reconnects_at_once_after_silence_and_resets_the_backoff_on_success():
    stop = threading.Event()
    clock = {"t": 0.0}
    connects, states, items, polls = [], [], [], []
    plan = [OSError("refused"), OSError("refused"), OSError("refused"),
            FakeLive([{"type": "items", "items": [1]}, LiveError("no frame for 60 s", silent=True)]),
            FakeLive([LiveError("no frame for 60 s", silent=True)])]

    def connect():
        connects.append(clock["t"])
        x = plan.pop(0)
        if isinstance(x, Exception):
            raise x
        return x

    def poll(sec):
        polls.append(sec)
        clock["t"] += sec

    sup = Supervisor(connect, lambda: items.append(1), states.append, poll, stop, clock=lambda: clock["t"], rnd=lambda: 0.5)
    for _ in range(5):
        sup.run_once()
    waits = [d for e, d in sup.history if e == "failed"]
    assert waits == [1.0, 2.0, 4.0], "1, 2, 4 s while the connect fails (long polls meanwhile)"
    assert polls and sum(polls) >= 7
    assert [e for e, _ in sup.history][3:] == ["silent", "silent"]
    assert connects[4] == connects[3], "after silence: reconnected at once, no wait"
    assert sup.attempt == 0, "success reset the back-off"
    assert "live" in states and "polling" in states and "reconnecting" in states
    assert len(items) >= 3, "a wake-up on each connect (the missed ones from the cursor) and on the items frame"


def test_a_kick_drops_the_connection_at_once():
    stub = Stub(heartbeat=None)
    stop = threading.Event()
    try:
        sup = Supervisor(lambda: live(stub, time.monotonic, tick=0.05), lambda: None, lambda s: None, lambda s: None, stop)
        out = {}
        t = threading.Thread(target=lambda: out.setdefault("r", sup.run_once()), daemon=True)
        t.start()
        for _ in range(100):
            if sup.live is not None:
                break
            time.sleep(0.02)
        time.sleep(0.2)
        t0 = time.time()
        sup.kick()
        t.join(5)
        assert out.get("r") == "kicked" and time.time() - t0 < 2
    finally:
        stop.set()
        stub.close()
