// The dropped-connection rule of src/live.js with a fake clock and a fake WebSocket (no real waits): the 60-second
// watchdog, the wake-ups on `online` / visible again (one poll first, the socket at once), the long poll re-issued at
// once, the indicator during the gap, resume from the cursor.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Live, WATCHDOG_MS } from '../src/live.js';

function clock() {
  let t = 1_000_000;
  let id = 0;
  const q = new Map();
  return {
    now: () => t,
    setTimeout: (fn, ms) => { q.set(++id, { at: t + ms, fn }); return id; },
    clearTimeout: (i) => { q.delete(i); },
    async advance(ms) {
      const end = t + ms;
      for (;;) {
        const next = [...q.entries()].filter(([, v]) => v.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
        if (!next) break;
        q.delete(next[0]); t = next[1].at; next[1].fn();
        await flush();
      }
      t = end;
      await flush();
    },
    pending: () => q.size,
  };
}
const flush = async () => { for (let i = 0; i < 10; i++) await Promise.resolve(); };

function setup() {
  const c = clock();
  const sockets = [];
  class FakeWS {
    constructor(url) { this.url = url; this.sent = []; this.closed = null; sockets.push(this); }
    send(d) { this.sent.push(JSON.parse(d)); }
    close(code) { this.closed = code; }
    open() { this.onopen?.(); }
    frame(f) { this.onmessage?.({ data: JSON.stringify(f) }); }
    drop(code = 1006) { this.onclose?.({ code }); }
  }
  const calls = [];
  const states = [];
  let waitResolve = null;
  const engine = {
    cursor: 'c1.7', ackHook: null, syncs: 0, pages: [],
    api: {
      device: 'dev1',
      call: (m, p, b, o = {}) => {
        calls.push(p);
        return new Promise((res, rej) => {
          waitResolve = res;
          o.signal?.addEventListener('abort', () => rej(Object.assign(new Error('aborted'), { status: 0 })));
        });
      },
    },
    run: (fn) => Promise.resolve().then(fn),
    sync: async () => { engine.syncs++; },
    ingestPage: async (p) => { engine.pages.push(p); if (p.cursor) engine.cursor = p.cursor; },
  };
  const live = new Live({ url: '/api/live', base: 'https://chat.example.com/', engine, WS: FakeWS, timers: c, now: c.now, random: () => 0.5,
    emit: (t, d) => { if (t === 'live') states.push(d.state); } });
  return { c, sockets, engine, live, states, calls, resolveWait: (v) => waitResolve && waitResolve(v) };
}

test('connects with the cursor; frames reach the engine; acks go over the socket', async () => {
  const { live, sockets, engine, states } = setup();
  live.start();
  await flush();
  assert.equal(engine.syncs, 1, 'one plain poll first');
  assert.equal(sockets.length, 1);
  assert.match(sockets[0].url, /^wss:\/\/chat\.example\.com\/api\/live\?since=c1\.7&device=dev1$/);
  sockets[0].open();
  assert.deepEqual(states, ['live']);
  sockets[0].frame({ type: 'items', items: [{ seq: 'c1.8' }], cursor: 'c1.8' });
  await flush();
  assert.equal(engine.pages.length, 1);
  engine.ackHook('c1.8');
  assert.deepEqual(sockets[0].sent, [{ type: 'ack', cursor: 'c1.8' }]);
  live.stop();
});

test('the watchdog: no frame for 60 s closes the socket here and reconnects at once from the cursor', async () => {
  const { live, sockets, engine, states, c } = setup();
  live.start(); await flush();
  sockets[0].open();
  await c.advance(25000); sockets[0].frame({ type: 'heartbeat' });
  await c.advance(25000); sockets[0].frame({ type: 'heartbeat' });
  await c.advance(59000);
  assert.equal(sockets.length, 1, 'heartbeats keep it alive');
  engine.cursor = 'c1.9';
  await c.advance(1000);
  assert.equal(sockets[0].closed, 4000, 'closed by the watchdog');
  assert.equal(sockets.length, 2, 'reopened at once, no backoff wait');
  assert.match(sockets[1].url, /since=c1\.9/, 'resumed from the cursor');
  assert.deepEqual(states, ['live', 'reconnecting']);
  sockets[0].drop();           // the dead socket's own close event later: changes nothing
  assert.equal(sockets.length, 2);
  sockets[1].open();
  assert.deepEqual(states, ['live', 'reconnecting', 'live']);
  assert.equal(live.backoff, 1);
  assert.equal(WATCHDOG_MS, 60000);
  live.stop();
});

test('a plain drop waits the backoff (1, 2, 4 s ...), and wake() skips it: one poll, the socket at once', async () => {
  const { live, sockets, engine, states, c } = setup();
  live.start(); await flush();
  sockets[0].open();
  sockets[0].drop();
  assert.deepEqual(states, ['live', 'reconnecting']);
  await c.advance(900);
  assert.equal(sockets.length, 1, 'waiting the backoff');
  await c.advance(200);
  assert.equal(sockets.length, 2, 'after about a second');
  sockets[1].drop();           // never opened: once
  await c.advance(1500);
  assert.equal(sockets.length, 2, 'the backoff doubled');
  const syncs = engine.syncs;
  live.wake();                 // `online`, or the tab visible again
  await flush();
  assert.equal(engine.syncs, syncs + 1, 'one plain poll so the screen is current');
  assert.equal(sockets.length, 3, 'the socket reopened at once');
  assert.equal(live.backoff, 1);
  sockets[2].open();
  assert.equal(states.at(-1), 'live');
  live.stop();
});

test('wake() keeps a socket that spoke in the last 30 s, and still catches up', async () => {
  const { live, sockets, engine, c } = setup();
  live.start(); await flush();
  sockets[0].open();
  await c.advance(10000);
  live.wake(); await flush();
  assert.equal(sockets.length, 1);
  assert.equal(engine.syncs, 2);
  await c.advance(30000);      // quiet for 40 s (e.g. the laptop slept): taken as dead on wake
  live.wake(); await flush();
  assert.equal(sockets[0].closed, 4000);
  assert.equal(sockets.length, 2);
  live.stop();
});

test('the long-poll fallback: after two sockets that never open; wake() re-issues the wait at once', async () => {
  const { live, sockets, engine, states, c, calls, resolveWait } = setup();
  live.start(); await flush();
  sockets[0].drop();
  await c.advance(1100);
  sockets[1].drop();
  await flush();
  assert.equal(states.at(-1), 'polling');
  assert.equal(calls.filter((p) => p.startsWith('/wait')).length, 1);
  assert.match(calls.at(-1), /^\/wait\?since=c1\.7&timeout=25$/);
  resolveWait({ items: [{ seq: 'c1.8' }], cursor: 'c1.8' });
  await flush();
  assert.equal(engine.cursor, 'c1.8');
  assert.match(calls.at(-1), /since=c1\.8/, 'the next wait resumes from the new cursor');
  const before = calls.length;
  live.wake(); await flush();
  assert.equal(calls.filter((p) => p.startsWith('/wait')).length, calls.slice(0, before).filter((p) => p.startsWith('/wait')).length + 1, 'the held wait aborted and a new one issued at once');
  assert.equal(states.at(-1), 'polling');
  live.stop();
  assert.equal(states.at(-1), 'offline');
});

test('stop() leaves no timer behind', async () => {
  const { live, sockets, c } = setup();
  live.start(); await flush();
  sockets[0].open();
  live.stop();
  assert.equal(c.pending(), 0);
});
