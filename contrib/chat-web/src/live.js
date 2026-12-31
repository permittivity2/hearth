// The live connection (docs/chat.md "The live connection"): the WebSocket at chat.<bd>/api/live, else the long poll
// (/api/wait), resumed from the device's cursor every time. The rule for dropped connections (README.md, "Dropped
// connections"; the apps and hearth-cli follow the same one):
//   - a WATCHDOG: the server sends a frame at least every 25 s (a heartbeat when nothing else); when NO frame of any
//     kind has arrived for 60 s the socket is taken as dead (a half-open connection after a sleep, a NAT that forgot
//     it): close it here and reconnect at once, backoff back to 1 s, resuming from the cursor;
//   - WAKE at once on the `online` event and when the page becomes visible again: one plain poll (chat-changes) first
//     so the screen is current, and the socket reopened without waiting for the backoff (a socket that spoke in the
//     last 30 s is kept); the long poll is re-issued at once the same way;
//   - otherwise a drop waits 1, 2, 4 ... 60 s with jitter.
// Nothing here logs; no frame's content leaves this file but to the engine.
// Everything that touches time or the network is passed in, so tests/live.test.mjs drives it with fake timers.

export const WATCHDOG_MS = 60000;
export const FRESH_MS = 30000;

export class Live {
  constructor({ url, engine, emit = () => {}, WS = globalThis.WebSocket, base = globalThis.location?.href, timers = globalThis, now = () => Date.now(), random = Math.random, watchdogMs = WATCHDOG_MS }) {
    Object.assign(this, { url, engine, emit, WS, base, timers, now, random, watchdogMs });
    this.ws = null; this.stopped = true; this.backoff = 1; this.wsFailures = 0; this.mode = 'ws'; this.pollUntil = 0; this.state = 'offline';
    this.timer = null; this.dog = null; this.lastFrame = 0; this.pollAbort = null; this.pollGen = 0;
  }
  set(state) { if (state !== this.state) { this.state = state; this.emit('live', { state }); } }
  start() {
    if (!this.stopped) return;
    this.stopped = false;
    this.backoff = 1;
    this.syncOnce();
    this.connect();
  }
  stop() {
    this.stopped = true;
    this.engine.ackHook = null;
    this.kill();
    this.abortPoll();
    this.timers.clearTimeout(this.timer);
    this.set('offline');
  }
  syncOnce() { return this.engine.run(() => this.engine.sync()).catch((e) => this.trouble(e)); }
  trouble(e) {
    if (e && e.status === 401) { this.stop(); this.emit('signed-out', {}); }
    else if (e && e.status === 403) { this.stop(); this.emit('device-removed', { error: e.message }); }
  }
  later(fn) {
    this.timers.clearTimeout(this.timer);
    this.timer = this.timers.setTimeout(fn, Math.min(60, this.backoff) * 1000 * (0.5 + this.random()));
    this.backoff = Math.min(60, this.backoff * 2);
  }
  // the socket ours to close: its close event then schedules nothing
  kill() {
    this.timers.clearTimeout(this.dog);
    if (!this.ws) return;
    const ws = this.ws;
    this.ws = null;
    ws.killed = true;
    try { ws.close(4000); } catch { /* closed */ }
    this.engine.ackHook = null;
  }
  heard() {
    this.lastFrame = this.now();
    this.timers.clearTimeout(this.dog);
    this.dog = this.timers.setTimeout(() => this.watchdog(), this.watchdogMs);
  }
  watchdog() {
    if (this.stopped || !this.ws) return;
    this.set('reconnecting');
    this.kill();
    this.backoff = 1;
    this.connect();
  }
  // the network came back, or the page is looked at again: catch up now, reopen now
  wake() {
    if (this.stopped) return;
    this.backoff = 1;
    this.syncOnce();
    if (this.mode === 'poll' && this.now() < this.pollUntil) { this.abortPoll(); this.timers.clearTimeout(this.timer); this.poll(); return; }
    if (this.ws && this.ws.opened && this.now() - this.lastFrame < FRESH_MS) return;
    this.set('reconnecting');
    this.kill();
    this.timers.clearTimeout(this.timer);
    this.connect();
  }
  connect() {
    if (this.stopped) return;
    if (this.mode === 'poll' && this.now() < this.pollUntil) { this.poll(); return; }
    this.mode = 'ws';
    let ws;
    try {
      const u = new URL(this.url, this.base);
      u.protocol = u.protocol === 'https:' ? 'wss:' : 'ws:';
      u.searchParams.set('since', this.engine.cursor || '');
      u.searchParams.set('device', this.engine.api.device || '');
      ws = new this.WS(u.href);
    } catch { this.wsFailures = 2; this.toPoll(); return; }
    this.ws = ws;
    ws.onopen = () => {
      if (ws.killed) return;
      ws.opened = true; this.wsFailures = 0; this.backoff = 1;
      this.engine.ackHook = (cursor) => { try { ws.send(JSON.stringify({ type: 'ack', cursor })); } catch { /* the next sync acks */ } };
      this.heard();
      this.set('live');
    };
    ws.onmessage = (m) => {
      if (ws.killed) return;
      this.heard();
      let f;
      try { f = JSON.parse(m.data); } catch { return; }
      if (f.type === 'items') this.engine.run(() => this.engine.ingestPage(f)).catch((e) => this.trouble(e));
      else if (f.type === 'error' && f.retry_after) this.backoff = Math.max(this.backoff, Number(f.retry_after) || 1);
    };
    ws.onclose = (ev) => {
      if (ws.killed) return;
      if (this.ws === ws) this.ws = null;
      this.timers.clearTimeout(this.dog);
      this.engine.ackHook = null;
      if (this.stopped) return;
      if (ev && ev.code === 4403) { this.stop(); this.emit('device-removed', { error: 'This browser was removed from the account’s chat devices.' }); return; }
      this.set('reconnecting');
      if (!ws.opened && ++this.wsFailures >= 2) { this.toPoll(); return; }
      this.later(() => this.connect());
    };
  }
  toPoll() {
    this.mode = 'poll';
    this.pollUntil = this.now() + 5 * 60 * 1000;
    this.poll();
  }
  abortPoll() { if (this.pollAbort) { try { this.pollAbort.abort(); } catch { /* done */ } this.pollAbort = null; } this.pollGen++; }
  async poll() {
    const gen = ++this.pollGen;
    this.set('polling');
    while (!this.stopped && gen === this.pollGen && this.mode === 'poll' && this.now() < this.pollUntil) {
      const ac = typeof AbortController === 'function' ? new AbortController() : null;
      this.pollAbort = ac;
      try {
        const page = await this.engine.api.call('GET', `/wait?since=${encodeURIComponent(this.engine.cursor || '')}&timeout=25`, undefined, { signal: ac?.signal });
        if (this.stopped || gen !== this.pollGen) return;
        await this.engine.run(() => this.engine.ingestPage(page));
        this.backoff = 1;
        this.set('polling');
      } catch (e) {
        if (this.stopped || gen !== this.pollGen) return;
        this.trouble(e);
        if (this.stopped) return;
        this.set('reconnecting');
        await new Promise((r) => { this.later(r); });
      }
    }
    if (!this.stopped && gen === this.pollGen) { this.mode = 'ws'; this.wsFailures = 0; this.connect(); }
  }
}
