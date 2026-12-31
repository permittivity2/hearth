// The dedicated Worker that holds the chat (plan 3.4): hearth-chat-core's WASM, the encrypted store, the MLS state
// and the live connection live here, never in the page's globals. The page asks by message ({id, op, args}) and
// gets answers ({id, ok, value | error}) and events ({event, data}); an event never carries message text (the page
// asks for a thread when it shows one).
import init, * as w from './hearth_chat_wasm.js';
import { Engine, Api } from './engine.js';
import { Idb } from './idb.js';

let engine = null;
let live = null;
let wasmSha = null;
const emit = (event, data) => self.postMessage({ event, data });
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

class Live {
  constructor(url) {
    this.url = url; this.ws = null; this.stopped = true; this.backoff = 1; this.wsFailures = 0; this.mode = 'ws'; this.pollUntil = 0; this.state = 'offline';
  }
  set(state) { if (state !== this.state) { this.state = state; emit('live', { state }); } }
  start() {
    if (!this.stopped) return;
    this.stopped = false;
    this.backoff = 1;
    engine.run(() => engine.sync()).catch((e) => this.trouble(e));
    this.connect();
  }
  stop() {
    this.stopped = true;
    engine.ackHook = null;
    if (this.ws) { try { this.ws.close(1000); } catch { /* closed */ } this.ws = null; }
    clearTimeout(this.timer);
    this.set('offline');
  }
  trouble(e) {
    if (e && e.status === 401) { this.stop(); emit('signed-out', {}); }
    if (e && e.status === 403) { this.stop(); emit('device-removed', { error: e.message }); }
  }
  later(fn) {
    const jitter = 0.5 + Math.random();
    this.timer = setTimeout(fn, Math.min(60, this.backoff) * 1000 * jitter);
    this.backoff = Math.min(60, this.backoff * 2);
  }
  connect() {
    if (this.stopped) return;
    if (this.mode === 'poll' && Date.now() < this.pollUntil) { this.poll(); return; }
    this.mode = 'ws';
    let opened = false;
    let ws;
    try {
      const u = new URL(this.url, self.location.href);
      u.protocol = u.protocol === 'https:' ? 'wss:' : 'ws:';
      u.searchParams.set('since', engine.cursor || '');
      u.searchParams.set('device', engine.api.device || '');
      ws = new WebSocket(u.href);
    } catch { this.wsFailures = 2; this.toPoll(); return; }
    this.ws = ws;
    ws.onopen = () => {
      opened = true; this.wsFailures = 0; this.backoff = 1;
      engine.ackHook = (cursor) => { try { ws.send(JSON.stringify({ type: 'ack', cursor })); } catch { /* the next sync acks */ } };
      this.set('live');
    };
    ws.onmessage = (m) => {
      let f;
      try { f = JSON.parse(m.data); } catch { return; }
      if (f.type === 'items') engine.run(() => engine.ingestPage(f)).catch((e) => this.trouble(e));
      else if (f.type === 'error' && f.retry_after) this.backoff = Math.max(this.backoff, Number(f.retry_after) || 1);
    };
    ws.onclose = (ev) => {
      if (this.ws === ws) this.ws = null;
      engine.ackHook = null;
      if (this.stopped) return;
      if (ev.code === 4403) { this.stop(); emit('device-removed', { error: 'This browser was removed from the account’s chat devices.' }); return; }
      this.set('reconnecting');
      if (!opened && ++this.wsFailures >= 2) { this.toPoll(); return; }
      this.later(() => this.connect());
    };
  }
  toPoll() {
    this.mode = 'poll';
    this.pollUntil = Date.now() + 5 * 60 * 1000;
    this.poll();
  }
  async poll() {
    this.set('polling');
    while (!this.stopped && this.mode === 'poll' && Date.now() < this.pollUntil) {
      try {
        const page = await engine.api.call('GET', `/wait?since=${encodeURIComponent(engine.cursor || '')}&timeout=25`);
        if (this.stopped) return;
        await engine.run(() => engine.ingestPage(page));
        this.backoff = 1;
        this.set('polling');
      } catch (e) {
        this.trouble(e);
        if (this.stopped) return;
        this.set('reconnecting');
        await new Promise((r) => { this.later(r); });
      }
    }
    if (!this.stopped) { this.mode = 'ws'; this.wsFailures = 0; this.connect(); }
  }
}

async function start({ api, live: livePath, address, bootId, label }) {
  const res = await fetch('hearth_chat_wasm_bg.wasm', { cache: 'no-cache' });
  if (!res.ok) throw new Error(`the chat module could not be loaded (${res.status})`);
  const bytes = await res.arrayBuffer();
  wasmSha = hex(await crypto.subtle.digest('SHA-256', bytes));
  await init({ module_or_path: bytes });
  if (w.self_test() !== 'ok') throw new Error('the chat module failed its own test');
  const idb = await Idb.open(address);
  engine = new Engine({ w, api: new Api({ base: api }), idb, boot: bootId, address, emit, label });
  live = new Live(livePath);
  const info = await engine.run(() => engine.open());
  return { ...info, core: w.core_version() };
}

const after = async (p) => { const v = await p; return v; };
const OPS = {
  start: (a) => start(a),
  info: () => engine.run(() => engine.info()),
  existingIdentity: () => engine.run(() => engine.existingIdentity()),
  create: (a) => engine.run(() => engine.create(a)),
  register: () => engine.run(() => engine.register().then(() => engine.info())),
  unlock: (a) => engine.run(() => engine.unlock(a.kind, a.text)),
  resume: () => engine.run(() => engine.resume()),
  lock: () => { live?.stop(); return engine.run(() => engine.lock()); },
  startLive: () => { live.start(); return true; },
  conversations: () => engine.run(() => engine.conversations()),
  thread: (a) => engine.run(() => engine.thread(a.gid)),
  view: (a) => engine.run(() => engine.view(a.gid)),
  unread: () => engine.run(() => engine.unreadTotal()),
  send: (a) => engine.run(() => engine.send(a.gid, a.text, a.replyTo)),
  retry: (a) => engine.run(() => engine.retry(a.gid, a.id)),
  react: (a) => engine.run(() => engine.react(a.gid, a.to, a.emoji)),
  rename: (a) => engine.run(() => engine.rename(a.gid, a.name)),
  newConversation: (a) => engine.run(() => engine.newConversation(a.addresses, a.name)),
  add: (a) => engine.run(() => engine.add(a.gid, a.addresses)),
  remove: (a) => engine.run(() => engine.remove(a.gid, a.address)),
  leave: (a) => engine.run(() => engine.leave(a.gid)),
  answerRequest: (a) => engine.run(() => engine.answerRequest(a.gid, a.answer)),
  removeConversation: (a) => engine.run(() => engine.removeConversation(a.gid)),
  safety: (a) => engine.run(() => engine.safety(a.address)),
  setVerified: (a) => engine.run(() => engine.setVerified(a.address, a.yes)),
  acceptIdentityChange: (a) => engine.run(() => engine.acceptIdentityChange(a.address)),
  settings: () => engine.run(() => engine.settings()),
  setSettings: (a) => engine.run(() => engine.setSettings(a)),
  devices: () => engine.run(() => engine.devices()),
  lockSettings: () => engine.run(() => engine.lockSettings()),
  changeLock: (a) => engine.run(() => engine.changeLock(a)),
  search: (a) => engine.run(() => engine.search(a.q)),
  forget: () => { live?.stop(); return engine.run(() => engine.forget()); },
  wasmSha: () => wasmSha,
  live: () => live?.state || 'offline',
};

self.onmessage = async (m) => {
  const { id, op, args } = m.data || {};
  const f = OPS[op];
  if (!f) { self.postMessage({ id, ok: false, error: { message: `no such operation ${op}` } }); return; }
  try {
    const value = await after(f(args || {}));
    self.postMessage({ id, ok: true, value });
  } catch (e) {
    const message = typeof e === 'string' ? e : (e && e.message) || String(e);
    if (e && e.status === 401) emit('signed-out', {});
    self.postMessage({ id, ok: false, error: { message, status: e && e.status } });
  }
};
