// The dedicated Worker that holds the chat (plan 3.4): hearth-chat-core's WASM, the encrypted store, the MLS state
// and the live connection live here, never in the page's globals. The page asks by message ({id, op, args}) and
// gets answers ({id, ok, value | error}) and events ({event, data}); an event never carries message text (the page
// asks for a thread when it shows one).
import init, * as w from './hearth_chat_wasm.js';
import { Engine, Api } from './engine.js';
import { Idb } from './idb.js';
import { Live } from './live.js';

let engine = null;
let live = null;
let wasmSha = null;
const emit = (event, data) => self.postMessage({ event, data });
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');

async function start({ api, live: livePath, address, bootId, label, sessionSecret }) {
  const res = await fetch('hearth_chat_wasm_bg.wasm', { cache: 'no-cache' });
  if (!res.ok) throw new Error(`the chat module could not be loaded (${res.status})`);
  const bytes = await res.arrayBuffer();
  wasmSha = hex(await crypto.subtle.digest('SHA-256', bytes));
  await init({ module_or_path: bytes });
  if (w.self_test() !== 'ok') throw new Error('the chat module failed its own test');
  const idb = await Idb.open(address);
  engine = new Engine({ w, api: new Api({ base: api }), idb, boot: bootId, address, emit, label });
  live = new Live({ url: livePath, engine, emit });
  self.addEventListener('online', () => live.wake());
  const info = await engine.run(() => engine.open({ sessionSecret }));
  return { ...info, core: w.core_version() };
}

const after = async (p) => { const v = await p; return v; };
const OPS = {
  start: (a) => start(a),
  info: () => engine.run(() => engine.info()),
  existingIdentity: () => engine.run(() => engine.existingIdentity()),
  create: (a) => engine.run(() => engine.create(a)),
  register: (a) => engine.run(() => engine.register(a).then(() => engine.info())),
  unlock: (a) => engine.run(() => engine.unlock(a.kind, a.text)),
  resume: () => engine.run(() => engine.resume()),
  lock: () => { live?.stop(); return engine.run(() => engine.lock()); },
  startLive: () => { live.start(); return true; },
  wake: () => { live?.wake(); return true; },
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
  answerReplacement: (a) => engine.run(() => engine.answerReplacement(a.gid, a.use)),
  leave: (a) => engine.run(() => engine.leave(a.gid)),
  removeStale: (a) => engine.run(() => engine.removeStale(a.gid)),
  answerRequest: (a) => engine.run(() => engine.answerRequest(a.gid, a.answer)),
  removeConversation: (a) => engine.run(() => engine.removeConversation(a.gid)),
  safety: (a) => engine.run(() => engine.safety(a.address)),
  setVerified: (a) => engine.run(() => engine.setVerified(a.address, a.yes)),
  acceptIdentityChange: (a) => engine.run(() => engine.acceptIdentityChange(a.address)),
  settings: () => engine.run(() => engine.settings()),
  setSettings: (a) => engine.run(() => engine.setSettings(a)),
  devices: () => engine.run(() => engine.devices()),
  lockSettings: () => engine.run(() => engine.lockSettings()),
  setLock: (a) => engine.run(() => engine.setLock(a)),
  changePasscode: (a) => engine.run(() => engine.changePasscode(a)),
  search: (a) => engine.run(() => engine.search(a.q)),
  forget: () => { live?.stop(); return engine.run(() => engine.forget()); },
  // the words come ONLY from the core (never made up in the page); the core also checks, normalises and lays out the sheet
  generateWords: () => JSON.parse(w.generate_passcode_words()),
  normalizeWords: (a) => { try { return { ok: true, text: w.normalize_passcode_words(a.text), count: w.check_passcode_words_shape(a.text) }; } catch { return { ok: false }; } },
  recoverySheet: (a) => JSON.parse(w.recovery_sheet(JSON.stringify(a.words), a.address, a.date)),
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
    // the relay's words only (its `needs` and `reason`, for the page to ask for a code): never a body of a message
    const b = e && e.body && typeof e.body === 'object' ? e.body : {};
    self.postMessage({ id, ok: false, error: { message, status: e && e.status, reset: !!(e && e.reset), needs: typeof b.needs === 'string' ? b.needs : undefined, reason: typeof b.reason === 'string' ? b.reason : undefined } });
  }
};
