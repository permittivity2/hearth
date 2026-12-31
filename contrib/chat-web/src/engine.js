// The chat engine: one device of the account in this browser, around hearth-chat-core's WASM (`ChatClient`, the MLS
// device) and its encrypted store (`ChatStore`). It runs in the dedicated Worker (worker.js); the page only shows
// what it answers. No DOM here, so the Node tests drive the same code through the core's relay stub
// (tests/engine.test.mjs).
//
// Everything this device keeps -- the MLS state, the cursor, the conversations' names and previews, every message,
// the reactions, the verified marks, the search index -- is a value in the encrypted store (XChaCha20-Poly1305 under a
// data key wrapped by Argon2id(passcode) and this browser's non-extractable device key). IndexedDB only ever gets the
// store's records (Idb). Nothing goes to localStorage, nothing to the console, no text into a URL.
//
// The relay's contract: hearth-chat-core docs/relay-contract-m1.md (paths under /chat/ there are under `api.base`
// here: the chat site's /api/ with the realm cookie, or /api/v1/chat/ with a bearer token).

const enc = new TextEncoder();
const dec = new TextDecoder();

export class ApiError extends Error {
  constructor(status, error, body) { super(error); this.status = status; this.body = body; }
}

export class Api {
  constructor({ base = '/api', fetch: f = globalThis.fetch.bind(globalThis), headers = {} } = {}) {
    this.base = base; this.f = f; this.headers = headers; this.device = null;
  }
  async call(method, path, body, { signal } = {}) {
    // x-hearth-chat on every call: the relay's browser door (the realm cookie) takes a write only with this custom header
    // and this site's exact Origin -- a form post or fetch from any other origin, a sibling site of the realm included,
    // cannot carry it without a CORS preflight the chat site never answers (docs/chat.md "The browser's door")
    const headers = { accept: 'application/json', 'x-hearth-chat': '1', ...this.headers };
    if (body !== undefined) headers['content-type'] = 'application/json';
    if (this.device) headers['x-hearth-device'] = this.device;
    let res;
    try {
      res = await this.f(this.base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body),
        credentials: 'same-origin', cache: 'no-store', referrerPolicy: 'no-referrer', redirect: 'error', signal });
    } catch {
      throw new ApiError(0, 'The realm could not be reached. Check the connection; nothing was lost.');
    }
    let j = null;
    try { j = await res.json(); } catch { /* not JSON */ }
    if (!res.ok) throw new ApiError(res.status, (j && j.error) || `the realm answered ${res.status}`, j);
    return j;
  }
}

const seqNum = (s) => { const m = /^c1\.(\d+)$/.exec(s || ''); return m ? Number(m[1]) : null; };
const msgKey = (ts, id) => `${String(Math.max(0, Math.floor(ts))).padStart(15, '0')}:${id}`;
const uniq = (a) => [...new Set(a)];
const normAddr = (a) => String(a || '').trim().toLowerCase();
const ADDR = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
// the core's refusal of a person whose relay holds no device on their signed list (hearth-chat-core 0.1.1, NoCurrentDevice)
const NO_CURRENT = /^(\S+@\S+) has no current chat device/;
// (a person whose new identity this device has not accepted yet looks the same to the core: their new device is not on
// the list it knows -- say that instead)
export function plainError(e, changed = []) {
  const s = typeof e === 'string' ? e : (e && e.message) || String(e);
  const m = NO_CURRENT.exec(s);
  if (m && changed.includes(m[1])) return new Error(`${m[1]}'s safety number changed: they may have set chat up again. Review and accept it first (in a conversation with them, or "Safety number").`);
  if (m) return new Error(`${m[1]} has not set chat up again on any current device.`);
  return e instanceof Error ? e : new Error(s);
}
// the account's device ids a claim handed out, by address (to name the people whose old devices were left out)
const ownersOf = (claim, ids) => uniq((ids || []).map((d) => (claim.key_packages || []).find((k) => k.device_id === d)?.address || '').filter(Boolean));
export const MAX_PEOPLE = 50;
const KEY_PACKAGES = 30;

export class Engine {
  constructor({ w, api, idb, subtle = globalThis.crypto.subtle, now = () => Date.now(), boot, address, emit = () => {}, label = 'Browser' }) {
    Object.assign(this, { w, api, idb, subtle, now, boot, emit, label });
    this.address = normAddr(address);
    this.store = null;
    this.client = null;
    this.key = null;
    this.cursor = '';
    this.viewing = null;
    this.q = Promise.resolve();
    this.manualLock = false;
    this.ackHook = null;
  }

  // one operation at a time: the MLS state and the store are not shared between two awaits
  run(fn) {
    const p = this.q.then(() => fn());
    this.q = p.catch(() => {});
    return p;
  }

  // ---- the store ---------------------------------------------------------------------------------------------------
  async open() {
    const recs = await this.idb.records();
    this.store?.free?.();
    this.store = this.w.ChatStore.load(JSON.stringify(recs));
    this.key = await this.idb.getKey();
    return this.info();
  }
  info() {
    const exists = !!this.store && this.store.exists();
    const status = exists ? JSON.parse(this.store.status(this.now(), this.boot)) : null;
    return { exists, unlocked: exists && !this.store.is_locked() && !!this.client, status, address: this.address, manualLock: this.manualLock };
  }
  async mix(challenge) {
    if (!this.key) throw new Error('this browser lost its device key: the chat store here cannot be opened');
    return new Uint8Array(await this.subtle.sign('HMAC', this.key, challenge));
  }
  async persist() {
    if (this.client && this.store.exists() && !this.store.is_locked()) this.store.save_client(this.client);
    const c = JSON.parse(this.store.take_changes());
    await this.idb.apply(c);
    return c;
  }
  putJ(ns, key, v) { this.store.put(ns, key, enc.encode(JSON.stringify(v))); }
  getJ(ns, key) { const b = this.store.get(ns, key); return b ? JSON.parse(dec.decode(b)) : null; }
  keysOf(ns) { return JSON.parse(this.store.keys(ns)); }
  del(ns, key) { this.store.delete(ns, key); }

  // ---- first use: the passcode, the device, the identity -------------------------------------------------------------
  // does the account have a chat identity already (another browser or app made one)?
  async existingIdentity() {
    try { await this.api.call('GET', `/identity/${encodeURIComponent(this.address)}`); return true; } catch (e) {
      if (e.status === 404) return false;
      throw e;
    }
  }
  async create({ kind, text, window, wipeAfter = 0, code }) {
    if (this.store.exists()) throw new Error('a chat store exists on this browser already');
    if (!this.key) {
      this.key = await this.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      await this.idb.putKey(this.key);
    }
    const ch = this.store.begin_create(kind, text, window, wipeAfter);
    this.store.finish_create(await this.mix(ch), this.now(), this.boot);
    await this.persist();
    await this.cacheUnlock();
    await this.register({ code });
    return this.info();
  }
  // the server half of first use (again after a failure: the store knows whether it is done). `code`: when this browser
  // REPLACES the account's chat identity (set up again) and the account has a second factor, the relay asks for a fresh
  // code -- 403 {needs: "code"} -- and the page asks the person, then calls register({code}) (docs/chat.md "Setting chat
  // up again"); a first identity, or a new device list under the same key, needs none
  async register({ code } = {}) {
    let me = this.getJ('state', 'me');
    if (!me) {
      const d = await this.api.call('POST', '/devices', { label: this.label, kind: 'web' });
      me = { address: this.address, device_id: d.device_id, label: this.label, created: this.now(), published: false };
      this.putJ('state', 'me', me);
      await this.persist();
    }
    this.api.device = me.device_id;
    if (!this.client) {
      this.client = this.store.load_client() || new this.w.ChatClient(this.address, me.device_id);
    }
    if (!me.published) {
      if (!me.identity) {
        me.identity = JSON.parse(this.client.create_identity('web', this.label, this.now()));
        // a new identity: the account's devices of an earlier setup go once it is published (format-v1 8.5)
        me.retireStale = true;
        this.putJ('state', 'me', me);
        await this.persist();
      }
      await this.api.call('PUT', '/identity', code ? { ...me.identity, code: String(code) } : me.identity);
      await this.api.call('POST', '/keypackages', JSON.parse(this.client.key_packages_body(KEY_PACKAGES)));
      me.published = true;
      delete me.identity;
      this.putJ('state', 'me', me);
      await this.persist();
    }
    if (me.retireStale) await this.retireStaleDevices(me);
    this.cursor = this.getJ('state', 'cursor') || '';
  }
  // After a NEW identity is published (first use here, or set up again after "Forget chat on this browser"): the
  // account's devices the relay still holds that the new signed list does not name are removed -- chat-devices, the
  // core's stale_own_devices, chat-device-remove for each (hearth-chat-core docs/format-v1.md 8.5). Until that is done
  // other clients skip those devices. A failure is not fatal: it is tried again at the next unlock.
  async retireStaleDevices(me = this.getJ('state', 'me')) {
    if (!me || !me.retireStale) return [];
    let gone = [];
    try {
      const ans = await this.api.call('GET', '/devices');
      const stale = JSON.parse(this.client.stale_own_devices(JSON.stringify(ans)));
      for (const d of stale) {
        try { await this.api.call('DELETE', `/devices/${d}`); } catch (e) { if (e.status !== 404) throw e; }
        gone.push(d);
      }
    } catch { return gone; }
    me.retireStale = false;
    this.putJ('state', 'me', me);
    await this.persist();
    if (gone.length) this.emit('stale-removed', { count: gone.length });
    return gone;
  }

  // ---- the lock ----------------------------------------------------------------------------------------------------
  async unlock(kind, text) {
    let ch;
    try {
      ch = this.store.begin_unlock(kind, text, this.now(), this.boot);
    } catch (e) { await this.afterFailure(); throw e; }
    try {
      this.store.finish_unlock(await this.mix(ch), this.now(), this.boot);
    } catch (e) { await this.afterFailure(); throw e; }
    await this.persist();
    await this.cacheUnlock();
    this.manualLock = false;
    await this.afterUnlock();
    return this.info();
  }
  // a wrong passcode is counted in the store's header (and a wipe after N clears it): written at once, so a reload
  // neither forgets the count nor brings the wiped records back
  async afterFailure() {
    const c = JSON.parse(this.store.take_changes());
    await this.idb.apply(c);
    if (c.cleared) {
      // the store erased itself (wipe after N wrong passcodes): start from nothing, as on a new browser
      this.store.free?.();
      this.store = this.w.ChatStore.load('[]');
      this.emit('wiped', {});
    }
  }
  async cacheUnlock() {
    const st = JSON.parse(this.store.status(this.now(), this.boot));
    if (st.window === 'every-open') return;
    const ch = this.store.session_challenge(this.now(), this.boot);
    this.store.cache_unlock(await this.mix(ch), this.now(), this.boot);
    await this.persist();
  }
  // within the unlock window and the same browser session: no passcode (never after a browser restart)
  async resume() {
    const ch = this.store.resume_challenge(this.now(), this.boot);
    this.store.finish_resume(await this.mix(ch), this.now(), this.boot);
    await this.persist();
    await this.afterUnlock();
    return this.info();
  }
  async afterUnlock() {
    this.client = this.store.load_client();
    const me = this.getJ('state', 'me');
    if (me) this.api.device = me.device_id;
    if (!me || !me.published || !this.client || me.retireStale) await this.register();
    this.cursor = this.getJ('state', 'cursor') || '';
    this.migrateVerified();
  }
  // an earlier build of this page kept verified marks in a namespace of its own: move them onto the core's trust store
  // (once; a mark whose identity key changed since is dropped, as the core would have)
  migrateVerified() {
    const old = this.keysOf('verified');
    if (!old.length) return;
    for (const a of old) {
      const v = this.getJ('verified', a);
      const ident = this.getJ('ident', a);
      if (v && ident && !ident.changed && ident.key === v.key) { try { this.client.set_verified(a, true); } catch { /* unknown to the core */ } }
      this.del('verified', a);
    }
    return this.persist();
  }
  async lock() {
    if (this.client) this.store.save_client(this.client);
    this.client?.free?.();
    this.client = null;
    this.store.lock_hard();       // the cached unlock goes too: a reload in this session needs the passcode
    this.manualLock = true;
    await this.idb.apply(JSON.parse(this.store.take_changes()));
    return this.info();
  }

  // ---- delivery ----------------------------------------------------------------------------------------------------
  async sync() {
    for (let i = 0; i < 50; i++) {
      const page = await this.api.call('GET', `/changes?since=${encodeURIComponent(this.cursor)}&limit=200`);
      await this.ingestPage(page);
      if (!page.more) break;
    }
  }
  // a chat-changes / chat-wait page or a live frame's items
  async ingestPage(page) {
    if (!this.client) return { events: [] };
    const have = seqNum(this.cursor);
    const items = (page.items || []).filter((it) => have === null || seqNum(it.seq) === null || seqNum(it.seq) > have);
    if (!items.length) {
      if (page.cursor && (have === null || (seqNum(page.cursor) ?? 0) >= have)) { this.cursor = page.cursor; }
      return { events: [] };
    }
    const r = JSON.parse(this.client.ingest(JSON.stringify({ items })));
    for (const a of r.lists_needed || []) await this.fetchTrust(a);
    const out = await this.applyEvents(r.events, r.errors || []);
    this.cursor = page.cursor || items[items.length - 1].seq;
    this.putJ('state', 'cursor', this.cursor);
    await this.persist();
    if (this.ackHook) this.ackHook(this.cursor); else await this.api.call('POST', '/ack', { cursor: this.cursor });
    for (const gid of out.commitFor) await this.commitPending(gid);
    if (out.touched.size) this.emit('changed', { gids: [...out.touched] });
    if (out.arrived) this.emit('arrived', { count: out.arrived });
    return r;
  }

  async fetchTrust(address) {
    let a;
    try { a = await this.api.call('GET', `/identity/${encodeURIComponent(address)}`); } catch (e) {
      if (e.status === 404) return 'none';
      throw e;
    }
    try {
      const res = this.client.trust_identity(address, JSON.stringify(a), this.now());
      const seen = this.getJ('ident', address);
      if (!seen || seen.key !== a.identity_key) this.putJ('ident', address, { key: a.identity_key, changed: false });
      return res;
    } catch (e) {
      const s = String(e);
      if (s.startsWith('identity-changed')) {
        this.putJ('ident', address, { key: a.identity_key, changed: true });
        this.emit('changed', { gids: [] });
        return 'changed';
      }
      this.putJ('ident', address, { ...(this.getJ('ident', address) || {}), problem: s });
      return 'refused';
    }
  }

  addSystem(gid, text, ts = this.now()) {
    const id = `sys-${ts}-${Math.random().toString(36).slice(2, 8)}`;
    this.putJ(`msg:${gid}`, msgKey(ts, id), { id, ts, kind: 'system', text });
  }
  meta(gid) {
    return this.getJ('conv', gid) || { gid, created_ts: this.now(), last_ts: this.now(), unread: 0, preview: '', people: [] };
  }
  // the conversation's old devices: members whose account's current signed list does not name them
  staleOf(gid) {
    try { return JSON.parse(this.client.stale_members(gid)); } catch { return []; }
  }
  people(gid) {
    try {
      return uniq(JSON.parse(this.client.conversations()).find((g) => g.group_id === gid)?.members.map((m) => m.address) || []);
    } catch { return []; }
  }

  async applyEvents(events, errors) {
    const touched = new Set();
    const commitFor = new Set();
    let arrived = 0;
    const metas = new Map();
    const M = (gid) => { if (!metas.has(gid)) metas.set(gid, this.meta(gid)); touched.add(gid); return metas.get(gid); };
    for (const e of events) {
      const gid = e.group_id;
      if (e.type === 'joined') {
        const m = M(gid);
        m.request = !!e.request; m.inviter = e.inviter || null; m.last_ts = this.now(); m.active = true;
        this.addSystem(gid, e.inviter && e.inviter !== this.address ? `${e.inviter} started this conversation with you.` : 'You joined.');
        // the core's problems at the join are about lists this device had not fetched yet: the check below, once
        // every member's list is here, says what is still wrong
        if (e.inviter !== this.address) arrived++;
      } else if (e.type === 'message') {
        const m = M(gid);
        const from = e.sender?.address;
        const mine = from === this.address;
        const ts = e.ts || this.now();
        if (e.kind === 'text' || e.kind === 'reply') {
          const key = msgKey(ts, e.id);
          this.putJ(`msg:${gid}`, key, { id: e.id, ts, from, kind: e.kind, text: e.text, to: e.to || null, state: 'received' });
          this.putJ('mid', e.id, { gid, key });
          if (e.text) this.store.index(e.id, e.text);
          m.last_ts = Math.max(m.last_ts || 0, ts);
          m.preview = (e.text || '').slice(0, 120);
          m.preview_from = from;
          if (!mine) { if (this.viewing !== gid) m.unread = (m.unread || 0) + 1; arrived++; }
        } else if (e.kind === 'reaction') {
          const k = `${e.to}|${from}`;
          if (e.emoji) this.putJ(`react:${gid}`, k, { emoji: e.emoji, from, to: e.to, ts }); else this.del(`react:${gid}`, k);
        } else if (e.kind === 'group-meta') {
          m.name = e.name || '';
          this.addSystem(gid, e.name ? `${from} named the conversation “${e.name}”.` : `${from} removed the conversation's name.`, ts);
        } else if (e.kind === 'edit' || e.kind === 'delete') {
          const where = e.to && this.getJ('mid', e.to);
          const rec = where && this.getJ(`msg:${gid}`, where.key);
          if (rec && rec.from === from) {
            if (e.kind === 'edit') { rec.text = e.text; rec.edited = true; this.store.index(rec.id, e.text || ''); } else { rec.text = null; rec.deleted = true; }
            this.putJ(`msg:${gid}`, where.key, rec);
          }
        } else {
          this.addSystem(gid, 'Someone sent something this version of the page cannot show yet.', ts);
        }
      } else if (e.type === 'commit') {
        const m = M(gid);
        const before = new Set(m.people || []);
        const now = new Set(this.people(gid));
        for (const a of uniq((e.added || []).map((x) => x.address))) {
          this.addSystem(gid, before.has(a) ? `${a} added a device.` : `${a} joined.`);
        }
        for (const a of uniq((e.removed || []).map((x) => x.address))) {
          if (a === this.address && e.removed_me) continue;
          this.addSystem(gid, now.has(a) ? `${a} removed a device.` : `${a} left the conversation.`);
        }
        if (e.removed_me) { m.active = false; this.addSystem(gid, 'You are no longer in this conversation.'); }
        for (const p of e.problems || []) this.addSystem(gid, `Warning: a change was refused: ${p}`);
      } else if (e.type === 'proposal') {
        commitFor.add(gid);
      }
    }
    for (const err of errors) if (err.group_id && /not.*member|unlisted|ghost|forged/i.test(err.error || '')) this.addSystem(err.group_id, `Warning: ${err.error}`);
    for (const [gid, m] of metas) {
      m.people = this.people(gid);
      // every member is checked against its account's signed device list: fetch the lists this device lacks first
      for (const a of m.people) if (!this.getJ('ident', a)) { try { await this.fetchTrust(a); } catch { /* checked below */ } }
      try {
        // a device its owner's new list does not name is an old one (they set chat up again): an information line
        // and "Remove old devices", not a warning
        const stale = this.staleOf(gid);
        const probs = JSON.parse(this.client.check_group(gid)).filter((p) => !stale.some((d) => p.includes(d.device_id)));
        const sig = probs.join('|');
        if (probs.length && sig !== m.problems) for (const p of probs) this.addSystem(gid, `Warning: ${p}`);
        m.problems = sig;
        const ssig = stale.map((d) => d.device_id).sort().join('|');
        if (stale.length && ssig !== m.stale) for (const a of uniq(stale.map((d) => d.address))) this.addSystem(gid, `${a} has an old device in this conversation (from before they set chat up again).`);
        m.stale = ssig;
      } catch { /* a conversation this device left */ }
      this.putJ('conv', gid, m);
    }
    return { touched, commitFor, arrived };
  }

  // a member's leave waits for a commit: whichever member sees it first makes it (a 409: another did)
  async commitPending(gid) {
    let body;
    try { body = this.client.commit_pending(gid); } catch { return; }
    if (body === 'null') return;
    try {
      await this.api.call('POST', `/conversations/${gid}/commits`, JSON.parse(body));
      this.client.commit_accepted(gid);
    } catch (e) {
      try { this.client.commit_refused(gid); } catch { /* gone */ }
      if (e.status !== 409) throw e;
    }
    await this.persist();
  }

  // post a commit made by `make()`; a 409 (the conversation moved on) fetches, applies and makes it again
  async postCommit(gid, make) {
    for (let attempt = 0; attempt < 4; attempt++) {
      const body = JSON.parse(make());
      await this.persist();
      try {
        await this.api.call('POST', `/conversations/${gid}/commits`, body);
        this.client.commit_accepted(gid);
        await this.persist();
        return body;
      } catch (e) {
        try { this.client.commit_refused(gid); } catch { /* nothing pending */ }
        await this.persist();
        if (e.status !== 409) throw e;
        await this.sync();
      }
    }
    throw new Error('The conversation kept changing; try again in a moment.');
  }

  // ---- what the page shows -------------------------------------------------------------------------------------------
  title(name, people) {
    const others = people.filter((a) => a !== this.address);
    return name || (others.length ? others.join(', ') : 'Only you');
  }
  conversations() {
    const core = JSON.parse(this.client.conversations());
    const out = core.map((g) => {
      const m = this.meta(g.group_id);
      const people = uniq(g.members.map((x) => x.address));
      const others = people.filter((a) => a !== this.address);
      return {
        gid: g.group_id, title: this.title(g.name || m.name, people), named: !!(g.name || m.name), request: !!g.request, active: !!g.active,
        people, others, unread: m.unread || 0, last_ts: m.last_ts || m.created_ts || 0, preview: m.preview || '',
        preview_mine: m.preview_from === this.address, group: others.length > 1 || !!(g.name || m.name),
        changed: others.some((a) => this.getJ('ident', a)?.changed),
        stale: (g.stale_devices || []).map((d) => ({ address: d.address, device_id: d.device_id })),
      };
    });
    return out.sort((a, b) => b.last_ts - a.last_ts);
  }
  thread(gid, limit = 300) {
    const conv = this.conversations().find((c) => c.gid === gid);
    if (!conv) return null;
    const keys = this.keysOf(`msg:${gid}`).sort().slice(-limit);
    const reacts = {};
    for (const k of this.keysOf(`react:${gid}`)) {
      const r = this.getJ(`react:${gid}`, k);
      if (!r) continue;
      ((reacts[r.to] ||= {})[r.emoji] ||= []).push(r.from);
    }
    const messages = keys.map((k) => this.getJ(`msg:${gid}`, k)).filter(Boolean).map((m) => {
      let quote = null;
      if (m.to) {
        const where = this.getJ('mid', m.to);
        const q = where && this.getJ(`msg:${where.gid}`, where.key);
        quote = q ? { from: q.from, text: q.deleted ? 'deleted' : q.text } : { from: '', text: 'an earlier message' };
      }
      return { id: m.id, ts: m.ts, from: m.from, mine: m.from === this.address, kind: m.kind, text: m.text, deleted: !!m.deleted, edited: !!m.edited,
        state: m.state, quote, reactions: reacts[m.id] || {} };
    });
    const idents = Object.fromEntries(conv.others.map((a) => [a, { ...(this.getJ('ident', a) || {}), verified: this.client.is_verified(a) }]));
    return { ...conv, messages, idents, me: this.address };
  }
  async view(gid) {
    this.viewing = gid;
    if (!gid) return;
    const m = this.getJ('conv', gid);
    if (m && m.unread) { m.unread = 0; this.putJ('conv', gid, m); await this.persist(); }
  }
  unreadTotal() {
    return this.keysOf('conv').reduce((a, g) => a + ((this.getJ('conv', g) || {}).unread || 0), 0);
  }
  search(q) {
    if (!q.trim()) return [];
    let ids = [];
    try { ids = JSON.parse(this.store.search(q)); } catch { return []; }
    const out = [];
    for (const id of ids.slice(0, 50)) {
      const w = this.getJ('mid', id);
      const m = w && this.getJ(`msg:${w.gid}`, w.key);
      if (m && !m.deleted) out.push({ gid: w.gid, id, ts: m.ts, from: m.from, text: m.text });
    }
    return out.sort((a, b) => b.ts - a.ts);
  }

  // ---- sending ------------------------------------------------------------------------------------------------------
  async postMessage(gid, key, rec) {
    try {
      const { id, ...body } = rec.out;
      await this.api.call('POST', `/conversations/${gid}/messages`, body);
      rec.state = 'sent';
      delete rec.out;
      this.putJ(`msg:${gid}`, key, rec);
      await this.persist();
      return true;
    } catch (e) {
      if (e.status === 409) {
        // made at an epoch the relay no longer takes: catch up, encrypt again
        await this.sync();
        rec.out = JSON.parse(rec.kind === 'reply' ? this.client.send_text(gid, rec.text, rec.to, this.now()) : this.client.send_text(gid, rec.text, undefined, this.now()));
        this.putJ(`msg:${gid}`, key, rec);
        await this.persist();
        return this.postMessage(gid, key, rec);
      }
      rec.state = 'failed';
      rec.error = e.message;
      this.putJ(`msg:${gid}`, key, rec);
      await this.persist();
      throw e;
    }
  }
  async send(gid, text, replyTo = null) {
    text = String(text);
    if (!text.trim()) throw new Error('Nothing to send.');
    const out = JSON.parse(this.client.send_text(gid, text, replyTo || undefined, this.now()));
    const ts = this.now();
    const key = msgKey(ts, out.id);
    const rec = { id: out.id, ts, from: this.address, kind: replyTo ? 'reply' : 'text', text, to: replyTo, state: 'sending', out };
    this.putJ(`msg:${gid}`, key, rec);
    this.putJ('mid', out.id, { gid, key });
    this.store.index(out.id, text);
    const m = this.meta(gid);
    m.last_ts = ts; m.preview = text.slice(0, 120); m.preview_from = this.address;
    if (m.request) m.request = false;
    this.putJ('conv', gid, m);
    await this.persist();                 // the ratchet moved: written before anything leaves
    this.emit('changed', { gids: [gid] });
    try { await this.postMessage(gid, key, rec); } catch { /* shown as failed, with Retry */ }
    this.emit('changed', { gids: [gid] });
    return out.id;
  }
  async retry(gid, id) {
    const w = this.getJ('mid', id);
    const rec = w && this.getJ(`msg:${gid}`, w.key);
    if (!rec || rec.state !== 'failed') return;
    rec.state = 'sending';
    await this.postMessage(gid, w.key, rec);
    this.emit('changed', { gids: [gid] });
  }
  async react(gid, to, emoji) {
    const mineKey = `${to}|${this.address}`;
    const cur = this.getJ(`react:${gid}`, mineKey);
    const next = cur && cur.emoji === emoji ? '' : emoji;
    const out = JSON.parse(this.client.react(gid, to, next, this.now()));
    if (next) this.putJ(`react:${gid}`, mineKey, { emoji: next, from: this.address, to, ts: this.now() }); else this.del(`react:${gid}`, mineKey);
    await this.persist();
    const { id, ...body } = out;
    await this.api.call('POST', `/conversations/${gid}/messages`, body);
    this.emit('changed', { gids: [gid] });
  }
  async rename(gid, name) {
    name = String(name || '').trim().slice(0, 100);
    const out = JSON.parse(this.client.rename(gid, name, this.now()));
    const m = this.meta(gid); m.name = name; this.putJ('conv', gid, m);
    this.addSystem(gid, name ? `You named the conversation “${name}”.` : 'You removed the conversation\'s name.');
    await this.persist();
    const { id, ...body } = out;
    await this.api.call('POST', `/conversations/${gid}/messages`, body);
    this.emit('changed', { gids: [gid] });
  }

  // ---- starting conversations, membership -------------------------------------------------------------------------
  cleanAddresses(list) {
    const out = uniq(list.map(normAddr).filter(Boolean)).filter((a) => a !== this.address);
    const bad = out.filter((a) => !ADDR.test(a));
    if (bad.length) throw new Error(`${bad.join(', ')} ${bad.length === 1 ? 'is not an address' : 'are not addresses'}.`);
    return out;
  }
  async lookup(address) {
    const a = normAddr(address);
    const r = await this.api.call('GET', `/lookup?address=${encodeURIComponent(a)}`);
    if (typeof r.available === 'boolean') return r.available;
    return !!(r.exists && r.accepts !== false && r.has_identity !== false);
  }
  unreachable(list) {
    return `${list.join(', ')}: no one there can be reached by chat. The address may not be on this realm, may not have set up chat yet, or may not take chats from you.`;
  }
  async claim(addresses) {
    const c = await this.api.call('POST', '/keypackages/claim', { addresses });
    const missing = uniq([...(c.missing || []), ...(c.refused || [])]).filter((a) => a !== this.address);
    return { c, missing };
  }
  async newConversation(list, name = '') {
    const addresses = this.cleanAddresses(list);
    if (!addresses.length) throw new Error('Type the address of the person to chat with.');
    if (addresses.length + 1 > MAX_PEOPLE) throw new Error(`A conversation holds ${MAX_PEOPLE} people at most.`);
    const no = [];
    for (const a of addresses) if (!(await this.lookup(a))) no.push(a);
    if (no.length) throw new Error(this.unreachable(no));
    const changed = [];
    for (const a of [...addresses, this.address]) if ((await this.fetchTrust(a)) === 'changed') changed.push(a);
    const { c, missing } = await this.claim([...addresses, this.address]);
    if (missing.length) throw new Error(this.unreachable(missing));
    let create;
    try { create = JSON.parse(this.client.create_conversation(JSON.stringify(c))); } catch (e) { throw plainError(e, changed); }
    const gid = create.group_id;
    await this.persist();
    try {
      await this.api.call('POST', '/conversations', create);
    } catch (e) {
      try { this.client.forget(gid); } catch { /* never made */ }
      await this.persist();
      throw e;
    }
    const m = this.meta(gid);
    m.people = this.people(gid); m.active = true; m.request = false;
    this.putJ('conv', gid, m);
    this.addSystem(gid, addresses.length > 1 ? `You started a group with ${addresses.join(', ')}.` : `You started a conversation with ${addresses[0]}.`);
    for (const a of ownersOf(c, create.skipped_devices)) this.addSystem(gid, `${a} has an old device that was left out.`);
    await this.persist();
    if (name && name.trim()) await this.rename(gid, name);
    this.emit('changed', { gids: [gid] });
    return gid;
  }
  async add(gid, list) {
    const addresses = this.cleanAddresses(list).filter((a) => !this.people(gid).includes(a));
    if (!addresses.length) throw new Error('They are in the conversation already.');
    if (this.people(gid).length + addresses.length > MAX_PEOPLE) throw new Error(`A conversation holds ${MAX_PEOPLE} people at most.`);
    const no = [];
    for (const a of addresses) if (!(await this.lookup(a))) no.push(a);
    if (no.length) throw new Error(this.unreachable(no));
    const changed = [];
    for (const a of addresses) if ((await this.fetchTrust(a)) === 'changed') changed.push(a);
    await this.sync();
    const { c, missing } = await this.claim(addresses);
    if (missing.length) throw new Error(this.unreachable(missing));
    let body;
    try { body = await this.postCommit(gid, () => this.client.add(gid, JSON.stringify(c))); } catch (e) { throw plainError(e, changed); }
    const m = this.meta(gid); const before = m.people || [];
    m.people = this.people(gid); this.putJ('conv', gid, m);
    for (const a of addresses) if (!before.includes(a)) this.addSystem(gid, `You added ${a}.`);
    for (const a of ownersOf(c, body.skipped_devices)) this.addSystem(gid, `${a} has an old device that was left out.`);
    await this.persist();
    this.emit('changed', { gids: [gid] });
  }
  async remove(gid, address) {
    const a = normAddr(address);
    await this.sync();
    await this.postCommit(gid, () => this.client.remove_account(gid, a));
    const m = this.meta(gid); m.people = this.people(gid); this.putJ('conv', gid, m);
    this.addSystem(gid, `You removed ${a}.`);
    await this.persist();
    this.emit('changed', { gids: [gid] });
  }
  // "Remove old devices": a commit that takes out every member its account's list no longer names
  async removeStale(gid) {
    await this.sync();
    const stale = this.staleOf(gid);
    if (!stale.length) return 0;
    await this.postCommit(gid, () => {
      const b = this.client.remove_stale(gid);
      if (b === 'null') throw new Error('No old devices to remove any more.');
      return b;
    });
    const m = this.meta(gid); m.people = this.people(gid); m.stale = ''; this.putJ('conv', gid, m);
    this.addSystem(gid, `You removed old devices of ${uniq(stale.map((d) => d.address)).join(', ')}.`);
    await this.persist();
    this.emit('changed', { gids: [gid] });
    return stale.length;
  }
  async leave(gid) {
    await this.sync();
    const props = JSON.parse(this.client.leave(gid));
    await this.persist();
    for (const p of props) await this.api.call('POST', `/conversations/${gid}/proposals`, p);
    const m = this.meta(gid); m.leaving = true; this.putJ('conv', gid, m);
    this.addSystem(gid, 'You left. The others’ apps take you out when they next connect.');
    await this.persist();
    this.emit('changed', { gids: [gid] });
  }
  async answerRequest(gid, answer) {
    // the realm's own record of the request (a relay without it answers 404: the choice still holds here)
    try { await this.api.call('POST', `/requests/${gid}/${answer}`); } catch (e) { if (e.status !== 404 && e.status !== 405) throw e; }
    if (answer === 'accept') {
      this.client.accept(gid);
      const m = this.meta(gid); m.request = false; this.putJ('conv', gid, m);
    } else {
      this.forgetConversation(gid);
    }
    await this.persist();
    this.emit('changed', { gids: [gid] });
  }
  forgetConversation(gid) {
    try { this.client.forget(gid); } catch { /* gone */ }
    for (const ns of [`msg:${gid}`, `react:${gid}`]) for (const k of this.keysOf(ns)) this.del(ns, k);
    this.del('conv', gid);
  }
  async removeConversation(gid) {
    this.forgetConversation(gid);
    await this.persist();
    this.emit('changed', { gids: [gid] });
  }

  // ---- verifying people ----------------------------------------------------------------------------------------------
  safety(address) {
    const a = normAddr(address);
    const number = this.client.safety_number(a);
    const ident = this.getJ('ident', a) || {};
    return { address: a, number, qr: `hcsn1:${number.replace(/\s+/g, '')}`, verified: this.client.is_verified(a), changed: !!ident.changed, trust: JSON.parse(this.client.trust_info(a)) };
  }
  async setVerified(address, yes) {
    const a = normAddr(address);
    const ident = this.getJ('ident', a);
    if (yes && (!ident || ident.changed)) throw new Error('Accept the new safety number first.');
    this.client.set_verified(a, !!yes);
    await this.persist();
    this.emit('changed', { gids: [] });
  }
  async acceptIdentityChange(address) {
    const a = normAddr(address);
    const ans = await this.api.call('GET', `/identity/${encodeURIComponent(a)}`);
    this.client.accept_identity_change(a, JSON.stringify(ans), this.now());
    this.putJ('ident', a, { key: ans.identity_key, changed: false });
    await this.persist();
    await this.sync();
    this.emit('changed', { gids: [] });
  }

  // ---- settings ------------------------------------------------------------------------------------------------------
  async settings() {
    const s = await this.api.call('GET', '/settings');
    const w = s.who_may_start || 'anyone';
    return { whoMayStart: w === 'known' || w === 'contacts_or_chatted' ? 'known' : 'anyone', messageRequests: s.message_requests !== false, vocab: w.includes('_') ? 'realm' : 'short' };
  }
  async setSettings({ whoMayStart, messageRequests }) {
    const cur = await this.settings();
    const body = {};
    if (whoMayStart) body.who_may_start = cur.vocab === 'realm' ? (whoMayStart === 'known' ? 'contacts_or_chatted' : 'anyone_in_realm') : whoMayStart;
    if (typeof messageRequests === 'boolean') body.message_requests = messageRequests;
    await this.api.call('PUT', '/settings', body);
    return this.settings();
  }
  async devices() {
    const r = await this.api.call('GET', '/devices');
    const me = this.getJ('state', 'me');
    return (r.devices || r.items || []).filter((d) => !d.revoked_at && !d.revoked).map((d) => ({ id: d.device_id, label: d.label, kind: d.kind, last_seen: d.last_seen_at || null, current: d.device_id === me?.device_id }));
  }
  lockSettings() {
    const st = JSON.parse(this.store.status(this.now(), this.boot));
    return { kind: st.kind, window: st.window, wipeAfter: st.wipe_after || 0 };
  }

  // The lock setting: the window and the wipe (the store unlocked). The cached unlock goes with it; one is written
  // again for the new window.
  async setLock({ window, wipeAfter = 0 }) {
    this.store.set_policy(window, wipeAfter);
    await this.persist();
    await this.cacheUnlock();
    return this.lockSettings();
  }
  // A new passcode, in the core's three steps around the two device-key signatures; the data key and every record
  // stay. The old passcode is checked (a wrong one counts like a wrong unlock).
  async changePasscode({ oldKind, oldText, kind, text }) {
    let ch2;
    try {
      const ch1 = this.store.begin_change_passcode(oldKind, oldText, kind, text, this.now(), this.boot);
      ch2 = this.store.continue_change_passcode(await this.mix(ch1), this.now(), this.boot);
    } catch (e) { await this.afterFailure(); throw e; }
    this.store.finish_change_passcode(await this.mix(ch2));
    await this.persist();
    await this.cacheUnlock();
    return this.lockSettings();
  }

  // Forget chat on this browser: the device leaves the account (the realm stops delivering to it at once) and every
  // record here goes, the device key with them.
  async forget() {
    const me = this.store.exists() && !this.store.is_locked() ? this.getJ('state', 'me') : null;
    if (me) { try { await this.api.call('DELETE', `/devices/${me.device_id}`); } catch { /* removed already, or offline */ } }
    this.client?.free?.();
    this.client = null;
    await this.idb.destroy();
  }
}
