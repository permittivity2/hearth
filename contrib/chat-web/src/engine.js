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
  async call(method, path, body) {
    const headers = { accept: 'application/json', ...this.headers };
    if (body !== undefined) headers['content-type'] = 'application/json';
    if (this.device) headers['x-hearth-device'] = this.device;
    let res;
    try {
      res = await this.f(this.base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body),
        credentials: 'same-origin', cache: 'no-store', referrerPolicy: 'no-referrer', redirect: 'error' });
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
  async create({ kind, text, window, wipeAfter = 0 }) {
    if (this.store.exists()) throw new Error('a chat store exists on this browser already');
    if (!this.key) {
      this.key = await this.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      await this.idb.putKey(this.key);
    }
    const ch = this.store.begin_create(kind, text, window, wipeAfter);
    this.store.finish_create(await this.mix(ch), this.now(), this.boot);
    await this.persist();
    await this.cacheUnlock();
    await this.register();
    return this.info();
  }
  // the server half of first use (again after a failure: the store knows whether it is done)
  async register() {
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
        this.putJ('state', 'me', me);
        await this.persist();
      }
      await this.api.call('PUT', '/identity', me.identity);
      await this.api.call('POST', '/keypackages', JSON.parse(this.client.key_packages_body(KEY_PACKAGES)));
      me.published = true;
      delete me.identity;
      this.putJ('state', 'me', me);
      await this.persist();
    }
    this.cursor = this.getJ('state', 'cursor') || '';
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
    if (!me || !me.published || !this.client) await this.register();
    this.cursor = this.getJ('state', 'cursor') || '';
  }
  lock() {
    this.client?.free?.();
    this.client = null;
    this.store.lock();
    this.manualLock = true;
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
    // a Welcome starts a new batch: the events before it are applied first (a removal drops the old MLS group, so a
    // Welcome back into the same conversation in the same page is taken: see applyEvents)
    const batches = [];
    for (const it of items) { if (!batches.length || it.kind === 'welcome') batches.push([]); batches.at(-1).push(it); }
    const r = { events: [], errors: [], lists_needed: [] };
    const out = { touched: new Set(), commitFor: new Set(), arrived: 0 };
    for (const batch of batches) {
      // a Welcome into a conversation this device still holds an old MLS group of (it was removed while away and added
      // back): the Welcome is the truth, the old group goes first (core 0.1.0 refuses the Welcome otherwise and spends
      // the key package)
      if (batch[0].kind === 'welcome' && JSON.parse(this.client.conversations()).some((g) => g.group_id === batch[0].group_id)) {
        try { this.client.forget(batch[0].group_id); } catch { /* gone */ }
      }
      const one = JSON.parse(this.client.ingest(JSON.stringify({ items: batch })));
      for (const a of one.lists_needed || []) await this.fetchTrust(a);
      const o = await this.applyEvents(one.events, one.errors || []);
      r.events.push(...one.events); r.errors.push(...(one.errors || [])); r.lists_needed.push(...(one.lists_needed || []));
      for (const g of o.touched) out.touched.add(g);
      for (const g of o.commitFor) out.commitFor.add(g);
      out.arrived += o.arrived;
    }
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
        this.del('verified', address);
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
    const dropped = new Set();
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
        if (e.removed_me) {
          m.active = false;
          this.addSystem(gid, 'You are no longer in this conversation.');
          // core 0.1.0 keeps the old MLS group of a removed device, and a Welcome into the same conversation later is
          // then refused (GroupAlreadyExists, its key package spent): drop the MLS group at once; what this device kept
          // of the conversation stays in the store and is listed as one it left
          dropped.add(gid);
        }
        for (const p of e.problems || []) this.addSystem(gid, `Warning: a change was refused: ${p}`);
      } else if (e.type === 'proposal') {
        commitFor.add(gid);
      }
    }
    for (const err of errors) if (err.group_id && /not.*member|unlisted|ghost|forged/i.test(err.error || '')) this.addSystem(err.group_id, `Warning: ${err.error}`);
    for (const gid of dropped) { try { this.client.forget(gid); } catch { /* gone */ } }
    for (const [gid, m] of metas) {
      if (dropped.has(gid)) { this.putJ('conv', gid, m); continue; }
      m.people = this.people(gid);
      // every member is checked against its account's signed device list: fetch the lists this device lacks first
      for (const a of m.people) if (!this.getJ('ident', a)) { try { await this.fetchTrust(a); } catch { /* checked below */ } }
      try {
        const probs = JSON.parse(this.client.check_group(gid));
        const sig = probs.join('|');
        if (probs.length && sig !== m.problems) for (const p of probs) this.addSystem(gid, `Warning: ${p}`);
        m.problems = sig;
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
      };
    });
    const have = new Set(core.map((g) => g.group_id));
    for (const gid of this.keysOf('conv')) {
      if (have.has(gid)) continue;
      const m = this.getJ('conv', gid);
      if (!m) continue;
      const people = m.people || [];
      const others = people.filter((a) => a !== this.address);
      out.push({ gid, title: this.title(m.name, people), named: !!m.name, request: false, active: false, people, others, unread: m.unread || 0,
        last_ts: m.last_ts || 0, preview: m.preview || '', preview_mine: m.preview_from === this.address, group: others.length > 1 || !!m.name, changed: false });
    }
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
    const idents = Object.fromEntries(conv.others.map((a) => [a, { ...(this.getJ('ident', a) || {}), verified: !!this.getJ('verified', a) }]));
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
    for (const a of [...addresses, this.address]) await this.fetchTrust(a);
    const { c, missing } = await this.claim([...addresses, this.address]);
    if (missing.length) throw new Error(this.unreachable(missing));
    const create = JSON.parse(this.client.create_conversation(JSON.stringify(c)));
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
    for (const a of addresses) await this.fetchTrust(a);
    await this.sync();
    const { c, missing } = await this.claim(addresses);
    if (missing.length) throw new Error(this.unreachable(missing));
    await this.postCommit(gid, () => this.client.add(gid, JSON.stringify(c)));
    const m = this.meta(gid); const before = m.people || [];
    m.people = this.people(gid); this.putJ('conv', gid, m);
    for (const a of addresses) if (!before.includes(a)) this.addSystem(gid, `You added ${a}.`);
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
    return { address: a, number, qr: `hcsn1:${number.replace(/\s+/g, '')}`, verified: !!this.getJ('verified', a), changed: !!ident.changed };
  }
  async setVerified(address, yes) {
    const a = normAddr(address);
    const ident = this.getJ('ident', a);
    if (yes) { if (!ident || ident.changed) throw new Error('Accept the new safety number first.'); this.putJ('verified', a, { key: ident.key, at: this.now() }); } else this.del('verified', a);
    await this.persist();
    this.emit('changed', { gids: [] });
  }
  async acceptIdentityChange(address) {
    const a = normAddr(address);
    const ans = await this.api.call('GET', `/identity/${encodeURIComponent(a)}`);
    this.client.accept_identity_change(a, JSON.stringify(ans), this.now());
    this.putJ('ident', a, { key: ans.identity_key, changed: false });
    this.del('verified', a);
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
    return (r.devices || r.items || []).map((d) => ({ id: d.device_id, label: d.label, kind: d.kind, last_seen: d.last_seen_at || null, current: d.device_id === me?.device_id }));
  }
  lockSettings() {
    const st = JSON.parse(this.store.status(this.now(), this.boot));
    return { kind: st.kind, window: st.window, wipeAfter: st.wipe_after || 0 };
  }

  // A new passcode and/or lock setting. The store's WASM surface (core 0.1.0) has no set_policy / change_passcode yet,
  // so this makes a new store with the new settings and the same device key, copies every value this device keeps
  // into it, rebuilds the search index, and swaps the IndexedDB records in one transaction.
  async changeLock({ kind, text, window, wipeAfter = 0 }) {
    const data = [];
    const nss = ['state', 'conv', 'mid', 'ident', 'verified'];
    for (const g of this.keysOf('conv')) nss.push(`msg:${g}`, `react:${g}`);
    for (const ns of nss) for (const k of this.keysOf(ns)) { const v = this.store.get(ns, k); if (v) data.push([ns, k, v]); }
    const s2 = this.w.ChatStore.load('[]');
    const ch = s2.begin_create(kind, text, window, wipeAfter);
    s2.finish_create(await this.mix(ch), this.now(), this.boot);
    for (const [ns, k, v] of data) s2.put(ns, k, v);
    s2.save_client(this.client);
    for (const [ns, , v] of data) {
      if (!ns.startsWith('msg:')) continue;
      const m = JSON.parse(dec.decode(v));
      if (m.text && m.kind !== 'system' && !m.deleted) s2.index(m.id, m.text);
    }
    const old = this.store;
    this.store = s2;
    const st = JSON.parse(s2.status(this.now(), this.boot));
    if (st.window !== 'every-open') {
      const c2 = s2.session_challenge(this.now(), this.boot);
      s2.cache_unlock(await this.mix(c2), this.now(), this.boot);
    }
    const c = JSON.parse(s2.take_changes());
    await this.idb.replaceAll(c.changes);
    old.lock();
    old.free?.();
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
