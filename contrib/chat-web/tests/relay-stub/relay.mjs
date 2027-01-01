// A copy of hearth-chat-core's tests/relay-stub/relay.mjs at core commit 201b554baddf472a533775051fbac613ef1971ea (release 0.1.1: GET /chat/devices answers like the real relay)
// (the model of the relay the core's own tests use), for this web client's tests; refresh it with the core.
// CHANGED HERE (hearthd 0.147.0, chat release 1): `reset_epoch` in every answer, `setup_epoch` required to register a
// device, `409 {code: "chat_reset_required", reset_epoch}` for a missing/wrong `setup_epoch` or a device id the relay
// holds no row for, and `relay.reset()` (what the server's chat/004 migration does: every identity, device, key package and
// conversation gone, the epoch one higher). `createRelay({resetEpoch: 0})` is a realm where 004 is not applied (no epoch).
// A stand-in for the realm's chat relay (hearthd's `chat` feature), in plain Node with no dependencies: the M1
// relay contract of docs/relay-contract-m1.md (and M0's abilities), in memory. It exists so the core's clients --
// the WASM module (tests/wasm/node.mjs) and hearth-chat-testclient (tests/e2e/testclient.sh) -- can be exercised end
// to end in CI without a Hearth realm. It is NOT the server: the Perl relay in hearthd is, and its own tests and the
// sandbox proofs check the same rules on PostgreSQL.
//
// Authentication: `Authorization: Bearer <address>` (the stub's "token" is the account's address).
// Run as a server: `node relay.mjs PORT` answers http://127.0.0.1:PORT/api/v1/chat/...

// Web APIs only at the top (crypto.getRandomValues, atob): the same module runs in Node and in a browser page.

const EPOCH_LAG = 5;

export function createRelay({ resetEpoch = 1 } = {}) {
  let seq = 0;
  let epochNow = resetEpoch;
  const devices = new Map();      // device_id -> {account, label, kind, revoked}
  const identities = new Map();   // address -> {identity_key, device_list, updated_at}
  const keyPackages = new Map();  // device_id -> {list: [b64], lastResort: b64|null}
  const groups = new Map();       // group_id -> {epoch, members: Map(device_id -> {joined, left})}
  const log = [];                 // {seq, kind, group_id, body, sender_device, epoch, added_devices, removed_devices, client_id}
  const welcomes = [];            // {seq, device_id, group_id, body, request, sender_device}
  const settings = new Map();     // address -> {who_may_start, message_requests}
  const cursors = new Map();      // device_id -> acked seq

  const next = () => ++seq;
  const c = (n) => `c1.${n}`;
  const parseCursor = (s) => (s && s.startsWith('c1.') ? parseInt(s.slice(3), 10) : 0);
  const id22 = () => {
    const b = globalThis.crypto.getRandomValues(new Uint8Array(16));
    return btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  const b64len = (s) => { try { return atob(s).length; } catch { return -1; } };
  const accountDevices = (a) => [...devices].filter(([, d]) => d.account === a && !d.revoked).map(([id]) => id);
  const settingsOf = (a) => settings.get(a) || { who_may_start: 'anyone', message_requests: true };
  const accountsOf = (g) => new Set([...g.members].filter(([, m]) => m.left == null).map(([d]) => devices.get(d)?.account));
  // two accounts "know" each other when a conversation holds devices of both
  const known = (a, b, except) => a === b || [...groups].some(([gid, g]) => gid !== except && accountsOf(g).has(a) && accountsOf(g).has(b));
  const isMember = (g, d) => { const m = g.members.get(d); return m && m.left == null; };
  const err = (status, error, extra = {}) => ({ status, body: { error, ...extra } });
  const ok = (body) => ({ status: 200, body });

  function welcomeAll(gid, sender, list, ws, createdKnown) {
    const from = devices.get(sender).account;
    for (const w of ws || []) {
      if (!list.includes(w.device_id)) continue;
      const to = devices.get(w.device_id)?.account;
      const s = settingsOf(to);
      const request = !!(s.message_requests && to !== from && !createdKnown(to));
      welcomes.push({ seq: next(), device_id: w.device_id, group_id: gid, body: w.body, request, sender_device: sender });
    }
  }

  function handleInner(method, path, headers, body) {
    const auth = (headers.authorization || headers.Authorization || '').replace(/^Bearer\s+/, '').trim();
    if (!auth) return err(401, 'sign in');
    const me = auth.toLowerCase();
    const [p, qs] = path.split('?');
    const q = new URLSearchParams(qs || '');
    const devId = headers['x-hearth-device'] || headers['X-Hearth-Device'];
    const dev = () => {
      if (!devId) return [null, err(400, 'X-Hearth-Device names the device')];
      const d = devices.get(devId);
      if (!d || d.account !== me || d.revoked) return [null, err(403, 'not a device of this account')];
      return [devId, null];
    };
    let m;
    if (method === 'POST' && p === '/chat/devices') {
      if (epochNow && body.setup_epoch !== epochNow) return err(409, 'This version of chat is out of date: update the app, then set chat up again.', { code: 'chat_reset_required' });
      const id = id22();
      devices.set(id, { account: me, label: body.label || '', kind: body.kind || 'cli', revoked: false });
      return ok({ device_id: id });
    }
    if (method === 'GET' && p === '/chat/devices') {
      // as the real relay answers: {devices: [...]}, revoked ones kept with revoked_at
      return ok({ devices: [...devices].filter(([, d]) => d.account === me).map(([id, d]) => ({ device_id: id, label: d.label, kind: d.kind, revoked_at: d.revoked ? d.revokedAt : null, current: id === devId })) });
    }
    if ((m = p.match(/^\/chat\/requests\/([A-Za-z0-9_-]+)\/(accept|decline|block)$/)) && method === 'POST') {
      // the account's answer to a message request (the real relay ends a decline's delivery; the stub only answers)
      return ok({ group_id: m[1], state: m[2] === 'accept' ? 'member' : m[2] + 'd' });
    }
    if ((m = p.match(/^\/chat\/devices\/([A-Za-z0-9_-]+)$/)) && method === 'DELETE') {
      const d = devices.get(m[1]);
      if (!d || d.account !== me) return err(404, 'no such device');
      d.revoked = true;
      d.revokedAt = d.revokedAt || new Date().toISOString();
      return ok({ revoked: true });
    }
    if (method === 'PUT' && p === '/chat/identity') {
      const [, e] = dev(); if (e) return e;
      if (!body.identity_key || b64len(body.identity_key) !== 32) return err(400, 'identity_key is 32 bytes, base64');
      if (!body.device_list || b64len(body.device_list) > 65536 || b64len(body.device_list) < 1) return err(400, 'device_list is base64, at most 64 KiB');
      identities.set(me, { identity_key: body.identity_key, device_list: body.device_list, updated_at: new Date().toISOString() });
      return ok({ updated_at: identities.get(me).updated_at });
    }
    if (method === 'GET' && (m = p.match(/^\/chat\/identity\/(.+)$/))) {
      const a = decodeURIComponent(m[1]).toLowerCase();
      const i = identities.get(a);
      if (!i) return err(404, 'no chat identity for that address');
      return ok({ address: a, ...i });
    }
    if (method === 'GET' && p === '/chat/lookup') {
      const a = (q.get('address') || '').toLowerCase();
      const exists = [...devices.values()].some((d) => d.account === a) || identities.has(a);
      const accepts = exists && (settingsOf(a).who_may_start === 'anyone' || known(me, a));
      return ok({ address: a, exists, accepts, has_identity: identities.has(a) });
    }
    if (p === '/chat/settings') {
      if (method === 'PUT') {
        const s = { ...settingsOf(me) };
        if (body.who_may_start !== undefined) {
          if (!['anyone', 'known'].includes(body.who_may_start)) return err(400, 'who_may_start is anyone or known');
          s.who_may_start = body.who_may_start;
        }
        if (body.message_requests !== undefined) s.message_requests = !!body.message_requests;
        settings.set(me, s);
      }
      return ok(settingsOf(me));
    }
    if (p === '/chat/keypackages' && method === 'POST') {
      const [d, e] = dev(); if (e) return e;
      const k = keyPackages.get(d) || { list: [], lastResort: null };
      k.list.push(...(body.key_packages || []));
      if (body.last_resort) k.lastResort = body.last_resort;
      keyPackages.set(d, k);
      return ok({ count: k.list.length, last_resort: !!k.lastResort });
    }
    if (p === '/chat/keypackages' && method === 'GET') {
      const [d, e] = dev(); if (e) return e;
      const k = keyPackages.get(d) || { list: [] };
      return ok({ count: k.list.length, last_resort: !!k.lastResort });
    }
    if (p === '/chat/keypackages/claim' && method === 'POST') {
      const [, e] = dev(); if (e) return e;
      const out = []; const missing = []; const refused = [];
      for (const raw of body.addresses || []) {
        const a = raw.toLowerCase();
        if (a !== me && settingsOf(a).who_may_start === 'known' && !known(me, a)) { refused.push(a); continue; }
        const ds = accountDevices(a);
        if (!ds.length) { missing.push(a); continue; }
        for (const d of ds) {
          const k = keyPackages.get(d);
          if (!k) continue;
          if (k.list.length) out.push({ address: a, device_id: d, key_package: k.list.shift(), last_resort: false });
          else if (k.lastResort) out.push({ address: a, device_id: d, key_package: k.lastResort, last_resort: true });
        }
      }
      return ok({ key_packages: out, missing, refused });
    }
    if (p === '/chat/conversations' && method === 'POST') {
      const [d, e] = dev(); if (e) return e;
      if (groups.has(body.group_id)) return err(409, 'that conversation exists');
      // decide "request" before the new conversation makes everyone known
      const knownBefore = new Set((body.devices || []).map((x) => devices.get(x)?.account).filter((a) => known(me, a)));
      const s = next();
      const g = { epoch: body.epoch, members: new Map([[d, { joined: s, left: null }]]) };
      for (const x of body.devices || []) g.members.set(x, { joined: s, left: null });
      groups.set(body.group_id, g);
      welcomeAll(body.group_id, d, body.devices || [], body.welcomes, (to) => knownBefore.has(to));
      return ok({ group_id: body.group_id, epoch: g.epoch, seq: c(s) });
    }
    if ((m = p.match(/^\/chat\/conversations\/([A-Za-z0-9_-]+)\/(commits|proposals|messages)$/)) && method === 'POST') {
      const [d, e] = dev(); if (e) return e;
      const g = groups.get(m[1]);
      if (!g || !isMember(g, d)) return err(403, 'not a member of that conversation');
      if (m[2] === 'commits') {
        if (body.epoch !== g.epoch) return err(409, 'the conversation moved on', { epoch: g.epoch });
        if ((body.removed_devices || []).includes(d)) return err(400, 'a commit removes the poster with a proposal (leave), never itself');
        const knownBefore = new Set((body.added_devices || []).map((x) => devices.get(x)?.account).filter((a) => known(me, a)));
        const s = next();
        log.push({ seq: s, kind: 'commit', group_id: m[1], body: body.body, sender_device: d, epoch: g.epoch,
          added_devices: body.added_devices || [], removed_devices: body.removed_devices || [] });
        for (const x of body.removed_devices || []) { const mm = g.members.get(x); if (mm && mm.left == null) mm.left = s; }
        for (const x of body.added_devices || []) g.members.set(x, { joined: s, left: null });
        welcomeAll(m[1], d, body.added_devices || [], body.welcomes, (to) => knownBefore.has(to));
        g.epoch += 1;
        return ok({ epoch: g.epoch, seq: c(s) });
      }
      if (m[2] === 'proposals') {
        if (body.epoch !== g.epoch) return err(409, 'the conversation moved on', { epoch: g.epoch });
        const s = next();
        log.push({ seq: s, kind: 'proposal', group_id: m[1], body: body.body, sender_device: d, epoch: body.epoch });
        return ok({ seq: c(s) });
      }
      if (body.epoch > g.epoch || body.epoch < g.epoch - EPOCH_LAG) return err(409, 'the conversation moved on', { epoch: g.epoch });
      const dup = log.find((x) => x.sender_device === d && x.client_id && x.client_id === body.client_id);
      if (dup) return ok({ seq: c(dup.seq) });
      const s = next();
      log.push({ seq: s, kind: 'app', group_id: m[1], body: body.body, sender_device: d, epoch: body.epoch, client_id: body.client_id });
      return ok({ seq: c(s) });
    }
    if ((p === '/chat/changes' || p === '/chat/wait') && method === 'GET') {
      const [d, e] = dev(); if (e) return e;
      const since = parseCursor(q.get('since'));
      const limit = parseInt(q.get('limit') || '200', 10);
      const items = [];
      for (const x of log) {
        if (x.seq <= since || x.sender_device === d) continue;
        const g = groups.get(x.group_id); const mm = g && g.members.get(d);
        if (!mm || x.seq <= mm.joined || (mm.left != null && x.seq > mm.left)) continue;
        const it = { seq: c(x.seq), kind: x.kind, group_id: x.group_id, body: x.body, sender_device: x.sender_device, epoch: x.epoch, created_at: '' };
        if (x.kind === 'commit') { it.added_devices = x.added_devices; it.removed_devices = x.removed_devices; }
        items.push([x.seq, it]);
      }
      for (const w of welcomes) {
        if (w.device_id !== d || w.seq <= since) continue;
        items.push([w.seq, { seq: c(w.seq), kind: 'welcome', group_id: w.group_id, body: w.body, sender_device: w.sender_device, request: w.request, created_at: '' }]);
      }
      items.sort((a, b) => a[0] - b[0]);
      const page = items.slice(0, limit);
      const cursor = page.length ? page[page.length - 1][1].seq : (q.get('since') || c(since));
      return ok({ items: page.map((x) => x[1]), cursor, more: items.length > limit });
    }
    if (p === '/chat/ack' && method === 'POST') {
      const [d, e] = dev(); if (e) return e;
      cursors.set(d, parseCursor(body.cursor));
      return ok({ acked: body.cursor });
    }
    return err(404, `no such ability: ${method} ${p}`);
  }

  // what a capture of the relay would show: every byte it stores
  function dump() {
    return JSON.stringify({ identities: [...identities], keyPackages: [...keyPackages], log, welcomes });
  }
  function handle(method, path, headers, body) {
    const devId = headers['x-hearth-device'] || headers['X-Hearth-Device'];
    let r;
    if (epochNow && devId && !devices.has(devId)) r = err(409, 'Chat has been reset. Set it up again.', { code: 'chat_reset_required' });
    else r = handleInner(method, path, headers, body);
    if (epochNow && r.body && typeof r.body === 'object' && !Array.isArray(r.body)) r.body = { ...r.body, reset_epoch: epochNow };
    return r;
  }

  // what the server's chat/004 migration does (tests only): every chat setup gone, the epoch one higher
  function reset() {
    for (const m of [devices, identities, keyPackages, groups, cursors]) m.clear();
    log.length = 0; welcomes.length = 0;
    epochNow += 1;
    return epochNow;
  }
  return { handle, dump, reset, epoch: () => epochNow };
}

export async function serve(relay, port) {
  const http = (await import('node:http')).default;
  const server = http.createServer((req, res) => {
    let data = '';
    req.on('data', (d) => { data += d; });
    req.on('end', () => {
      const path = req.url.replace(/^\/api\/v1/, '');
      let body = {};
      try { body = data ? JSON.parse(data) : {}; } catch { body = {}; }
      const r = relay.handle(req.method, path, req.headers, body);
      res.writeHead(r.status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(r.body));
    });
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server)));
}

if (globalThis.process?.argv?.[1] && import.meta.url.endsWith(process.argv[1].split('/').pop())) {
  const port = parseInt(process.argv[2] || '8099', 10);
  serve(createRelay(), port).then(() => console.log(`relay stub on http://127.0.0.1:${port}/api/v1`));
}
