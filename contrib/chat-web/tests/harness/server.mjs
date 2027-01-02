// A stand-in for the chat site (chat.<bd>) for the browser tests: the shell page the Perl daemon renders
// (Hearth::Chat::App's shell.html.ep, with a plain copy of the theme's header), the web client's files from a build
// directory under their manifest (refused when a byte differs, as Hearth::Chat::Web does), /app/version, the skin
// at /_theme/, the strict headers of docs/chat.md (plus Trusted Types), and the relay: the core's stub
// (tests/relay-stub/relay.mjs) behind /api/ with the realm cookie, a held /api/wait and a WebSocket at /api/live
// speaking the frames of docs/chat.md "The live connection". Node only, no dependency.
//
// Test doors (never in the real daemon): /test/login?as=<address> sets the cookie, /test/skin?light=1|0 picks the
// stock (dark) skin or a light one, /test/ws?off=1|0 refuses WebSockets (the long-poll fallback), /test/dump is every
// byte the relay keeps, /test/hold-removals?on=1|0 answers 503 to DELETE /api/devices/<id> (an old device that stays
// registered after a new setup: the page tries again at its next unlock), /test/reset (the server's chat reset: the epoch one higher,
// every identity, device and conversation gone).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRelay } from '../relay-stub/relay.mjs';

const TYPES = { '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm', '.svg': 'image/svg+xml', '.json': 'application/json' };

export const LIGHT_SKIN = `
/* a light skin for the tests: the same variables, other values */
:root { --black-primary:#f4f4f6; --black-secondary:#ffffff; --black-tertiary:#e6e6ea; --silver-bright:#111114; --silver-medium:#2c2c30;
  --silver-dim:#5f5f66; --text-primary:#1c1c1f; --text-secondary:#3a3a40; --text-muted:#686870; --accent-steel:#2d64a8; --focus-ring:#1d4ed8;
  --surface:#ffffff; --surface-raised:#f1f1f4; --surface-hover:#e9e9ee; --border:rgba(0,0,0,0.10); --border-strong:rgba(0,0,0,0.22);
  --error:#b42318; --success:#1f7a4d; --warning:#a15c00; --info:#2d64a8; }
html { color-scheme: light; }
`;

export function csp(host) {
  return ["default-src 'none'", "script-src 'self' 'wasm-unsafe-eval'", "worker-src 'self'", `connect-src 'self' ws://${host}`,
    "img-src 'self' blob: data:", "media-src 'self' blob:", "style-src 'self'", "font-src 'self'", "manifest-src 'self'",
    "frame-ancestors 'none'", "base-uri 'none'", "form-action 'self'", "require-trusted-types-for 'script'", 'trusted-types hearth-chat'].join('; ');
}

function manifestOf(dir) {
  const m = new Map();
  for (const l of fs.readFileSync(path.join(dir, 'chat-web.sha256'), 'utf8').split('\n')) {
    const r = /^([0-9a-f]{64})\s+\*?(\S+)$/.exec(l);
    if (r) m.set(r[2], r[1]);
  }
  return m;
}
const sha = (b) => crypto.createHash('sha256').update(b).digest();
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

export function startServer({ port = 0, webDir, themeDir }) {
  const relay = createRelay();
  const state = { wsOff: false, sockets: new Set(), log: [] };
  const cookies = (req) => Object.fromEntries((req.headers.cookie || '').split(/;\s*/).filter(Boolean).map((c) => { const i = c.indexOf('='); return [c.slice(0, i), decodeURIComponent(c.slice(i + 1))]; }));
  const headers = (req, extra = {}) => ({ 'content-security-policy': csp(req.headers.host), 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer',
    'cross-origin-opener-policy': 'same-origin', 'cache-control': 'no-store', ...extra });

  function shell(req, me) {
    const man = manifestOf(webDir);
    const sri = (p) => `sha256-${sha(fs.readFileSync(path.join(webDir, p))).toString('base64')}`;
    const version = fs.readFileSync(path.join(webDir, 'VERSION'), 'utf8').trim();
    return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Chat</title>
<link rel="icon" type="image/svg+xml" href="/_theme/favicon.svg">
<link rel="stylesheet" href="/_theme/theme.css">
<link rel="stylesheet" href="/chat.css">
${man.has('app.css') ? `<link rel="stylesheet" href="/app/app.css" integrity="${sri('app.css')}">` : ''}
<script type="module" src="/app/app.js" integrity="${sri('app.js')}"></script>
</head><body class="app">
<header class="topbar">
  <div class="topbar__brand"><a href="/" aria-label="Home"><img class="topbar__logo" src="/_theme/logo.svg" alt="example.com"></a><span class="topbar__app">Chat</span></div>
  <div class="topbar__spacer"></div>
  <div class="topbar__actions">
    <div class="launcher"><button class="launcher-btn" type="button" data-menu="hearth-app-launcher" aria-expanded="false" aria-haspopup="true" aria-label="Apps" title="Apps"><svg viewBox="0 0 24 24" width="22" height="22" fill="currentColor" aria-hidden="true"><circle cx="5" cy="5" r="2"/><circle cx="12" cy="5" r="2"/><circle cx="19" cy="5" r="2"/><circle cx="5" cy="12" r="2"/><circle cx="12" cy="12" r="2"/><circle cx="19" cy="12" r="2"/><circle cx="5" cy="19" r="2"/><circle cx="12" cy="19" r="2"/><circle cx="19" cy="19" r="2"/></svg></button>
      <div class="menu launcher__panel" id="hearth-app-launcher" role="menu" aria-label="Apps"><div class="launcher__grid"><a class="launcher__tile" role="menuitem" href="/"><span class="launcher__label">Chat</span></a></div></div></div>
    <div class="profile"><button class="profile-btn" type="button" data-menu="hearth-account-menu" aria-expanded="false" aria-haspopup="true" title="Account: ${esc(me)}"><span class="avatar" aria-hidden="true">${esc(me.charAt(0).toUpperCase())}</span><span class="who">${esc(me)}</span><span class="caret" aria-hidden="true"></span></button>
      <div class="menu" id="hearth-account-menu" role="menu"><div class="menu-head"><div class="menu-email">${esc(me)}</div><div class="menu-sub">Signed in</div></div></div></div>
  </div>
</header>
<div class="app__body"><main class="app__main">
<div id="chat-app" data-api="/api" data-live="/api/live" data-version="${esc(version)}" data-address="${esc(me)}" data-vault-preview="1"></div>
<noscript><p class="chat-noscript">Chat runs in the browser and needs JavaScript. For the strongest privacy use the app.</p></noscript>
</main></div>
<footer class="appfoot">Product of Silver Linings, LLC - <a href="https://projects.silverliningsllc.com/">https://projects.silverliningsllc.com/</a></footer>
<script src="/_theme/shell.js" defer></script>
</body></html>`;
  }

  function versionJson() {
    const man = manifestOf(webDir);
    const raw = fs.readFileSync(path.join(webDir, 'chat-web.sha256'));
    return { present: true, version: fs.readFileSync(path.join(webDir, 'VERSION'), 'utf8').trim(), manifest_sha256: sha(raw).toString('hex'),
      files: [...man.keys()].sort().map((p) => ({ path: p, sha256: man.get(p), bytes: fs.statSync(path.join(webDir, p)).size })), hearthd: 'test-harness', source: 'https://github.com/permittivity2/hearth-chat-core' };
  }

  function relayCall(me, method, p, dev, body) {
    const h = { authorization: `Bearer ${me}` };
    if (dev) h['x-hearth-device'] = dev;
    return relay.handle(method, p, h, body || {});
  }

  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    const me = cookies(req).hctest || '';
    const send = (status, body, type = 'application/json', extra = {}) => { res.writeHead(status, headers(req, { 'content-type': type, ...extra })); res.end(body); };
    state.log.push(`${req.method} ${u.pathname}`);   // paths only: never a query (the tests check no text reaches a URL anyway)
    if (u.pathname === '/test/login') {
      res.writeHead(302, { 'set-cookie': `hctest=${encodeURIComponent(u.searchParams.get('as'))}; Path=/; SameSite=Strict; HttpOnly`, location: '/' });
      return res.end();
    }
    if (u.pathname === '/test/skin') {
      res.writeHead(302, { 'set-cookie': `hcskin=${u.searchParams.get('light') === '1' ? 'light' : 'dark'}; Path=/; SameSite=Strict`, location: u.searchParams.get('back') || '/' });
      return res.end();
    }
    if (u.pathname === '/test/ws') { state.wsOff = u.searchParams.get('off') === '1'; return send(200, JSON.stringify({ wsOff: state.wsOff })); }
    if (u.pathname === '/test/dump') return send(200, relay.dump(), 'text/plain');
    if (u.pathname === '/test/hold-removals') { state.holdRemovals = u.searchParams.get('on') === '1'; return send(200, JSON.stringify({ holdRemovals: state.holdRemovals })); }
    // what the server's chat/004 migration does (a reset: every chat setup gone, the epoch one higher)
    if (u.pathname === '/test/reset') return send(200, JSON.stringify({ reset_epoch: relay.reset() }));
    if (u.pathname === '/test/blank') return send(200, '<!doctype html><title>blank</title>', 'text/html');
    if (u.pathname.startsWith('/_theme/')) {
      const f = path.join(themeDir, path.basename(u.pathname));
      if (!fs.existsSync(f)) return send(404, 'no such file', 'text/plain');
      let body = fs.readFileSync(f);
      if (path.basename(f) === 'theme.css' && cookies(req).hcskin === 'light') body = Buffer.concat([body, Buffer.from(LIGHT_SKIN)]);
      return send(200, body, TYPES[path.extname(f)] || 'application/octet-stream');
    }
    if (u.pathname === '/chat.css') return send(200, '#chat-app{min-height:60vh}\n.chat-noscript{max-width:40rem;margin:2rem auto;text-align:center}\n', 'text/css');
    if (!me) return send(401, u.pathname.startsWith('/api') ? JSON.stringify({ error: 'not signed in' }) : 'not signed in: /test/login?as=you@example.com', u.pathname.startsWith('/api') ? 'application/json' : 'text/plain');
    if (u.pathname === '/' || u.pathname === '/app') return send(200, shell(req, me), 'text/html; charset=utf-8');
    if (u.pathname === '/app/version') return send(200, JSON.stringify(versionJson()));
    if (u.pathname.startsWith('/app/')) {
      const rel = u.pathname.slice(5);
      const man = manifestOf(webDir);
      if (!man.has(rel)) return send(404, 'no such file', 'text/plain');
      const b = fs.readFileSync(path.join(webDir, rel));
      if (sha(b).toString('hex') !== man.get(rel)) return send(500, `the chat web client's file ${rel} does not match its manifest`, 'text/plain');
      return send(200, b, TYPES[path.extname(rel)] || 'application/octet-stream', { 'cache-control': 'no-cache' });
    }
    if (u.pathname.startsWith('/api/')) {
      let data = '';
      req.on('data', (d) => { data += d; });
      req.on('end', async () => {
        if (req.method !== 'GET' && req.headers.origin !== `http://${req.headers.host}`) return send(403, JSON.stringify({ error: 'this request did not come from the chat page itself' }));
        // the real relay's browser door (docs/chat.md): a cookie write carries X-Hearth-Chat: 1
        if (req.method !== 'GET' && req.headers['x-hearth-chat'] !== '1') return send(403, JSON.stringify({ error: 'a write from the chat page carries the header X-Hearth-Chat: 1' }));
        const p = `/chat${u.pathname.slice(4)}${u.search}`;
        let body = {};
        try { body = data ? JSON.parse(data) : {}; } catch { return send(400, JSON.stringify({ error: 'the body is a JSON object' })); }
        const dev = req.headers['x-hearth-device'];
        if (u.pathname === '/api/wait') {
          const until = Date.now() + Math.min(25, Number(u.searchParams.get('timeout') || 25)) * 1000;
          const look = () => {
            const r = relayCall(me, 'GET', `/chat/changes${u.search}`, dev);
            if (r.status !== 200 || r.body.items.length || Date.now() > until || res.destroyed) return send(r.status, JSON.stringify(r.body));
            setTimeout(look, 100);
          };
          return look();
        }
        if (state.holdRemovals && req.method === 'DELETE' && /^\/api\/devices\//.test(u.pathname)) return send(503, JSON.stringify({ error: 'held by the test' }));
        const r = relayCall(me, req.method, p, dev, body);
        send(r.status, JSON.stringify(r.body));
      });
      return undefined;
    }
    return send(404, 'no such page', 'text/plain');
  });

  // ---- the live connection: RFC 6455 in a few lines (text frames, ping, close) ---------------------------------------------
  server.on('upgrade', (req, sock) => {
    const u = new URL(req.url, 'http://x');
    const me = cookies(req).hctest || '';
    if (state.wsOff || u.pathname !== '/api/live' || !me || !/^http:\/\/(127\.0\.0\.1|localhost):\d+$/.test(req.headers.origin || '')) { sock.destroy(); return; }
    const dev = u.searchParams.get('device');
    const first = relayCall(me, 'GET', `/chat/changes?since=${encodeURIComponent(u.searchParams.get('since') || '')}&limit=1`, dev);
    if (first.status !== 200) { sock.end(`HTTP/1.1 ${first.status} Refused\r\n\r\n`); return; }
    const accept = crypto.createHash('sha1').update(req.headers['sec-websocket-key'] + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    sock.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    const out = (obj) => {
      const p = Buffer.from(JSON.stringify(obj));
      const head = p.length < 126 ? Buffer.from([0x81, p.length]) : p.length < 65536 ? Buffer.from([0x81, 126, p.length >> 8, p.length & 255]) : Buffer.concat([Buffer.from([0x81, 127]), (() => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(p.length)); return b; })()]);
      if (!sock.destroyed) sock.write(Buffer.concat([head, p]));
    };
    let cursor = u.searchParams.get('since') || '';
    out({ type: 'hello', cursor, heartbeat: 25 });
    state.sockets.add(sock);
    const pump = setInterval(() => {
      const r = relayCall(me, 'GET', `/chat/changes?since=${encodeURIComponent(cursor)}&limit=200`, dev);
      if (r.status !== 200) { out({ type: 'error', error: r.body.error }); sock.end(); return; }
      if (r.body.items.length) { cursor = r.body.cursor; out({ type: 'items', items: r.body.items, cursor, more: r.body.more }); }
    }, 150);
    let buf = Buffer.alloc(0);
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      while (buf.length >= 2) {
        const op = buf[0] & 15;
        let len = buf[1] & 127, off = 2;
        if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4; } else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10; }
        const masked = buf[1] & 128;
        if (buf.length < off + (masked ? 4 : 0) + len) return;
        const mask = masked ? buf.subarray(off, off + 4) : null;
        off += masked ? 4 : 0;
        const payload = Buffer.from(buf.subarray(off, off + len));
        if (mask) for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
        buf = buf.subarray(off + len);
        if (op === 8) { sock.end(Buffer.from([0x88, 0])); return; }
        if (op === 9) { sock.write(Buffer.concat([Buffer.from([0x8a, payload.length]), payload])); continue; }
        if (op === 1) {
          let f; try { f = JSON.parse(payload.toString()); } catch { continue; }
          if (f.type === 'ack') { relayCall(me, 'POST', '/chat/ack', dev, { cursor: f.cursor }); out({ type: 'acked', acked: f.cursor }); }
          if (f.type === 'ping') out({ type: 'pong' });
        }
      }
    });
    const beat = setInterval(() => out({ type: 'heartbeat' }), 25000);   // as the daemon does
    const done = () => { clearInterval(pump); clearInterval(beat); state.sockets.delete(sock); };
    sock.on('close', done);
    sock.on('error', done);
  });

  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve({ server, port: server.address().port, relay, state,
    close: () => new Promise((r) => { for (const s of state.sockets) s.destroy(); server.closeAllConnections?.(); server.close(() => r()); }) })));
}

if (process.argv[1] && import.meta.url.endsWith(path.basename(process.argv[1]))) {
  const [, , port, webDir, themeDir] = process.argv;
  startServer({ port: Number(port || 8099), webDir, themeDir }).then((s) => console.log(`chat site stand-in on http://127.0.0.1:${s.port}/ (sign in: /test/login?as=ann@example.com)`));
}
