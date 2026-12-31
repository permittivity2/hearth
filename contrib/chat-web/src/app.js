// Hearth Chat in the browser: the page. It draws the screens and asks the Worker (worker.js) for everything else;
// the WASM core, the keys and the encrypted store live there. Loaded by the chat site's shell as /app/app.js with
// its Subresource Integrity hash; it fills <div id="chat-app" data-api data-live data-version data-address>.
//
// Rules this file keeps (README.md, "What the page never does"): text is only ever set as text (no HTML sinks, Trusted
// Types refuse them anyway), no inline style, no message text in a URL, a title, a notification or the console, and
// nothing in localStorage but two non-secret preferences (notifications on/off, the last tab).
import { h, append, clear, icon, timeShort, dayLabel, clock, duration, svgEl } from './ui.js';
import { ANIMALS, animalLabel, WEB_RULES, problem, canonical, estimateBits, strength, shuffle } from './passcode.js';
import { animalSvg } from './animals.js';
import * as QR from './qr.js';
import { ALPHA_NOTICE, ALPHA_LINK, ALPHA_PAGE } from './alpha.js';

const root = document.getElementById('chat-app');
const D = root ? root.dataset : {};
const cfg = {
  api: D.api || '/api',
  live: D.live || '/api/live',
  version: D.version || '',
  address: (D.address || '').trim().toLowerCase(),
  realm: location.hostname.replace(/^chat\./, ''),
};
const APP_BASE = new URL('./', import.meta.url);
const baseTitle = document.title || 'Chat';
const PREF_NOTIFY = 'hearth-chat-notify';
const prefs = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { if (v === null) localStorage.removeItem(k); else localStorage.setItem(k, v); } catch { /* private mode */ } },
};

// ---- state ------------------------------------------------------------------------------------------------------------
const S = {
  phase: 'loading', info: null, error: null, live: 'offline', convs: [], tab: 'chats', search: '', results: null,
  thread: null, replyTo: null, draft: new Map(), unseen: 0, manifest: null, busy: false, flash: null, core: '',
};
let cleanups = [];
const onCleanup = (f) => cleanups.push(f);

// ---- the Worker -------------------------------------------------------------------------------------------------------
let worker = null;
let seq = 0;
const waiting = new Map();
function call(op, args) {
  return new Promise((resolve, reject) => {
    const id = ++seq;
    waiting.set(id, [resolve, reject]);
    worker.postMessage({ id, op, args });
  });
}
function startWorker() {
  const url = new URL('worker.js', import.meta.url).href;
  const tt = globalThis.trustedTypes && globalThis.trustedTypes.createPolicy
    ? globalThis.trustedTypes.createPolicy('hearth-chat', { createScriptURL: (u) => { if (u === url) return u; throw new TypeError('only the chat worker'); } })
    : null;
  worker = new Worker(tt ? tt.createScriptURL(url) : url, { type: 'module', name: 'hearth-chat' });
  worker.onmessage = (m) => {
    const d = m.data;
    if (d.event) { onEvent(d.event, d.data); return; }
    const p = waiting.get(d.id);
    if (!p) return;
    waiting.delete(d.id);
    if (d.ok) p[0](d.value); else { const e = new Error(d.error.message); e.status = d.error.status; e.needs = d.error.needs; e.reason = d.error.reason; p[1](e); }
  };
  worker.onerror = () => fatal('The chat module stopped. Reload the page.');
}

// ---- the browser session (the core's restart rule) ------------------------------------------------------------------
// The store binds a cached unlock to a "boot session" id: on a phone the device's boot, here the browser's session.
// sessionStorage lives as long as the tab; a new tab asks the open tabs of this browser for theirs; with none open
// (the browser was closed), a new id: the passcode is asked again whatever the unlock window says.
async function browserSession() {
  const KEY = 'hearth-chat-boot';
  let id = null;
  try { id = sessionStorage.getItem(KEY); } catch { /* none */ }
  const bc = 'BroadcastChannel' in globalThis ? new BroadcastChannel('hearth-chat-boot') : null;
  if (!id && bc) {
    id = await new Promise((resolve) => {
      const t = setTimeout(() => resolve(null), 300);
      bc.onmessage = (e) => { if (e.data && typeof e.data.boot === 'string') { clearTimeout(t); resolve(e.data.boot); } };
      bc.postMessage({ ask: true });
    });
  }
  if (!id) id = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('');
  try { sessionStorage.setItem(KEY, id); } catch { /* the id still holds for this page */ }
  if (bc) bc.onmessage = (e) => { if (e.data && e.data.ask) bc.postMessage({ boot: id }); };
  return id;
}

// the default name of this device: the browser's family only. The label travels in the signed device list, which the
// relay hands to ANY signed-in account of the realm that looks the address up (not only the people one chats with), so
// the default says nothing about the computer (no operating system, never the user-agent string).
function browserLabel() {
  const ua = navigator.userAgent;
  return /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'A browser';
}

// ---- start ------------------------------------------------------------------------------------------------------------
async function main() {
  if (!root) return;
  root.classList.add('hc-root');
  if (!cfg.address) { fatal('This page could not tell which account is signed in. Reload, or sign in again.'); return; }
  if (!globalThis.crypto?.subtle || !globalThis.indexedDB || !globalThis.Worker || !globalThis.WebAssembly) {
    fatal('This browser lacks what chat needs (WebCrypto, IndexedDB, Workers, WebAssembly). Use a current browser or the app.');
    return;
  }
  render();
  loadManifest();
  // one tab of this browser leads (it holds the store); another tab says so and can take over
  if (navigator.locks) {
    const lockName = `hearth-chat:${cfg.address}`;
    const got = await new Promise((resolve) => {
      navigator.locks.request(lockName, { ifAvailable: true }, (lock) => {
        if (!lock) { resolve(false); return undefined; }
        resolve(true);
        return new Promise(() => {});
      }).catch(() => resolve(false));
    });
    if (!got) {
      S.phase = 'other-tab'; S.lockName = lockName; render();
      // the other tab may just be closing (or close later): take over by ourselves as soon as it lets go
      S.waitAbort = new AbortController();
      navigator.locks.request(lockName, { signal: S.waitAbort.signal }, () => {
        if (S.phase === 'other-tab') { S.phase = 'loading'; render(); boot(); }
        return new Promise(() => {});
      }).catch(() => {});
      return;
    }
  }
  await boot();
}

async function boot() {
  try {
    startWorker();
    const bootId = await browserSession();
    const info = await call('start', { api: cfg.api, live: cfg.live, address: cfg.address, bootId, label: browserLabel() });
    S.core = info.core;
    await arrive(info);
  } catch (e) { fatal(e.message); }
}

async function takeOver() {
  S.waitAbort?.abort();
  navigator.locks.request(S.lockName, { steal: true }, () => new Promise(() => {})).catch(() => {});
  S.phase = 'loading';
  render();
  await boot();
}

// after start, unlock or create: where to go
async function arrive(info) {
  S.info = info;
  if (!info.exists) { S.phase = 'setup'; S.existing = await call('existingIdentity').catch(() => false); render(); return; }
  if (!info.unlocked) {
    if (info.status.resumable && !info.manualLock) {
      try { S.info = await call('resume'); return arrive(S.info); } catch { /* the passcode then */ }
    }
    S.phase = 'locked'; render(); return;
  }
  S.phase = 'ready';
  await refresh();
  call('startLive').catch(() => {});
  render();
}

function fatal(msg) { S.phase = 'error'; S.error = msg; render(); }

async function refresh() {
  S.convs = await call('conversations');
  const r = route();
  if (r.gid) { S.thread = await call('thread', { gid: r.gid }); if (r.name === 'thread') await call('view', { gid: r.gid }); } else S.thread = null;
  updateTitle();
}

function onEvent(type, data) {
  if (type === 'changed') {
    if (S.phase !== 'ready') return;
    refresh().then(() => {
      // a page with a form of its own (settings, about, new) keeps what is typed: only the list is drawn again
      if (route().name === 'alpha') return;
      if (['thread', 'list', 'requests'].includes(route().name)) renderReady({ keepComposer: true });
      else document.querySelector('.hc-side')?.replaceWith(sidebar(route()));
    }).catch(() => {});
  } else if (type === 'arrived') {
    if (document.hidden) {
      S.unseen += data.count;
      if (prefs.get(PREF_NOTIFY) === 'on' && 'Notification' in globalThis && Notification.permission === 'granted') {
        try { new Notification('Chat', { body: 'New message', tag: 'hearth-chat', icon: '/_theme/favicon.svg' }); } catch { /* not allowed here */ }
      }
    }
    updateTitle();
  } else if (type === 'live') {
    S.live = data.state;
    const el = document.querySelector('.hc-live');
    if (el) el.replaceWith(liveBadge());
  } else if (type === 'signed-out') {
    S.phase = 'signed-out'; render();
  } else if (type === 'device-removed') {
    S.phase = 'removed'; render();
  } else if (type === 'stale-removed') {
    S.flash = `${data.count} old ${data.count === 1 ? 'device' : 'devices'} of yours from an earlier chat setup ${data.count === 1 ? 'was' : 'were'} removed from your account.`;
    if (S.phase === 'ready') renderReady({ keepComposer: true });
  } else if (type === 'wiped') {
    S.flash = 'Too many wrong passcodes: chat on this browser was erased, as you had asked.';
  }
}

function updateTitle() {
  const unread = S.convs.reduce((a, c) => a + (c.request ? 0 : c.unread), 0) + S.convs.filter((c) => c.request).length;
  const n = Math.max(unread, S.unseen);
  document.title = n ? `(${n}) ${baseTitle}` : baseTitle;
}
// back on the network, or the page looked at again: the worker catches up and reopens the live connection at once
const wake = () => { if (S.phase === 'ready' && worker) call('wake').catch(() => {}); };
document.addEventListener('visibilitychange', () => { if (!document.hidden) { S.unseen = 0; updateTitle(); wake(); } });
window.addEventListener('online', wake);

// ---- routes (only ids in the URL: never text) -----------------------------------------------------------------------
function route() {
  const p = location.hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  if (!p.length) return { name: 'list' };
  if (p[0] === 'requests') return { name: 'requests' };
  if (p[0] === 'new') return { name: 'new' };
  if (p[0] === 'new-group') return { name: 'new-group' };
  if (p[0] === 'settings') return { name: 'settings' };
  if (p[0] === 'verify-page') return { name: 'verify-page' };
  if (p[0] === 'alpha') return { name: 'alpha' };
  if (p[0] === 'c' && p[1]) {
    if (p[2] === 'about') return { name: 'about', gid: p[1] };
    if (p[2] === 'verify' && p[3]) return { name: 'verify', gid: p[1], address: decodeURIComponent(p[3]) };
    return { name: 'thread', gid: p[1] };
  }
  return { name: 'list' };
}
const go = (hash) => { if (location.hash !== hash) location.hash = hash; else onRoute(); };
async function onRoute() {
  if (S.phase !== 'ready') { render(); return; }
  S.replyTo = null;
  try { await refresh(); } catch (e) { S.flash = e.message; }
  await call('view', { gid: route().name === 'thread' ? route().gid : null }).catch(() => {});
  render();
  const r = route();
  const focus = r.name === 'thread' ? '.hc-composer textarea' : r.name === 'list' ? null : r.name === 'alpha' ? '#hc-alpha-title' : '.hc-pane h2';
  if (focus) document.querySelector(focus)?.focus({ preventScroll: r.name !== 'thread' });
}
window.addEventListener('hashchange', onRoute);

// ---- drawing -----------------------------------------------------------------------------------------------------------
function render() {
  for (const f of cleanups.splice(0)) try { f(); } catch { /* gone */ }
  if (!root) return;
  clear(root);
  const banner = alphaBanner();
  if (banner) root.appendChild(banner);
  const body = h('div', { class: 'hc-body' });
  root.appendChild(body);
  if (route().name === 'alpha') body.appendChild(alphaPage());
  else if (S.phase === 'loading') append(body, h('div', { class: 'hc-center' }, h('div', { class: 'spinner', role: 'status', 'aria-label': 'Loading chat' }), h('p', { class: 'text-muted' }, 'Opening chat…')));
  else if (S.phase === 'error') append(body, notice('Chat could not start', S.error, h('button', { class: 'btn', type: 'button', onclick: () => location.reload() }, 'Reload')));
  else if (S.phase === 'other-tab') append(body, notice('Chat is open in another tab', 'One tab of this browser holds your chat at a time, so the two never write over each other.', h('button', { class: 'btn btn-primary', type: 'button', onclick: takeOver }, 'Use chat in this tab')));
  else if (S.phase === 'signed-out') append(body, notice('You were signed out', 'Sign in again to keep chatting. Your messages stay encrypted on this browser.', h('a', { class: 'btn btn-primary', href: location.pathname }, 'Sign in again')));
  else if (S.phase === 'removed') append(body, notice('This browser is no longer a chat device', 'It was removed from your account, so nothing more reaches it. To chat here again, forget chat on this browser and set it up anew.', h('button', { class: 'btn btn-danger', type: 'button', onclick: forgetHere }, 'Forget chat on this browser')));
  else if (S.phase === 'setup') body.appendChild(setupScreen());
  else if (S.phase === 'locked') body.appendChild(lockScreen());
  else if (S.phase === 'ready') body.appendChild(readyScreen());
  root.appendChild(footer());
}
function renderReady(opts = {}) {
  if (S.phase !== 'ready') return;
  const ta = document.querySelector('.hc-composer textarea');
  const keep = opts.keepComposer && ta ? { value: ta.value, focus: document.activeElement === ta, start: ta.selectionStart, end: ta.selectionEnd } : null;
  const inSearch = document.activeElement && document.activeElement.matches('.hc-search input');
  const list = document.querySelector('.hc-msgs');
  const atBottom = !list || list.scrollHeight - list.scrollTop - list.clientHeight < 80;
  render();
  const ta2 = document.querySelector('.hc-composer textarea');
  if (keep && ta2) { ta2.value = keep.value; if (keep.focus) { ta2.focus(); ta2.setSelectionRange(keep.start, keep.end); } }
  if (inSearch) { const si = document.querySelector('.hc-search input'); si?.focus(); si?.setSelectionRange(si.value.length, si.value.length); }
  const l2 = document.querySelector('.hc-msgs');
  if (l2 && atBottom) l2.scrollTop = l2.scrollHeight;
}

// ---- the alpha notice: on every screen; hidden for this browser session at most (it is back on the next visit) ------
const ALPHA_HIDDEN = 'hearth-chat-alpha-hidden';
function alphaBanner() {
  let hidden = false;
  try { hidden = sessionStorage.getItem(ALPHA_HIDDEN) === '1'; } catch { /* shown */ }
  if (hidden) return null;
  return h('div', { class: 'hc-alpha', role: 'note', 'aria-label': 'Alpha software' },
    h('span', { class: 'hc-alpha__tag' }, icon('warn', 16), ' Alpha'),
    h('p', { class: 'hc-alpha__text' }, ALPHA_NOTICE, ' ', h('a', { href: '#/alpha' }, ALPHA_LINK)),
    h('button', { type: 'button', class: 'btn btn-sm btn-ghost hc-alpha__hide', 'aria-label': 'Hide this notice until the next visit', title: 'Hide until the next visit',
      onclick: () => { try { sessionStorage.setItem(ALPHA_HIDDEN, '1'); } catch { /* stays */ } document.querySelector('.hc-alpha')?.remove(); } }, icon('x', 16)));
}
function alphaPage() {
  const back = S.phase === 'ready' ? '#/' : '#';
  return h('section', { class: 'hc-card hc-alpha-page', 'aria-labelledby': 'hc-alpha-title' },
    h('h1', { id: 'hc-alpha-title', tabindex: '-1' }, ALPHA_PAGE.title),
    h('p', null, ALPHA_PAGE.intro),
    h('h2', null, ALPHA_PAGE.risks.heading), h('ul', { class: 'hc-list' }, ...ALPHA_PAGE.risks.items.map((t) => h('li', null, t))),
    h('h2', null, ALPHA_PAGE.facts.heading), h('ul', { class: 'hc-list' }, ...ALPHA_PAGE.facts.items.map((t) => h('li', null, t))),
    h('div', { class: 'form-actions' }, h('a', { class: 'btn', href: back }, 'Back to chat')));
}

function notice(title, text, action) {
  return h('section', { class: 'hc-card hc-notice', 'aria-labelledby': 'hc-notice-title' },
    h('h1', { id: 'hc-notice-title' }, title), h('p', null, text), action ? h('div', { class: 'form-actions' }, action) : null);
}

function footer() {
  const m = S.manifest;
  const sha = m && m.manifest_sha256 ? m.manifest_sha256.slice(0, 12) : '…';
  const ver = cfg.version || (m && m.version) || 'unknown';
  return h('footer', { class: 'hc-foot' },
    h('span', null, icon('shield', 14), ' Messages are end-to-end encrypted. This page is served by ', h('strong', null, cfg.realm), ': it can change; version ', h('span', { class: 'mono' }, ver), ', sha256 ', h('span', { class: 'mono hc-foot-sha' }, sha), '. '),
    h('a', { href: '#/verify-page' }, 'Verify this page'));
}

async function loadManifest() {
  try {
    const r = await fetch(new URL('version', APP_BASE), { cache: 'no-store', credentials: 'same-origin' });
    if (r.ok) S.manifest = await r.json();
  } catch { /* shown as unknown */ }
  const el = document.querySelector('.hc-foot-sha');
  if (el && S.manifest?.manifest_sha256) el.textContent = S.manifest.manifest_sha256.slice(0, 12);
}

// ---- the passcode: kinds, the animal grid, strength -------------------------------------------------------------------
const KIND_WORDS = {
  pin: ['PIN', `${WEB_RULES.minPin} or more digits`],
  passphrase: ['Passphrase', `${WEB_RULES.minPassphrase} or more characters; a few unrelated words are easy to remember`],
  animals: ['Animals', `${WEB_RULES.minAnimals} or ${WEB_RULES.maxAnimals} animals from a grid, in order`],
};

let uid = 0;
const nid = (p) => `${p}-${++uid}`;

function animalPicker({ legend, onChange }) {
  const picks = [];
  const lid = nid('hc-animals');
  const wrap = h('div', { class: 'hc-animals', role: 'group', 'aria-labelledby': lid });
  const say = h('p', { class: 'sr-only', 'aria-live': 'polite' });
  const chips = h('ol', { class: 'hc-picks', 'aria-label': 'Your picks, in order' });
  const grid = h('div', { class: 'hc-grid' });
  const veil = h('div', { class: 'hc-veil', 'aria-hidden': 'true' }, 'Hidden while this page is in the background');
  const undo = h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => { picks.pop(); draw(); say.textContent = 'Removed the last pick'; } }, 'Undo last');
  const clr = h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => { picks.length = 0; draw(); say.textContent = 'Cleared'; } }, 'Clear');
  // the picked animals are masked by default, as a PIN is: the chips show their count and positions only, a picked
  // button on the grid says "picked" without the name, the live region says "3 of 9"; "Show my picks" shows the names
  const showId = nid('hc-show-picks');
  let shown = false;
  const showPicks = h('label', { class: 'check hc-picks-show', for: showId }, h('input', { id: showId, type: 'checkbox', onchange: (e) => { shown = e.target.checked; draw(); } }), ' Show my picks');
  let order = shuffle(ANIMALS.length);
  function drawGrid() {
    clear(grid);
    for (const i of order) {
      const name = ANIMALS[i];
      const taken = picks.includes(name);
      grid.appendChild(h('button', {
        type: 'button', class: ['hc-animal', taken && 'is-picked'], dataset: { animal: name }, disabled: taken || picks.length >= WEB_RULES.maxAnimals,
        'aria-label': taken ? (shown ? `${animalLabel(name)}, picked` : 'picked') : animalLabel(name),
        onclick: () => {
          if (picks.includes(name) || picks.length >= WEB_RULES.maxAnimals) return;
          picks.push(name);
          const at = [...grid.children].findIndex((b) => b.dataset.animal === name);
          draw();
          say.textContent = `${shown ? `${animalLabel(name)}, ` : ''}${picks.length} of ${WEB_RULES.minAnimals} to ${WEB_RULES.maxAnimals}`;
          const next = [...grid.children].slice(at).find((b) => !b.disabled) || [...grid.children].find((b) => !b.disabled);
          (next || undo).focus();
        },
      }, animalSvg(document, name, 52), h('span', { class: 'hc-animal__name', 'aria-hidden': 'true' }, animalLabel(name))));
    }
  }
  function drawChips() {
    clear(chips);
    picks.forEach((a, i) => chips.appendChild(h('li', { class: ['hc-chip', !shown && 'hc-chip--masked'] }, h('span', { class: 'hc-chip__n', 'aria-hidden': 'true' }, String(i + 1)),
      shown ? animalLabel(a) : h('span', { class: 'hc-chip__dot', 'aria-label': `pick ${i + 1}` }, '●'))));
    if (!picks.length) chips.appendChild(h('li', { class: 'hc-chip hc-chip--empty' }, 'Nothing picked yet'));
    undo.disabled = !picks.length; clr.disabled = !picks.length;
  }
  function draw() { drawChips(); drawGrid(); onChange && onChange(picks.slice()); }
  grid.addEventListener('keydown', (e) => {
    const keys = { ArrowRight: 1, ArrowLeft: -1, ArrowDown: 'down', ArrowUp: 'up' };
    if (!(e.key in keys)) return;
    const btns = [...grid.children];
    const at = btns.indexOf(document.activeElement);
    if (at < 0) return;
    const cols = Math.max(1, Math.round(grid.clientWidth / (btns[0].offsetWidth || 1)));
    const step = keys[e.key] === 'down' ? cols : keys[e.key] === 'up' ? -cols : keys[e.key];
    for (let j = at + step; j >= 0 && j < btns.length; j += step) { if (!btns[j].disabled) { btns[j].focus(); e.preventDefault(); return; } }
  });
  // hidden while the page is not looked at (a screenshot of the background tab, a screen share of another window);
  // shuffled again when it comes back
  const hide = () => wrap.classList.add('hc-veiled');
  const show = () => { if (!wrap.classList.contains('hc-veiled')) return; wrap.classList.remove('hc-veiled'); order = shuffle(ANIMALS.length); drawGrid(); };
  const vis = () => (document.hidden ? hide() : show());
  document.addEventListener('visibilitychange', vis);
  window.addEventListener('blur', hide);
  window.addEventListener('focus', show);
  onCleanup(() => { document.removeEventListener('visibilitychange', vis); window.removeEventListener('blur', hide); window.removeEventListener('focus', show); });
  append(wrap, h('p', { id: lid, class: 'hc-animals__legend' }, legend),
    h('div', { class: 'hc-picks-row' }, chips, h('div', { class: 'hc-picks-actions' }, undo, clr, showPicks)), say, h('div', { class: 'hc-grid-wrap' }, grid, veil));
  draw();
  return { el: wrap, value: () => picks.slice(), reset() { picks.length = 0; order = shuffle(ANIMALS.length); draw(); } };
}

// one passcode entry of a kind: { el, value(), focus(), reset() }; `confirm` adds the second entry
function passcodeEntry(kind, { confirm = false, onChange = () => {}, autocomplete = 'current-password' } = {}) {
  if (kind === 'animals') {
    if (!confirm) {
      const p = animalPicker({ legend: `Pick your ${WEB_RULES.minAnimals} or ${WEB_RULES.maxAnimals} animals in order. The grid is shuffled every time.`, onChange });
      return { el: p.el, value: () => p.value(), focus: () => p.el.querySelector('.hc-animal:not([disabled])')?.focus(), reset: () => p.reset() };
    }
    const first = animalPicker({ legend: `Pick ${WEB_RULES.minAnimals} or ${WEB_RULES.maxAnimals} animals, in an order you will remember.`, onChange: () => onChange() });
    let second = null;
    const box = h('div', { class: 'hc-stack' }, first.el);
    const again = h('button', { type: 'button', class: 'btn', onclick: () => {
      const v = first.value();
      const why = problem('animals', v);
      if (why) { again.nextSibling.textContent = why; return; }
      second = animalPicker({ legend: 'Now pick the same animals again, in the same order (the grid is shuffled).', onChange: () => onChange() });
      clear(box); box.appendChild(second.el);
      second.el.querySelector('.hc-animal')?.focus();
      onChange();
    } }, 'Next: confirm them');
    const msg = h('span', { class: 'form-error', 'aria-live': 'polite' });
    const nextRow = h('div', { class: 'form-actions' }, again, msg);
    box.appendChild(nextRow);
    return {
      el: box,
      value: () => (second ? second.value() : first.value()),
      confirmed: () => !!second,
      matches: () => !!second && first.value().join(',') === second.value().join(','),
      first: () => first.value(),
      focus: () => first.el.querySelector('.hc-animal')?.focus(),
      reset: () => { second = null; first.reset(); msg.textContent = ''; clear(box); append(box, first.el, nextRow); },
    };
  }
  const numeric = kind === 'pin';
  const id1 = nid('hc-pass');
  const mk = (id, label) => {
    const input = h('input', { id, class: 'form-input', type: 'password', autocomplete, spellcheck: 'false', autocapitalize: 'off',
      inputmode: numeric ? 'numeric' : null, pattern: numeric ? '[0-9]*' : null, oninput: () => onChange() });
    return [h('div', { class: 'form-row' }, h('label', { class: 'form-label', for: id }, label), input), input];
  };
  const [row1, in1] = mk(id1, numeric ? 'PIN' : 'Passphrase');
  const rows = [row1];
  let in2 = null;
  if (confirm) { const [row2, i2] = mk(nid('hc-pass'), numeric ? 'The same PIN again' : 'The same passphrase again'); rows.push(row2); in2 = i2; }
  const showId = nid('hc-show');
  const show = h('label', { class: 'check', for: showId }, h('input', { id: showId, type: 'checkbox', onchange: (e) => { for (const i of [in1, in2]) if (i) i.type = e.target.checked ? 'text' : 'password'; } }), ' Show what I type');
  return {
    el: h('div', { class: 'hc-stack' }, rows, show),
    value: () => in1.value,
    confirmed: () => true,
    matches: () => !in2 || in1.value === in2.value,
    focus: () => in1.focus(),
    reset: () => { in1.value = ''; if (in2) in2.value = ''; },
  };
}

function strengthLine() {
  const el = h('p', { class: 'hc-strength', 'aria-live': 'polite' });
  return {
    el,
    update(kind, value) {
      clear(el);
      const has = Array.isArray(value) ? value.length : (value || '').length;
      if (!has) { el.dataset.level = ''; el.textContent = KIND_WORDS[kind][1] + '.'; return; }
      const bits = estimateBits(kind, value);
      const s = strength(bits);
      el.dataset.level = s.level;
      const why = problem(kind, value);
      append(el, h('span', { class: 'hc-meter', 'aria-hidden': 'true' }, h('span', { class: `hc-meter__bar hc-meter__bar--${s.level}` })),
        `Strength: ${s.words} (about ${Math.round(bits)} bits). `, why ? h('span', { class: 'text-muted' }, why) : 'Long enough.');
    },
  };
}

// the type picker, the entry, the strength line, the lock settings: setup and "change" share it
function passcodeChooser({ initial = 'animals', withLock = true, lock = { window: 'every-open', wipeAfter: 0 } } = {}) {
  let kind = initial;
  const entryBox = h('div', { class: 'hc-entry' });
  const sl = strengthLine();
  let entry;
  const refresh = () => { if (entry) sl.update(kind, entry.value()); };
  const mount = () => {
    clear(entryBox);
    entry = null;
    entry = passcodeEntry(kind, { confirm: true, onChange: refresh, autocomplete: 'new-password' });
    entryBox.appendChild(entry.el);
    refresh();
  };
  const kinds = h('fieldset', { class: 'hc-kinds' }, h('legend', { class: 'form-label' }, 'Kind of passcode'),
    ...['pin', 'passphrase', 'animals'].map((k) => {
      const id = nid('hc-kind');
      return h('label', { class: ['hc-kind', k === kind && 'is-on'], for: id },
        h('input', { id, type: 'radio', name: 'hc-kind', value: k, checked: k === kind, onchange: () => { kind = k; for (const l of kinds.querySelectorAll('.hc-kind')) l.classList.toggle('is-on', l.contains(document.getElementById(id))); mount(); } }),
        h('span', { class: 'hc-kind__name' }, KIND_WORDS[k][0]), h('span', { class: 'hc-kind__hint' }, KIND_WORDS[k][1]));
    }));
  const win = h('fieldset', { class: 'hc-kinds' }, h('legend', { class: 'form-label' }, 'Ask for the passcode'),
    ...[['every-open', 'Every time I open chat'], ['daily', 'Once a day'], ['weekly', 'Once a week']].map(([v, words]) => {
      const id = nid('hc-win');
      return h('label', { class: 'check', for: id }, h('input', { id, type: 'radio', name: 'hc-window', value: v, checked: lock.window === v }), ` ${words}`);
    }),
    h('p', { class: 'form-hint' }, 'Always after the browser was closed and opened again, whatever you choose here.'));
  const wipeId = nid('hc-wipe');
  const wipe = h('div', { class: 'form-row' }, h('label', { class: 'form-label', for: wipeId }, 'Erase chat on this browser after wrong passcodes'),
    h('select', { id: wipeId, class: 'form-select' }, ...[[0, 'Never (wrong guesses only wait longer and longer)'], [5, 'After 5 wrong passcodes in a row'], [10, 'After 10'], [20, 'After 20']]
      .map(([v, t]) => h('option', { value: String(v), selected: lock.wipeAfter === v }, t))));
  const el = h('div', { class: 'hc-stack' }, kinds, entryBox, sl.el, withLock ? win : null, withLock ? wipe : null);
  mount();
  return {
    el,
    read() {
      const v = entry.value();
      if (kind === 'animals' && !entry.confirmed()) return { error: 'Pick your animals, then confirm them.' };
      const why = problem(kind, kind === 'animals' ? (entry.first ? entry.first() : v) : v);
      if (why) return { error: why };
      if (!entry.matches()) { return { error: kind === 'animals' ? 'The second pick was not the same animals in the same order. Pick them again.' : `The two ${kind === 'pin' ? 'PINs' : 'passphrases'} are not the same.`, again: true }; }
      return { kind, text: canonical(kind, v), window: el.querySelector('input[name="hc-window"]:checked')?.value || 'every-open', wipeAfter: Number(el.querySelector('select')?.value || 0) };
    },
    reset() { entry.reset(); refresh(); },
  };
}

// ---- first use ------------------------------------------------------------------------------------------------------
function setupScreen() {
  const chooser = passcodeChooser();
  const err = h('p', { class: 'form-error', role: 'alert' });
  const labelId = nid('hc-label');
  const label = h('input', { id: labelId, class: 'form-input', value: browserLabel(), maxlength: 60 });
  const ackId = nid('hc-ack');
  const ack = h('input', { id: ackId, type: 'checkbox', required: true });
  const existId = nid('hc-exist');
  const exist = S.existing ? h('input', { id: existId, type: 'checkbox', required: true }) : null;
  const btn = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Set the passcode and start chat');
  // replacing the account's chat identity when it has a second factor: the relay answers 403 {needs: "code"} and the page
  // asks for a fresh code (the authenticator app, a mailed code or a recovery code), then publishes again with it
  const codeId = nid('hc-code');
  const code = h('input', { id: codeId, class: 'form-input', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 64 });
  const codeRow = h('div', { class: 'form-row hc-code', hidden: true },
    h('label', { class: 'form-label', for: codeId }, 'A fresh code from your second factor (your account has one: replacing your chat identity needs it)'), code,
    h('p', { class: 'form-hint' }, 'Six digits from the authenticator app, a code mailed to you for this sign-in, or one of your recovery codes.'));
  let created = false;     // the store on this browser is made; only the publication is left (register)
  const form = h('form', { class: 'hc-card hc-setup', 'aria-labelledby': 'hc-setup-title', novalidate: true, onsubmit: async (e) => {
    e.preventDefault();
    err.textContent = '';
    const v = created ? null : chooser.read();
    if (v && v.error) { err.textContent = v.error; if (v.again) chooser.reset(); return; }
    if (!ack.checked) { err.textContent = 'Tick the box to say you understand that a forgotten passcode cannot be recovered.'; ack.focus(); return; }
    if (exist && !exist.checked) { err.textContent = 'Tick the box about your other chat device first.'; exist.focus(); return; }
    if (!codeRow.hidden && !code.value.trim()) { err.textContent = 'Type the code from your second factor.'; code.focus(); return; }
    btn.disabled = true; btn.classList.add('is-loading'); btn.textContent = 'Setting up (a few seconds)…';
    try {
      const typed = codeRow.hidden ? undefined : code.value.trim();
      let info;
      if (created) info = await call('register', { code: typed });
      else info = await call('create', { kind: v.kind, text: v.text, window: v.window, wipeAfter: v.wipeAfter, label: label.value.trim() || browserLabel(), code: typed });
      await arrive(info);
    } catch (e2) {
      // the relay answered (a status, 0 = unreachable): the store on this browser is made, only the publication is left
      if (!created && e2.status !== undefined) created = true;
      if (e2.needs === 'code') {
        codeRow.hidden = false;
        err.textContent = e2.reason === 'missing' ? 'Your account has a second factor: type a fresh code to replace your chat identity.' : e2.message;
        code.value = ''; code.focus();
      } else err.textContent = e2.message;
      btn.disabled = false; btn.classList.remove('is-loading'); btn.textContent = created ? 'Publish my chat identity' : 'Set the passcode and start chat';
    }
  } },
  h('h1', { id: 'hc-setup-title' }, 'Set up chat on this browser'),
  h('p', null, 'Chat is end-to-end encrypted: only the people in a conversation can read it. Nobody who runs ', h('strong', null, cfg.realm), ', its administrators included, can.'),
  h('p', null, 'This browser keeps your messages encrypted with a passcode you choose now, mixed with a key this browser holds and will not give out. Each browser you use is a device of its own.'),
  h('div', { class: 'banner banner--info' }, icon('info', 18), h('span', null, 'A web page is served by the realm each time you open it, so it is weaker than the app: for the strongest privacy use the app.')),
  exist ? h('div', { class: 'banner banner--warn' }, icon('warn', 18), h('div', null,
    h('p', null, 'Your account already has chat on another browser or app. Linking a new device to it comes in a later version: setting up here makes a new chat identity, and the people you chat with will see your safety number change. Your other chat devices are removed from your account (they stop getting messages); in conversations you were in, the others can remove those old devices.'),
    h('label', { class: 'check', for: existId }, exist, ' I understand: start a new chat identity here'))) : null,
  h('h2', null, 'Your passcode'),
  chooser.el,
  h('div', { class: 'banner banner--warn hc-warn' }, icon('warn', 18), h('div', null,
    h('p', null, h('strong', null, 'If you forget this passcode, the messages on this browser are gone.'), ' Hearth cannot recover them: the realm never has your passcode or your messages. A password reset does not bring them back.'),
    h('label', { class: 'check', for: ackId }, ack, ' I understand'))),
  h('div', { class: 'form-row' }, h('label', { class: 'form-label', for: labelId }, 'Name of this browser'), label,
    h('p', { class: 'form-hint' }, 'Anyone on this realm who looks your address up for chat can see this name (it is in your published device list), as can the realm. Keep it plain: a browser\'s name, not what the computer is.')),
  codeRow,
  h('div', { class: 'form-actions' }, btn), err);
  return form;
}

// ---- the lock screen ----------------------------------------------------------------------------------------------
function lockScreen() {
  const st = S.info.status;
  const kind = st.kind;
  const entry = passcodeEntry(kind, { confirm: false, autocomplete: 'current-password' });
  const err = h('p', { class: 'form-error', role: 'alert' });
  const wait = h('p', { class: 'hc-wait', 'aria-live': 'polite' });
  const btn = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Unlock');
  const why = S.info.manualLock ? 'You locked chat.' : st.window === 'every-open' ? 'Chat asks for your passcode every time you open it.' : st.resumable === false && S.info.status.failed === 0 ? 'Chat asks again after the browser was closed, or when your unlock time is over.' : '';
  let timer = null;
  const tick = (status) => {
    clearInterval(timer);
    let left = status.retry_in_ms;
    const parts = [];
    if (status.failed) parts.push(`${status.failed} wrong passcode${status.failed === 1 ? '' : 's'} in a row.`);
    if (status.wipe_after) parts.push(`${Math.max(0, status.wipe_after - status.failed)} more and chat on this browser is erased.`);
    const draw = () => {
      wait.textContent = [...parts, left > 0 ? `Try again in ${duration(left)}.` : ''].filter(Boolean).join(' ');
      btn.disabled = left > 0;
    };
    draw();
    if (left > 0) timer = setInterval(() => { left -= 1000; draw(); if (left <= 0) clearInterval(timer); }, 1000);
  };
  onCleanup(() => clearInterval(timer));
  tick(st);
  const form = h('form', { class: 'hc-card hc-lock', 'aria-labelledby': 'hc-lock-title', novalidate: true, onsubmit: async (e) => {
    e.preventDefault();
    err.textContent = '';
    const v = entry.value();
    const p = problem(kind, v);
    if (p) { err.textContent = p; return; }
    btn.disabled = true; btn.classList.add('is-loading');
    try {
      const info = await call('unlock', { kind, text: canonical(kind, v) });
      await arrive(info);
    } catch (e2) {
      btn.classList.remove('is-loading');
      const info = await call('info').catch(() => null);
      if (info && !info.exists) { S.flash = 'Too many wrong passcodes: chat on this browser was erased, as you had asked.'; await arrive(info); return; }
      err.textContent = /wrong passcode/i.test(e2.message) ? 'That is not the passcode.' : /try again/i.test(e2.message) ? 'Too many wrong passcodes: wait a little.' : e2.message;
      if (info) { S.info = info; tick(info.status); } else btn.disabled = false;
      entry.reset();
      entry.focus();
    }
  } },
  h('div', { class: 'hc-lock__icon', 'aria-hidden': 'true' }, icon('lock', 40)),
  h('h1', { id: 'hc-lock-title' }, 'Chat is locked'),
  why ? h('p', { class: 'text-muted' }, why) : null,
  h('p', null, kind === 'animals' ? 'Pick your animals in order.' : kind === 'pin' ? 'Type your PIN.' : 'Type your passphrase.'),
  entry.el, wait, h('div', { class: 'form-actions' }, btn), err,
  h('details', { class: 'hc-forgot' }, h('summary', null, 'Forgot your passcode?'),
    h('p', null, 'The passcode is not kept anywhere: not by the realm, not by this browser. Without it the messages stored here cannot be read. You can erase chat on this browser and set it up again: you start with no history here, and the people you chat with see your safety number change.'),
    h('button', { type: 'button', class: 'btn btn-danger', onclick: forgetHere }, 'Erase chat on this browser and start over')));
  queueMicrotask(() => entry.focus());
  return form;
}

async function forgetHere() {
  if (!confirm('Erase chat on this browser? Every message stored here is deleted and this browser stops being one of your chat devices. This cannot be undone.')) return;
  try { await call('forget'); } catch { /* the records go anyway */ }
  location.reload();
}

// ---- the chat ------------------------------------------------------------------------------------------------------------
function liveBadge() {
  const words = { live: 'Live', polling: 'Connected', reconnecting: 'Reconnecting…', offline: 'Offline' }[S.live] || S.live;
  return h('span', { class: `hc-live hc-live--${S.live}`, role: 'status', title: S.live === 'polling' ? 'Connected by long polling (no WebSocket)' : '' }, words);
}

function readyScreen() {
  const r = route();
  const paneOpen = r.name !== 'list' && r.name !== 'requests';
  const layout = h('div', { class: ['hc-layout', paneOpen ? 'is-pane' : 'is-list'] });
  layout.appendChild(sidebar(r));
  const pane = h('section', { class: 'hc-pane', 'aria-label': 'Conversation' });
  layout.appendChild(pane);
  if (S.flash) { pane.appendChild(h('div', { class: 'banner banner--info', role: 'status' }, S.flash)); S.flash = null; }
  if (r.name === 'thread') pane.appendChild(threadView());
  else if (r.name === 'about') pane.appendChild(aboutView());
  else if (r.name === 'verify') pane.appendChild(verifyView(r.address));
  else if (r.name === 'new') pane.appendChild(newView(false));
  else if (r.name === 'new-group') pane.appendChild(newView(true));
  else if (r.name === 'settings') pane.appendChild(settingsView());
  else if (r.name === 'verify-page') pane.appendChild(verifyPageView());
  else pane.appendChild(h('div', { class: 'empty hc-empty' }, icon('shield', 40), h('p', { class: 'empty__title' }, 'Pick a conversation, or start one'), h('p', { class: 'text-muted' }, 'Messages are end-to-end encrypted on your devices.')));
  return layout;
}

function sidebar(r) {
  const reqs = S.convs.filter((c) => c.request);
  const tab = r.name === 'requests' ? 'requests' : 'chats';
  const list = tab === 'requests' ? reqs : S.convs.filter((c) => !c.request);
  const searchId = nid('hc-search');
  const search = h('input', { id: searchId, class: 'form-input', type: 'search', placeholder: 'Search messages on this browser', value: S.search, autocomplete: 'off',
    oninput: async (e) => { S.search = e.target.value; S.results = S.search.trim() ? await call('search', { q: S.search }) : null; drawList(); } });
  const ul = h('ul', { class: 'hc-convs', 'aria-label': tab === 'requests' ? 'Message requests' : 'Conversations' });
  function drawList() {
    clear(ul);
    if (S.results) {
      if (!S.results.length) ul.appendChild(h('li', { class: 'hc-convs__empty' }, 'Nothing found on this browser.'));
      for (const m of S.results) {
        const c = S.convs.find((x) => x.gid === m.gid);
        ul.appendChild(h('li', null, h('a', { class: 'hc-conv', href: `#/c/${m.gid}` },
          h('span', { class: 'hc-conv__title' }, c ? c.title : 'A conversation'), h('span', { class: 'hc-conv__time' }, timeShort(m.ts)),
          h('span', { class: 'hc-conv__preview' }, `${m.from === cfg.address ? 'You' : m.from}: ${m.text}`))));
      }
      return;
    }
    if (!list.length) ul.appendChild(h('li', { class: 'hc-convs__empty' }, tab === 'requests' ? 'No message requests.' : 'No conversations yet. Start one with someone’s address.'));
    for (const c of list) {
      ul.appendChild(h('li', null, h('a', { class: ['hc-conv', r.gid === c.gid && 'is-active', c.unread && 'is-unread'], href: `#/c/${c.gid}`, 'aria-current': r.gid === c.gid ? 'page' : null },
        h('span', { class: 'avatar hc-conv__avatar', 'aria-hidden': 'true' }, c.group ? icon('group', 18) : (c.others[0] || '?').charAt(0).toUpperCase()),
        h('span', { class: 'hc-conv__title' }, c.title, c.changed ? h('span', { class: 'pill pill--warn hc-conv__flag' }, 'safety number changed') : null),
        h('span', { class: 'hc-conv__time' }, c.last_ts ? timeShort(c.last_ts) : ''),
        h('span', { class: 'hc-conv__preview' }, !c.active ? 'You are no longer in this conversation' : c.preview ? `${c.preview_mine ? 'You: ' : ''}${c.preview}` : (c.request ? 'Wants to chat with you' : '')),
        c.request ? h('span', { class: 'pill pill--info' }, 'Request') : c.unread ? h('span', { class: 'badge', 'aria-label': `${c.unread} unread` }, String(c.unread)) : null)));
    }
  }
  drawList();
  return h('aside', { class: 'hc-side', 'aria-label': 'Chats' },
    h('div', { class: 'hc-side__head' }, h('h1', { class: 'hc-side__title' }, 'Chat'), liveBadge(),
      h('div', { class: 'hc-side__actions' },
        h('a', { class: 'btn btn-sm btn-primary', href: '#/new' }, icon('plus', 16), ' New chat'),
        h('a', { class: 'btn btn-sm', href: '#/new-group' }, icon('group', 16), h('span', { class: 'hide-sm' }, ' Group')),
        h('a', { class: 'btn btn-sm btn-icon', href: '#/settings', 'aria-label': 'Settings', title: 'Settings' }, icon('gear', 18)))),
    h('div', { class: 'hc-search' }, h('label', { class: 'sr-only', for: searchId }, 'Search messages on this browser'), search),
    h('nav', { class: 'hc-tabs', 'aria-label': 'Lists' },
      h('a', { class: ['hc-tab', tab === 'chats' && 'is-active'], href: '#/', 'aria-current': tab === 'chats' ? 'page' : null }, 'Chats'),
      h('a', { class: ['hc-tab', tab === 'requests' && 'is-active'], href: '#/requests', 'aria-current': tab === 'requests' ? 'page' : null }, 'Requests',
        reqs.length ? h('span', { class: 'badge', 'aria-label': `${reqs.length} waiting` }, String(reqs.length)) : null)),
    ul);
}

function paneHead(title, { back = '#/', sub = null, actions = [] } = {}) {
  return h('header', { class: 'hc-pane__head' },
    h('a', { class: 'btn btn-icon btn-ghost hc-back', href: back, 'aria-label': 'Back' }, icon('back', 20)),
    h('div', { class: 'hc-pane__titles' }, h('h2', { tabindex: '-1' }, title), sub ? h('p', { class: 'hc-pane__sub' }, sub) : null),
    h('div', { class: 'hc-pane__actions' }, actions));
}

const REACTIONS = ['\u{1F44D}', '❤️', '\u{1F602}', '\u{1F62E}', '\u{1F622}', '\u{1F64F}'];

function threadView() {
  const t = S.thread;
  if (!t) return h('div', { class: 'empty hc-empty' }, h('p', null, 'This conversation is not on this browser.'), h('a', { class: 'btn', href: '#/' }, 'Back to the list'));
  const verified = t.others.length === 1 && t.idents[t.others[0]]?.verified;
  const sub = t.group ? `${t.people.length} people` : verified ? h('span', { class: 'hc-verified' }, icon('check', 14), ' Verified') : 'Not verified';
  const wrap = h('div', { class: 'hc-thread' });
  wrap.appendChild(paneHead(t.title, { sub, actions: [h('a', { class: 'btn btn-icon btn-ghost', href: `#/c/${t.gid}/about`, 'aria-label': 'About this conversation', title: 'About this conversation' }, icon('info', 20))] }));
  for (const [a, id] of Object.entries(t.idents)) {
    if (id.changed) wrap.appendChild(h('div', { class: 'banner banner--warn' }, icon('warn', 18), h('span', null, `${a}'s safety number changed. They may have set up chat again, or someone may be in between. `), h('a', { href: `#/c/${t.gid}/verify/${encodeURIComponent(a)}` }, 'Review')));
  }
  if (t.active && t.stale && t.stale.length) wrap.appendChild(staleBanner(t));
  if (t.request) {
    wrap.appendChild(h('div', { class: 'banner banner--info hc-request' }, h('div', null,
      h('p', null, h('strong', null, t.others.join(', ') || 'Someone'), ' wants to chat with you. They do not know if you read this until you answer.'),
      h('div', { class: 'form-actions' },
        h('button', { class: 'btn btn-primary btn-sm', type: 'button', onclick: () => answer(t.gid, 'accept') }, 'Accept'),
        h('button', { class: 'btn btn-sm', type: 'button', onclick: () => answer(t.gid, 'decline') }, 'Decline'),
        h('button', { class: 'btn btn-danger btn-sm', type: 'button', onclick: () => answer(t.gid, 'block') }, 'Block')))));
  }
  const ol = h('ol', { class: 'hc-msgs', role: 'log', 'aria-label': 'Messages', 'aria-live': 'polite', tabindex: '0' });
  let lastDay = null, lastFrom = null, lastTs = 0;
  for (const m of t.messages) {
    const day = dayLabel(m.ts);
    if (day !== lastDay) { ol.appendChild(h('li', { class: 'hc-day', role: 'separator' }, h('span', null, day))); lastDay = day; lastFrom = null; }
    else if (m.ts - lastTs > 3600000) { ol.appendChild(h('li', { class: 'hc-day hc-day--gap', role: 'separator' }, h('span', null, clock(m.ts)))); lastFrom = null; }
    lastTs = m.ts;
    if (m.kind === 'system') { ol.appendChild(h('li', { class: 'hc-sys' }, m.text)); lastFrom = null; continue; }
    const showFrom = t.group && !m.mine && lastFrom !== m.from;
    lastFrom = m.from;
    const reacts = Object.entries(m.reactions);
    const actions = m.deleted || !t.active ? null : h('span', { class: 'hc-msg__actions' },
      h('button', { type: 'button', class: 'hc-act', 'aria-label': 'Reply', title: 'Reply', onclick: () => { S.replyTo = { id: m.id, from: m.mine ? 'yourself' : m.from, text: m.text }; renderReady({ keepComposer: true }); document.querySelector('.hc-composer textarea')?.focus(); } }, icon('reply', 16)),
      h('details', { class: 'pop hc-react' }, h('summary', { class: 'hc-act no-marker', 'aria-label': 'React', title: 'React' }, icon('smile', 16)),
        h('div', { class: 'pop__panel hc-react__panel' }, ...REACTIONS.map((e) => h('button', { type: 'button', class: 'hc-emoji', 'aria-label': `React with ${e}`, onclick: () => call('react', { gid: t.gid, to: m.id, emoji: e }).catch((x) => toast(x.message)) }, e)))));
    ol.appendChild(h('li', { class: ['hc-msg', m.mine ? 'is-mine' : 'is-theirs'] },
      h('div', { class: 'hc-bubble' },
        showFrom ? h('p', { class: 'hc-from' }, m.from) : null,
        m.quote ? h('blockquote', { class: 'hc-quote' }, h('span', { class: 'hc-quote__from' }, m.quote.from === cfg.address ? 'You' : m.quote.from), h('span', null, m.quote.text || '')) : null,
        m.deleted ? h('p', { class: 'hc-text text-muted' }, 'This message was deleted.') : h('p', { class: 'hc-text' }, m.text || ''),
        h('p', { class: 'hc-meta' }, h('time', { datetime: new Date(m.ts).toISOString() }, clock(m.ts)), m.edited ? ' · edited' : '',
          m.mine && m.state === 'sending' ? ' · sending…' : '',
          m.mine && m.state === 'failed' ? h('span', { class: 'hc-failed' }, ' · not sent ', h('button', { type: 'button', class: 'btn btn-sm', onclick: () => call('retry', { gid: t.gid, id: m.id }).catch((x) => toast(x.message)) }, 'Retry')) : null)),
      reacts.length ? h('div', { class: 'hc-reactions' }, ...reacts.map(([e, who]) => h('button', { type: 'button', class: ['hc-reaction', who.includes(cfg.address) && 'is-mine'], 'aria-label': `${e} from ${who.join(', ')}`, onclick: () => call('react', { gid: t.gid, to: m.id, emoji: e }).catch(() => {}) }, `${e} ${who.length}`))) : null,
      actions));
  }
  if (!t.messages.length) ol.appendChild(h('li', { class: 'hc-sys' }, 'No messages yet.'));
  wrap.appendChild(ol);
  if (!t.active) {
    wrap.appendChild(h('div', { class: 'banner banner--info' }, h('span', null, 'You are no longer in this conversation. '), h('button', { class: 'btn btn-sm', type: 'button', onclick: async () => { await call('removeConversation', { gid: t.gid }); go('#/'); } }, 'Remove it from this browser')));
  } else wrap.appendChild(composer(t));
  queueMicrotask(() => { ol.scrollTop = ol.scrollHeight; });
  return wrap;
}

// devices of people who set chat up again since (not on their new signed list): not shown as members; any member
// takes them out with one commit
function staleWords(t) {
  const who = [...new Set(t.stale.map((d) => d.address))];
  return `${who.join(', ')} ${who.length === 1 ? 'has' : 'have'} ${t.stale.length === 1 ? 'an old device' : 'old devices'} in this conversation, from before setting chat up again. ${t.stale.length === 1 ? 'It is' : 'They are'} not shown as members. `;
}
function staleButton(t) {
  const b = h('button', { class: 'btn btn-sm', type: 'button' }, 'Remove old devices');
  b.onclick = async () => {
    b.disabled = true; b.classList.add('is-loading');
    try { await call('removeStale', { gid: t.gid }); await onRoute(); } catch (x) { toast(x.message); b.disabled = false; b.classList.remove('is-loading'); }
  };
  return b;
}
function staleBanner(t) {
  return h('div', { class: 'banner banner--info hc-stale' }, icon('info', 18), h('span', null, staleWords(t)), staleButton(t));
}

function composer(t) {
  const id = nid('hc-compose');
  const ta = h('textarea', { id, class: 'form-textarea', rows: 1, placeholder: 'Message', 'aria-label': `Message ${t.title}`, autocomplete: 'off', spellcheck: 'true', maxlength: 20000,
    onkeydown: (e) => { if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); form.requestSubmit(); } },
    oninput: () => { S.draft.set(t.gid, ta.value); } });
  ta.value = S.draft.get(t.gid) || '';
  const reply = S.replyTo ? h('div', { class: 'hc-replying' }, h('span', null, 'Replying to ', h('strong', null, S.replyTo.from), ': ', (S.replyTo.text || '').slice(0, 140)),
    h('button', { type: 'button', class: 'btn btn-icon btn-ghost btn-sm', 'aria-label': 'Cancel the reply', onclick: () => { S.replyTo = null; renderReady({ keepComposer: true }); } }, icon('x', 16))) : null;
  const form = h('form', { class: 'hc-composer', onsubmit: async (e) => {
    e.preventDefault();
    const text = ta.value;
    if (!text.trim()) return;
    const replyTo = S.replyTo?.id || null;
    ta.value = ''; S.draft.delete(t.gid); S.replyTo = null;
    try { await call('send', { gid: t.gid, text, replyTo }); } catch (x) { toast(x.message); }
    document.querySelector('.hc-composer textarea')?.focus();
  } }, reply, h('div', { class: 'hc-composer__row' }, h('label', { class: 'sr-only', for: id }, 'Message'), ta,
    h('button', { class: 'btn btn-primary btn-icon hc-send', type: 'submit', 'aria-label': 'Send', title: 'Send (Enter)' }, icon('send', 20))));
  return form;
}

async function answer(gid, a) {
  if (a === 'block' && !confirm('Block them? They cannot start a chat with you again, and this request goes.')) return;
  try { await call('answerRequest', { gid, answer: a }); } catch (x) { toast(x.message); return; }
  go(a === 'accept' ? `#/c/${gid}` : '#/requests');
}

function toast(text) {
  if (globalThis.HearthShell && HearthShell.toast) { HearthShell.toast(text, 'error'); return; }
  S.flash = text; renderReady({ keepComposer: true });
}

function aboutView() {
  const t = S.thread;
  if (!t) return h('p', null, 'This conversation is not on this browser.');
  const err = h('p', { class: 'form-error', role: 'alert' });
  const busy = (btn, f) => async (e) => { e.preventDefault(); err.textContent = ''; btn.disabled = true; try { await f(); await onRoute(); return; } catch (x) { err.textContent = x.message; } btn.disabled = false; };
  const nameId = nid('hc-name');
  const nameIn = h('input', { id: nameId, class: 'form-input', value: t.named ? t.title : '', maxlength: 100, placeholder: 'No name' });
  const nameBtn = h('button', { class: 'btn', type: 'submit' }, 'Save the name');
  const addId = nid('hc-add');
  const addIn = h('input', { id: addId, class: 'form-input', type: 'email', placeholder: 'name@' + cfg.realm, autocomplete: 'off' });
  const addBtn = h('button', { class: 'btn', type: 'submit' }, 'Add');
  const people = h('ul', { class: 'hc-people' }, ...t.people.map((a) => {
    const id = t.idents[a] || {};
    const me = a === cfg.address;
    const rm = h('button', { type: 'button', class: 'btn btn-sm btn-ghost' }, 'Remove');
    rm.onclick = busy(rm, async () => { if (confirm(`Take ${a} out of this conversation?`)) { await call('remove', { gid: t.gid, address: a }); } });
    return h('li', { class: 'hc-person' }, h('span', { class: 'avatar', 'aria-hidden': 'true' }, a.charAt(0).toUpperCase()),
      h('span', { class: 'hc-person__name' }, me ? `${a} (you)` : a),
      me ? null : id.changed ? h('span', { class: 'pill pill--warn' }, 'safety number changed') : id.verified ? h('span', { class: 'pill pill--ok' }, 'verified') : null,
      me ? null : h('a', { class: 'btn btn-sm', href: `#/c/${t.gid}/verify/${encodeURIComponent(a)}` }, 'Safety number'),
      me || !t.active || !t.group ? null : rm);
  }));
  const leave = h('button', { type: 'button', class: 'btn btn-danger' }, 'Leave the conversation');
  leave.onclick = busy(leave, async () => { if (confirm('Leave this conversation? You stop getting its messages.')) await call('leave', { gid: t.gid }); });
  return h('div', { class: 'hc-page' },
    paneHead('About this conversation', { back: `#/c/${t.gid}`, sub: t.title }),
    t.active ? h('form', { class: 'hc-section', onsubmit: busy(nameBtn, () => call('rename', { gid: t.gid, name: nameIn.value })) },
      h('h3', null, 'Name'), h('p', { class: 'form-hint' }, 'Everyone in the conversation sees it. It is encrypted like the messages: the realm never sees it.'),
      h('div', { class: 'form-inline' }, h('label', { class: 'sr-only', for: nameId }, 'Conversation name'), nameIn, nameBtn)) : null,
    h('section', { class: 'hc-section' }, h('h3', null, `People (${t.people.length} of at most 50)`), people),
    t.active && t.stale && t.stale.length ? h('section', { class: 'hc-section hc-stale' }, h('h3', null, 'Old devices'), h('p', null, staleWords(t)), staleButton(t)) : null,
    t.active ? h('form', { class: 'hc-section', onsubmit: busy(addBtn, async () => { await call('add', { gid: t.gid, addresses: addIn.value.split(/[\s,;]+/) }); addIn.value = ''; }) },
      h('h3', null, 'Add someone'), h('p', { class: 'form-hint' }, 'Their exact address. They see the conversation from now on, not what was said before.'),
      h('div', { class: 'form-inline' }, h('label', { class: 'sr-only', for: addId }, 'Address to add'), addIn, addBtn)) : null,
    err,
    t.active ? h('section', { class: 'hc-section' }, leave) : null);
}

function qrSvg(text, size = 200) {
  const q = QR.encode(text);
  const n = q.size + 8;
  return svgEl('svg', { viewBox: `0 0 ${n} ${n}`, width: size, height: size, role: 'img', 'aria-label': 'QR code of the safety number', class: 'hc-qr', 'shape-rendering': 'crispEdges' },
    svgEl('rect', { x: 0, y: 0, width: n, height: n, fill: '#ffffff' }), svgEl('path', { d: QR.svgPath(q), fill: '#000000' }));
}

function verifyView(address) {
  const t = S.thread;
  const box = h('div', { class: 'hc-page' }, paneHead(`Safety number with ${address}`, { back: t ? `#/c/${t.gid}/about` : '#/' }));
  const body = h('div', { class: 'hc-section' }, h('div', { class: 'spinner', role: 'status', 'aria-label': 'Loading' }));
  box.appendChild(body);
  call('safety', { address }).then((s) => {
    clear(body);
    const groups = s.number.split(' ');
    append(body,
      s.changed ? h('div', { class: 'banner banner--warn' }, icon('warn', 18), h('div', null,
        h('p', null, `${address}'s chat identity changed since you last talked: they may have set up chat again on a new device, or someone may be in between. Messages from them are held until you accept the new one.`),
        h('button', { class: 'btn btn-primary btn-sm', type: 'button', onclick: async () => { await call('acceptIdentityChange', { address }); onRoute(); } }, 'Accept the new safety number'))) : null,
      h('p', null, 'Compare these 60 digits with ', h('strong', null, address), ', in person or on a call you trust. If they are the same on both screens, nobody is in between: mark them verified. One check covers all of their devices.'),
      h('div', { class: 'hc-safety', role: 'group', 'aria-label': `Safety number: ${groups.join(', ')}` }, ...groups.map((g) => h('span', { class: 'mono', 'aria-hidden': 'true' }, g))),
      h('div', { class: 'hc-qr-wrap' }, qrSvg(s.qr), h('p', { class: 'form-hint' }, 'The same number as a QR code (scanning it with the app comes later).')),
      h('div', { class: 'form-actions' }, s.verified
        ? [h('span', { class: 'pill pill--ok' }, 'Verified'), ' ', h('button', { class: 'btn btn-sm', type: 'button', onclick: async () => { await call('setVerified', { address, yes: false }); onRoute(); } }, 'Remove the verified mark')]
        : h('button', { class: 'btn btn-primary', type: 'button', disabled: s.changed, onclick: async () => { await call('setVerified', { address, yes: true }); onRoute(); } }, 'They match: mark as verified')));
  }).catch((e) => { clear(body); body.appendChild(h('p', { class: 'form-error' }, e.message)); });
  return box;
}

function newView(group) {
  const err = h('p', { class: 'form-error', role: 'alert' });
  const btn = h('button', { class: 'btn btn-primary', type: 'submit' }, group ? 'Create the group' : 'Start chatting');
  const addrId = nid('hc-to');
  const nameId = nid('hc-gname');
  const addr = group
    ? h('textarea', { id: addrId, class: 'form-textarea', rows: 4, placeholder: `ann@${cfg.realm}\nbob@${cfg.realm}`, autocomplete: 'off', spellcheck: 'false' })
    : h('input', { id: addrId, class: 'form-input', type: 'email', placeholder: `name@${cfg.realm}`, autocomplete: 'off', spellcheck: 'false' });
  const name = group ? h('input', { id: nameId, class: 'form-input', maxlength: 100, placeholder: 'For example: Book club' }) : null;
  const form = h('form', { class: 'hc-page', novalidate: true, onsubmit: async (e) => {
    e.preventDefault();
    err.textContent = '';
    const list = addr.value.split(/[\s,;]+/).filter(Boolean);
    if (!list.length) { err.textContent = 'Type an address.'; addr.focus(); return; }
    if (group && list.length > 49) { err.textContent = 'A group holds 50 people, you included.'; return; }
    btn.disabled = true; btn.classList.add('is-loading');
    try {
      const gid = await call('newConversation', { addresses: list, name: name ? name.value : '' });
      go(`#/c/${gid}`);
    } catch (x) { err.textContent = x.message; btn.disabled = false; btn.classList.remove('is-loading'); }
  } },
  paneHead(group ? 'New group' : 'New chat'),
  h('div', { class: 'hc-section' },
    h('p', null, group ? 'A group holds up to 50 people. Type each person’s exact address, one per line.' : 'Type the exact address of someone on this realm. Nobody can be found by name or browsed: only their address finds them.'),
    group ? h('div', { class: 'form-row' }, h('label', { class: 'form-label', for: nameId }, 'Group name (optional; encrypted, the realm never sees it)'), name) : null,
    h('div', { class: 'form-row' }, h('label', { class: 'form-label', for: addrId }, group ? 'Addresses' : 'Address'), addr),
    h('div', { class: 'form-actions' }, btn), err));
  queueMicrotask(() => addr.focus());
  return form;
}

function settingsView() {
  const page = h('div', { class: 'hc-page' }, paneHead('Chat settings'));
  // who may start a chat
  const who = h('form', { class: 'hc-section', 'aria-busy': 'true' }, h('h3', null, 'Who can start a chat with me'), h('div', { class: 'spinner', role: 'status', 'aria-label': 'Loading' }));
  page.appendChild(who);
  call('settings').then((s) => {
    clear(who); who.removeAttribute('aria-busy');
    const a = nid('hc-who'), b = nid('hc-who'), r = nid('hc-req');
    const saved = h('span', { class: 'text-muted', role: 'status' });
    const save = h('button', { class: 'btn', type: 'submit' }, 'Save');
    append(who, h('h3', null, 'Who can start a chat with me'),
      h('p', { class: 'form-hint' }, 'Nobody can search for you: only someone who types your exact address can find you at all.'),
      h('label', { class: 'check', for: a }, h('input', { id: a, type: 'radio', name: 'hc-who', value: 'anyone', checked: s.whoMayStart === 'anyone' }), ' Anyone on this realm who knows my address'),
      h('label', { class: 'check', for: b }, h('input', { id: b, type: 'radio', name: 'hc-who', value: 'known', checked: s.whoMayStart === 'known' }), ' Only people I have chatted with or have in my contacts'),
      h('label', { class: 'check', for: r }, h('input', { id: r, type: 'checkbox', checked: s.messageRequests }), ' Put a first chat from someone new into Requests until I accept it'),
      h('div', { class: 'form-actions' }, save, saved));
    who.onsubmit = async (e) => {
      e.preventDefault(); save.disabled = true;
      try { await call('setSettings', { whoMayStart: who.querySelector('input[name="hc-who"]:checked').value, messageRequests: who.querySelector(`#${r}`).checked }); saved.textContent = 'Saved.'; } catch (x) { saved.textContent = x.message; }
      save.disabled = false;
    };
  }).catch((e) => { clear(who); who.appendChild(h('p', { class: 'form-error' }, e.message)); });

  // the app lock
  const lock = h('section', { class: 'hc-section' }, h('h3', null, 'App lock'));
  page.appendChild(lock);
  call('lockSettings').then((l) => {
    const words = { 'every-open': 'every time you open chat', daily: 'once a day', weekly: 'once a week' }[l.window];
    append(lock,
      h('p', null, `Your passcode is ${l.kind === 'pin' ? 'a PIN' : l.kind === 'passphrase' ? 'a passphrase' : 'animals from the grid'}; chat asks for it ${words}, and always after the browser was closed. `,
        l.wipeAfter ? `After ${l.wipeAfter} wrong passcodes in a row, chat on this browser is erased.` : 'Wrong passcodes are never erased: each wrong guess past four waits longer.'),
      h('div', { class: 'form-actions' },
        h('button', { class: 'btn', type: 'button', onclick: () => { lock.replaceWith(lockSettingForm(l)); } }, 'Change the lock setting'),
        h('button', { class: 'btn', type: 'button', onclick: () => { lock.replaceWith(changePasscodeForm(l)); } }, 'Change the passcode'),
        h('button', { class: 'btn', type: 'button', onclick: async () => { S.info = await call('lock'); S.phase = 'locked'; render(); } }, icon('lock', 16), ' Lock now')));
  }).catch(() => {});

  // notifications (this tab only)
  const nId = nid('hc-notify');
  const nOn = prefs.get(PREF_NOTIFY) === 'on' && 'Notification' in globalThis && Notification.permission === 'granted';
  const nState = h('span', { class: 'text-muted', role: 'status' });
  page.appendChild(h('section', { class: 'hc-section' }, h('h3', null, 'Notifications'),
    h('p', { class: 'form-hint' }, 'Only while this page is open in a tab: the tab’s title counts new messages, and the browser can say “New message”. The notification never shows who wrote or what.'),
    h('label', { class: 'check', for: nId }, h('input', { id: nId, type: 'checkbox', checked: nOn, disabled: !('Notification' in globalThis), onchange: async (e) => {
      if (e.target.checked) {
        const p = await Notification.requestPermission();
        if (p === 'granted') { prefs.set(PREF_NOTIFY, 'on'); nState.textContent = 'On.'; } else { e.target.checked = false; prefs.set(PREF_NOTIFY, null); nState.textContent = 'The browser did not allow notifications for this site.'; }
      } else { prefs.set(PREF_NOTIFY, null); nState.textContent = 'Off.'; }
    } }), ' Notify me of new messages while this tab is open'), nState));

  // devices and this browser
  const dev = h('section', { class: 'hc-section' }, h('h3', null, 'Your chat devices'));
  page.appendChild(dev);
  call('devices').then((ds) => {
    append(dev, h('ul', { class: 'hc-people' }, ...ds.map((d) => h('li', { class: 'hc-person' }, h('span', { class: 'hc-person__name' }, d.label || d.kind), h('span', { class: 'text-muted' }, d.kind),
      d.current ? h('span', { class: 'pill pill--ok' }, 'this browser') : null))),
      h('p', { class: 'form-hint' }, 'Each browser and app you chat from is a device of its own, with its own copy of what it received. History does not move between them.'));
  }).catch(() => {});
  page.appendChild(h('section', { class: 'hc-section' }, h('h3', null, 'This browser'),
    h('p', null, h('a', { href: '#/verify-page' }, 'Verify this page'), ': the files this realm served you, with their fingerprints.'),
    h('button', { class: 'btn btn-danger', type: 'button', onclick: forgetHere }, 'Forget chat on this browser')));
  return page;
}

function lockSettingForm(l) {
  const err = h('p', { class: 'form-error', role: 'alert' });
  const btn = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Save the lock setting');
  const win = h('fieldset', { class: 'hc-kinds' }, h('legend', { class: 'form-label' }, 'Ask for the passcode'),
    ...[['every-open', 'Every time I open chat'], ['daily', 'Once a day'], ['weekly', 'Once a week']].map(([v, words]) => {
      const id = nid('hc-win');
      return h('label', { class: 'check', for: id }, h('input', { id, type: 'radio', name: 'hc-window', value: v, checked: l.window === v }), ` ${words}`);
    }), h('p', { class: 'form-hint' }, 'Always after the browser was closed and opened again, whatever you choose here.'));
  const wipeId = nid('hc-wipe');
  const wipe = h('select', { id: wipeId, class: 'form-select' }, ...[[0, 'Never (wrong guesses only wait longer and longer)'], [5, 'After 5 wrong passcodes in a row'], [10, 'After 10'], [20, 'After 20']]
    .map(([v, t]) => h('option', { value: String(v), selected: l.wipeAfter === v }, t)));
  const form = h('form', { class: 'hc-section hc-lockform', novalidate: true, onsubmit: async (e) => {
    e.preventDefault(); err.textContent = ''; btn.disabled = true;
    try {
      await call('setLock', { window: form.querySelector('input[name="hc-window"]:checked').value, wipeAfter: Number(wipe.value) });
      S.flash = 'The new lock setting is in place.'; render();
    } catch (x) { err.textContent = x.message; btn.disabled = false; }
  } }, h('h3', null, 'Lock setting'), win,
  h('div', { class: 'form-row' }, h('label', { class: 'form-label', for: wipeId }, 'Erase chat on this browser after wrong passcodes'), wipe),
  h('div', { class: 'form-actions' }, btn, h('a', { class: 'btn btn-ghost', href: '#/settings', onclick: (e) => { e.preventDefault(); render(); } }, 'Cancel')), err);
  return form;
}

function changePasscodeForm(l) {
  const old = passcodeEntry(l.kind, { confirm: false, autocomplete: 'current-password' });
  const chooser = passcodeChooser({ initial: l.kind, withLock: false });
  const err = h('p', { class: 'form-error', role: 'alert' });
  const btn = h('button', { class: 'btn btn-primary', type: 'submit' }, 'Save the new passcode');
  return h('form', { class: 'hc-section hc-passform', novalidate: true, onsubmit: async (e) => {
    e.preventDefault(); err.textContent = '';
    const o = old.value();
    const op = problem(l.kind, o);
    if (op) { err.textContent = `Your current passcode: ${op}`; return; }
    const v = chooser.read();
    if (v.error) { err.textContent = v.error; if (v.again) chooser.reset(); return; }
    btn.disabled = true; btn.classList.add('is-loading');
    try {
      await call('changePasscode', { oldKind: l.kind, oldText: canonical(l.kind, o), kind: v.kind, text: v.text });
      S.flash = 'The new passcode is in place.'; render();
    } catch (x) {
      err.textContent = /wrong passcode/i.test(x.message) ? 'That is not your current passcode.' : /try again/i.test(x.message) ? 'Too many wrong passcodes: wait a little.' : x.message;
      old.reset(); btn.disabled = false; btn.classList.remove('is-loading');
    }
  } }, h('h3', null, 'Change the passcode'),
  h('p', { class: 'form-hint' }, 'Your messages stay as they are; only the passcode that opens them changes. Forgetting the new one loses the messages on this browser.'),
  h('h4', { class: 'form-label' }, 'Your current passcode'), old.el,
  h('h4', { class: 'form-label' }, 'The new passcode'), chooser.el,
  h('div', { class: 'form-actions' }, btn, h('a', { class: 'btn btn-ghost', href: '#/settings', onclick: (e) => { e.preventDefault(); render(); } }, 'Cancel')), err);
}

// what this browser loaded, hashed here, beside what the realm says it serves (/app/version)
function verifyPageView() {
  const page = h('div', { class: 'hc-page' }, paneHead('Verify this page'));
  const body = h('div', { class: 'hc-section' },
    h('p', null, 'Chat’s encryption runs in this page, and ', h('strong', null, cfg.realm), ' serves the page every time you open it. Whoever runs the realm could serve a changed page that reads what you see. That risk is real for any web chat; the apps do not have it.'),
    h('p', null, 'What this page can check, and what it cannot: it computes the fingerprints (sha256) of the files this browser loaded and compares them with the list ', h('strong', null, 'this same realm'), ' publishes. That catches a file changed by accident or served broken. It is ', h('strong', null, 'not'), ' independent proof: a realm that served a changed page could also serve a matching list, and this check runs inside the page it checks.'),
    h('p', null, 'The real check is from outside: note the list’s fingerprint below, then compare it with the one printed in the hearthd release notes for this web client version (', h('a', { href: 'https://github.com/permittivity2/hearth', rel: 'noreferrer' }, 'the hearth repository'), '), and the WebAssembly file’s with the signed SHA256SUMS of the hearth-chat-core release (', h('a', { href: 'https://github.com/permittivity2/hearth-chat-core', rel: 'noreferrer' }, 'its repository'), '). From a terminal: curl -s https://chat.', cfg.realm, '/app/version, then sha256sum each file.'),
    h('div', { class: 'spinner', role: 'status', 'aria-label': 'Computing' }));
  page.appendChild(body);
  (async () => {
    const r = await fetch(new URL('version', APP_BASE), { cache: 'no-store', credentials: 'same-origin' });
    const v = await r.json();
    S.manifest = v;
    const wasm = await call('wasmSha').catch(() => null);
    const rows = [];
    let allOk = true;
    for (const f of v.files || []) {
      let got = null;
      try {
        const res = await fetch(new URL(f.path, APP_BASE), { cache: 'force-cache', credentials: 'same-origin' });
        got = [...new Uint8Array(await crypto.subtle.digest('SHA-256', await res.arrayBuffer()))].map((b) => b.toString(16).padStart(2, '0')).join('');
      } catch { /* not loaded */ }
      if (f.path === 'hearth_chat_wasm_bg.wasm' && wasm) got = wasm;
      const ok = got === f.sha256;
      if (!ok) allOk = false;
      rows.push(h('tr', null, h('td', { class: 'mono' }, f.path), h('td', { class: 'mono hc-hash' }, f.sha256), h('td', null, ok ? h('span', { class: 'pill pill--ok' }, 'matches') : h('span', { class: 'pill pill--error' }, got ? 'DIFFERS' : 'not read'))));
    }
    const listText = (v.files || []).slice().sort((a, b) => (a.path < b.path ? -1 : 1)).map((f) => `${f.sha256}  ${f.path}\n`).join('');
    const listSha = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(listText)))].map((b) => b.toString(16).padStart(2, '0')).join('');
    let core = '';
    try { const c = await fetch(new URL('CORE', APP_BASE), { cache: 'force-cache' }); if (c.ok) core = await c.text(); } catch { /* none */ }
    const commit = (/core_commit (\w+)/.exec(core) || [])[1] || '';
    clear(body);
    append(body,
      h('div', { class: ['banner', allOk ? 'banner--ok' : 'banner--error'] }, allOk ? 'The files this browser loaded match the list this realm serves. That is all this page can prove: compare the list’s fingerprint below with the published one yourself.' : 'A file does not match the realm’s own list: do not trust this page. Reload; if it stays, tell the realm’s administrator.'),
      h('dl', { class: 'kv' },
        h('dt', null, 'Web client version'), h('dd', { class: 'mono' }, cfg.version || v.version || 'unknown'),
        h('dt', null, 'Chat core in this page'), h('dd', { class: 'mono' }, `${S.core || '?'}${commit ? ` (commit ${commit.slice(0, 12)})` : ''}`),
        h('dt', null, 'The list’s sha256 — compare it with the hearthd release notes'), h('dd', { class: 'mono hc-hash' }, h('code', { class: 'hc-hash-full' }, v.manifest_sha256 || '?'), listSha === v.manifest_sha256 ? ' ✓ recomputed here from the list' : ' (could not be recomputed here)'),
        h('dt', null, 'hearthd on the realm'), h('dd', { class: 'mono' }, v.hearthd || '?')),
      h('div', { class: 'table-wrap' }, h('table', { class: 'table table--compact' }, h('thead', null, h('tr', null, h('th', null, 'File'), h('th', null, 'sha256 the realm lists'), h('th', null, 'This browser'))), h('tbody', null, rows))),
      h('p', { class: 'form-hint' }, 'The WebAssembly file’s fingerprint is of the very bytes the chat module was started from. To compare with the core release, look for these sha256 values in its SHA256SUMS.'));
  })().catch((e) => { clear(body); body.appendChild(h('p', { class: 'form-error' }, `The list could not be read: ${e.message}`)); });
  return page;
}

main();
