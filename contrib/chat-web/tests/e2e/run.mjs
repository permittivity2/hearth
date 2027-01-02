// The web client end to end in headless Firefox, through the core's relay stub behind tests/harness/server.mjs (the
// chat site's headers: strict CSP and Trusted Types). Two accounts in the browser (two origins: 127.0.0.1 and
// localhost, so two cookie jars and two IndexedDBs) and a third account as the engine in Node on the same relay:
//   first use with one button (ann, bob: no words, no passcode), a chat request accepted, messages both ways, a reply and a
//   reaction, a group made, named and changed, safety numbers compared and marked, the settings, "Verify this page",
//   a reload and a browser restart (chat opens by itself, nothing typed), a second tab, the long-poll fallback;
//   accessibility checks (names, focus order);
//   the canary in no IndexedDB record, in none of the relay's bytes, the console, a URL or a title;
//   screenshots of every screen at phone and desktop width in the stock (dark) skin and a light one.
//
//   node tests/e2e/run.mjs [<screenshot directory>]       (FIREFOX=... to pick the browser; BASE=... a real realm: see real.mjs)
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { startServer } from '../harness/server.mjs';
import { launch, KEY } from './bidi.mjs';
import * as w from '../../core/hearth_chat_wasm.js';
import { Engine, Api } from '../../src/engine.js';
import { MemIdb } from '../../src/idb.js';
import { ALPHA_NOTICE } from '../../src/alpha.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const top = path.resolve(here, '../..');
const shots = path.resolve(process.argv[2] || path.join(os.tmpdir(), 'chat-web-shots'));
fs.mkdirSync(shots, { recursive: true });
const webDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hc-web-'));
execFileSync(path.join(top, 'build.sh'), [webDir]);
w.initSync({ module: fs.readFileSync(path.join(top, 'core/hearth_chat_wasm_bg.wasm')) });

const CANARY = `HEARTH-PLAINTEXT-CANARY-browser-${Date.now()}`;
let failures = 0;
const results = [];
const check = (ok, what) => { results.push(`${ok ? 'ok' : 'NOT OK'} - ${what}`); console.log(results.at(-1)); if (!ok) failures++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const srv = await startServer({ webDir, themeDir: path.resolve(top, '../../share/theme/default') });
const A = `http://127.0.0.1:${srv.port}`;
const B = `http://localhost:${srv.port}`;
const b = await launch();

// cat: a third account as the engine in Node on the same relay (no browser)
function nodeEngine(address) {
  const fetch = async (url, o) => {
    const h = { authorization: `Bearer ${address}` };
    if (o.headers['x-hearth-device']) h['x-hearth-device'] = o.headers['x-hearth-device'];
    const r = srv.relay.handle(o.method, url.replace(/^\/api/, '/chat'), h, o.body ? JSON.parse(o.body) : {});
    return { ok: r.status < 300, status: r.status, json: async () => r.body };
  };
  return new Engine({ w, api: new Api({ fetch }), idb: new MemIdb(), address, label: 'Node' });
}

// page helpers
const q = (ctx, sel) => b.ev(ctx, `!!document.querySelector(${JSON.stringify(sel)})`);
const click = (ctx, sel) => b.ev(ctx, `(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) throw new Error('no ' + ${JSON.stringify(sel)}); e.click(); return true; })()`);
const clickText = (ctx, sel, text) => b.ev(ctx, `(() => { const e = [...document.querySelectorAll(${JSON.stringify(sel)})].find((x) => x.textContent.trim().includes(${JSON.stringify(text)})); if (!e) throw new Error('no ' + ${JSON.stringify(text)}); e.click(); return true; })()`);
const fill = (ctx, sel, value) => b.ev(ctx, `(() => { const e = document.querySelector(${JSON.stringify(sel)}); e.value = ${JSON.stringify(value)}; e.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
const fillAll = (ctx, sel, value) => b.ev(ctx, `(() => { for (const e of document.querySelectorAll(${JSON.stringify(sel)})) { e.value = ${JSON.stringify(value)}; e.dispatchEvent(new Event('input', { bubbles: true })); } return true; })()`);
const text = (ctx, sel = '#chat-app') => b.ev(ctx, `document.querySelector(${JSON.stringify(sel)})?.innerText || ''`);
const hash = (ctx, hsh) => b.ev(ctx, `(location.hash = ${JSON.stringify(hsh)}, true)`);
// first use: the one button ("Set up chat"), ticking the box first when the account already has a chat identity elsewhere
async function oneClick(ctx, { existBox = false, waitFor = b } = {}) {
  await waitFor.waitFor(ctx, `!!document.querySelector('[data-testid=setup]')`, 'the one button', 60000);
  if (existBox) await click(ctx, '.hc-setup .banner--warn input[type=checkbox]');
  await click(ctx, '[data-testid=setup]');
  await waitFor.waitFor(ctx, `!!document.querySelector('.hc-layout')`, 'chat opens after one click', 120000);
}
const noConfirm = (ctx) => b.ev(ctx, '(window.confirm = () => true, true)');

// automated accessibility checks of what is on screen: every control named, labels for inputs, no positive tabindex,
// unique ids, no unnamed graphics
const A11Y = `(() => {
  const out = [];
  const vis = (e) => !!(e.offsetWidth || e.offsetHeight || e.getClientRects().length) && getComputedStyle(e).visibility !== 'hidden';
  const labelled = (e) => (e.getAttribute('aria-label') || '').trim() || (e.getAttribute('aria-labelledby') || '').split(' ').map((i) => document.getElementById(i)?.textContent || '').join('').trim()
    || (e.id && [...document.querySelectorAll('label')].find((l) => l.htmlFor === e.id)?.textContent.trim()) || e.closest('label')?.textContent.trim() || '';
  for (const e of document.querySelectorAll('#chat-app button, #chat-app a[href], #chat-app summary')) {
    if (!vis(e)) continue;
    if (!(labelled(e) || e.textContent.trim() || e.getAttribute('title'))) out.push('unnamed ' + e.tagName + '.' + e.className);
  }
  for (const e of document.querySelectorAll('#chat-app input, #chat-app select, #chat-app textarea')) {
    if (!vis(e) || e.type === 'hidden') continue;
    if (!labelled(e)) out.push('no label for ' + e.tagName + ' ' + (e.name || e.type));
  }
  for (const e of document.querySelectorAll('[tabindex]')) if (Number(e.getAttribute('tabindex')) > 0) out.push('positive tabindex');
  const ids = [...document.querySelectorAll('[id]')].map((e) => e.id);
  for (const i of new Set(ids)) if (ids.filter((x) => x === i).length > 1) out.push('duplicate id ' + i);
  for (const s of document.querySelectorAll('#chat-app svg')) if (s.getAttribute('aria-hidden') !== 'true' && !(s.getAttribute('role') === 'img' && s.getAttribute('aria-label'))) out.push('unnamed svg');
  if (!document.documentElement.lang) out.push('no lang');
  return out;
})()`;
async function a11y(ctx, where) {
  const probs = await b.ev(ctx, A11Y);
  check(probs.length === 0, `accessibility, ${where}${probs.length ? ': ' + probs.slice(0, 5).join('; ') : ''}`);
}
// Tab walks forward through the page in document order (no focus trap, nothing skipped backwards)
async function tabOrder(ctx, where, n = 25) {
  await b.ev(ctx, '(document.activeElement?.blur(), window.scrollTo(0, 0), true)');
  const seen = [];
  for (let i = 0; i < n; i++) {
    await b.keys(ctx, [KEY.Tab]);
    seen.push(await b.ev(ctx, `(() => { const a = document.activeElement; const all = [...document.querySelectorAll('*')]; return { i: all.indexOf(a), d: a.tagName + (a.dataset?.animal ? ':' + a.dataset.animal : '') + (a.getAttribute('aria-label') ? '[' + a.getAttribute('aria-label') + ']' : '') }; })()`));
  }
  // up to the end of the page (Tab then wraps to the browser and the top again)
  const idx = seen.map((s) => s.i);
  let end = idx.findIndex((v, i) => i > 0 && v <= idx[i - 1]);
  if (end < 0) end = idx.length;
  const seg = seen.slice(0, end);
  const mono = end >= 3 && seg.every((x) => x.d !== 'BODY');
  check(mono, `focus order follows the page, ${where} (${seen.slice(0, 8).map((s) => s.d).join(' > ')} ...)`);
  return seen;
}

async function setSkin(ctx, light) {
  await b.ev(ctx, `(() => { document.cookie = 'hcskin=${light ? 'light' : 'dark'}; path=/; SameSite=Strict'; const l = document.querySelector('link[href^="/_theme/theme.css"]'); return new Promise((r) => { l.onload = () => r(true); l.href = '/_theme/theme.css?skin=${light ? 'light' : 'dark'}&t=' + Date.now(); }); })()`);
}
const VIEWS = [['phone', 390, 844, 2], ['desktop', 1280, 860, 1]];
async function shootAll(ctx, name, prepare = null, { full = false } = {}) {
  for (const light of [false, true]) {
    await setSkin(ctx, light);
    for (const [vname, wd, ht, dpr] of VIEWS) {
      await b.viewport(ctx, wd, ht, dpr);
      if (prepare) await prepare();
      await sleep(250);
      await b.shot(ctx, path.join(shots, `${name}-${vname}-${light ? 'light' : 'dark'}.png`), full);
    }
  }
  await setSkin(ctx, false);
  await b.viewport(ctx, 1280, 860, 1);
}

try {
  // two tabs, one per account (separate origins = separate cookies and storage)
  const [first] = await b.tabs();
  const ta = await b.newTab();
  await b.close(first);
  const tb = await b.newTab();
  await b.viewport(ta, 1280, 860); await b.viewport(tb, 1280, 860);

  // ---- ann: first use, one button ------------------------------------------------------------------------------------
  await b.activate(ta);
  await b.nav(ta, `${A}/test/login?as=ann@example.com`);
  await b.waitFor(ta, `!!document.querySelector('.hc-setup')`, 'the setup screen');
  check(true, 'ann: the setup screen under the strict CSP and Trusted Types');
  const ALPHA_SEEN = `(() => { const n = document.querySelector('.hc-alpha[role=note]'); return !!n && n.innerText.includes(${JSON.stringify(ALPHA_NOTICE)}) && !!n.querySelector('a[href="#/alpha"]'); })()`;
  check(await b.ev(ta, ALPHA_SEEN), 'the alpha notice (role=note, the exact words, the "What does alpha mean?" link) on the setup screen');
  check((await text(ta, '.hc-setup')).includes('Only the people in a chat can read it. Not even example.com.'), 'the setup screen: one sentence with the realm name');
  await a11y(ta, 'setup');
  await tabOrder(ta, 'setup', 6);
  await shootAll(ta, '01-setup', null, { full: true });
  await click(ta, '[data-testid=setup]');
  await b.waitFor(ta, `!!document.querySelector('.hc-layout')`, 'ann in chat', 60000);
  check(true, 'ann: chat set up with one click');
  check(await b.ev(ta, ALPHA_SEEN), 'the alpha notice on the chat screen');
  check(await b.ev(ta, `document.querySelector('.hc-foot').innerText`).then((t) => /end-to-end encrypted.*served by 127\.0\.0\.1.*version chat-web.*sha256 [0-9a-f]{12}/s.test(t)), 'the footer line names the realm, the version and the manifest hash');

  // ---- bob: first use, one button ------------------------------------------------------------------------------------
  await b.activate(tb);
  await b.nav(tb, `${B}/test/login?as=bob@example.com`);
  await b.waitFor(tb, `!!document.querySelector('.hc-setup')`, 'bob setup');
  await oneClick(tb);
  check(true, 'bob: chat set up with one click');

  // ---- cat (Node) ---------------------------------------------------------------------------------------------------
  const cat = nodeEngine('cat@example.com');
  await cat.open();
  await cat.create();

  // ---- ann starts a chat with bob ------------------------------------------------------------------------------------
  await b.activate(ta);
  await hash(ta, '#/new');
  await b.waitFor(ta, `!!document.querySelector('.hc-page input[type=email]')`, 'new chat');
  await fill(ta, '.hc-page input[type=email]', 'nobody@example.com');
  await click(ta, '.hc-page button[type=submit]');
  await b.waitFor(ta, `document.querySelector('.hc-page .form-error')?.textContent.includes('no one there')`, 'the plain failure');
  check(true, 'an unknown address: plain words, nothing more');
  await fill(ta, '.hc-page input[type=email]', 'bob@example.com');
  await click(ta, '.hc-page button[type=submit]');
  await b.waitFor(ta, `!!document.querySelector('.hc-composer')`, 'the thread');
  await fill(ta, '.hc-composer textarea', `hello bob ${CANARY}`);
  await click(ta, '.hc-send');
  await b.waitFor(ta, `[...document.querySelectorAll('.hc-msg.is-mine .hc-meta')].some((m) => !m.textContent.includes('sending'))`, 'sent');

  // ---- bob: the request, accept, read, reply, react ----------------------------------------------------------------
  await b.activate(tb);
  await b.waitFor(tb, `document.querySelector('.hc-tab[href="#/requests"] .badge')?.textContent === '1'`, 'the request badge');
  check(true, 'bob: the chat arrives as a request (live)');
  await hash(tb, '#/requests');
  await b.waitFor(tb, `!!document.querySelector('.hc-conv')`, 'requests list');
  await shootAll(tb, '05-requests');
  await click(tb, '.hc-conv');
  await b.waitFor(tb, `!!document.querySelector('.hc-request')`, 'the request banner');
  check((await text(tb, '.hc-msgs')).includes(CANARY), 'bob reads ann\'s message (the canary reaches the client: the checks below are not vacuous)');
  check(!(await text(tb, '.hc-msgs')).includes('Warning'), 'no warning in a normal conversation (every member on its signed device list)');
  await shootAll(tb, '06-request-thread');
  await clickText(tb, '.hc-request button', 'Accept');
  await b.waitFor(tb, `!document.querySelector('.hc-request') && !!document.querySelector('.hc-composer')`, 'accepted');
  await click(tb, '.hc-msg.is-theirs .hc-act[aria-label=Reply]');
  await fill(tb, '.hc-composer textarea', 'hello ann, nice to see you here');
  await click(tb, '.hc-send');
  await b.waitFor(tb, `[...document.querySelectorAll('.hc-msg.is-mine')].some((m) => m.querySelector('.hc-quote'))`, 'the reply');
  await b.ev(tb, `(document.querySelector('.hc-msg.is-theirs details.hc-react').open = true, true)`);
  await click(tb, '.hc-msg.is-theirs .hc-emoji');
  await b.waitFor(tb, `!!document.querySelector('.hc-msg.is-theirs .hc-reaction')`, 'the reaction');

  await b.activate(ta);
  await b.waitFor(ta, `[...document.querySelectorAll('.hc-msg.is-theirs')].some((m) => m.querySelector('.hc-quote') && m.innerText.includes('nice to see you'))`, 'ann sees the reply with its quote');
  await b.waitFor(ta, `!!document.querySelector('.hc-msg.is-mine .hc-reaction')`, 'ann sees the reaction');
  check(true, 'ann: the reply (quoting her message) and the reaction arrived');
  await a11y(ta, 'thread');
  const gidAB = await b.ev(ta, `location.hash.split('/')[2]`);

  // ---- a group: ann makes it with bob and cat, names it; cat answers ----------------------------------------------------
  await hash(ta, '#/new-group');
  await b.waitFor(ta, `!!document.querySelector('.hc-page textarea')`, 'new group');
  await shootAll(ta, '09-new-group');
  await fill(ta, '.hc-page input.form-input', 'Book club');
  await fill(ta, '.hc-page textarea', 'bob@example.com\ncat@example.com');
  await click(ta, '.hc-page button[type=submit]');
  await b.waitFor(ta, `document.querySelector('.hc-pane__titles h2')?.textContent === 'Book club'`, 'the group thread');
  const gidG = await b.ev(ta, `location.hash.split('/')[2]`);
  await cat.sync();
  await cat.answerRequest(gidG, 'accept');
  await cat.send(gidG, 'Hi all, cat here');
  await b.waitFor(ta, `document.querySelector('.hc-msgs')?.innerText.includes('cat here')`, 'cat\'s message in the group');
  check(true, 'a group of three: made, named, a message from the third member');
  await hash(ta, `#/c/${gidG}/about`);
  await b.waitFor(ta, `!!document.querySelector('.hc-people')`, 'about');
  await noConfirm(ta);
  await b.ev(ta, `[...document.querySelectorAll('.hc-person')].find((li) => li.innerText.includes('cat@example.com')).querySelector('button').click()`);
  await b.waitFor(ta, `!document.querySelector('.hc-people').innerText.includes('cat@example.com')`, 'cat removed');
  await fill(ta, '.hc-page input[type=email]', 'cat@example.com');
  await clickText(ta, '.hc-page button', 'Add');
  await b.waitFor(ta, `document.querySelector('.hc-people').innerText.includes('cat@example.com')`, 'cat added back');
  check(true, 'remove and add a member (commits through the relay)');
  // cat was away for both the removal and the re-add: it syncs now and is back in the conversation
  await cat.sync();
  const catG = cat.conversations().find((c) => c.gid === gidG);
  // core 0.1.2: a Welcome into a conversation the device still holds as active is OFFERED, never silently swapped in
  check(catG?.active === true && !!catG.offer, 'a member removed and added back while away is OFFERED the new copy (core 0.1.2: nothing is replaced until the person chooses)');
  await cat.answerReplacement(gidG, true);
  check(cat.conversations().find((c) => c.gid === gidG)?.offer === null, 'the offered copy is used: the member rejoins');
  await cat.send(gidG, 'cat is back');
  await a11y(ta, 'about');
  await shootAll(ta, '10-about-group', null, { full: true });

  // bob accepts the group, then a member leaves (cat) and a remaining member's client commits it
  await b.activate(tb);
  await b.waitFor(tb, `!!document.querySelector('.hc-conv[href="#/c/${gidG}"]')`, 'the group in bob\'s list');
  check(!(await q(tb, `.hc-tab[href="#/requests"] .badge`)), 'a group from someone bob already chats with is no request');
  await hash(tb, `#/c/${gidG}`);
  await b.waitFor(tb, `!!document.querySelector('.hc-composer')`, 'bob in the group');
  await cat.sync();
  await cat.leave(gidG);
  await b.waitFor(tb, `document.querySelector('.hc-msgs').innerText.includes('cat@example.com left')`, 'the leave committed', 20000);
  check(true, 'a member left: the browser committed the leave');
  await fill(tb, '.hc-composer textarea', 'Lunch on Friday?');
  await click(tb, '.hc-send');
  await hash(tb, '#/');
  await b.waitFor(tb, `document.querySelectorAll('.hc-conv').length === 2`, 'the list');
  await shootAll(tb, '07-list');
  await a11y(tb, 'list');
  await hash(tb, `#/c/${gidAB}`);
  await b.waitFor(tb, `!!document.querySelector('.hc-composer')`, 'thread');
  await shootAll(tb, '08-thread');
  await tabOrder(tb, 'thread', 20);
  await hash(tb, `#/c/${gidG}`);
  await b.waitFor(tb, `document.querySelector('.hc-pane__titles h2')?.textContent === 'Book club'`, 'group thread');
  await shootAll(tb, '08-thread-group');

  // ---- safety numbers -----------------------------------------------------------------------------------------------
  await hash(tb, `#/c/${gidAB}/verify/${encodeURIComponent('ann@example.com')}`);
  await b.waitFor(tb, `!!document.querySelector('.hc-safety') && !!document.querySelector('.hc-qr path')`, 'bob\'s safety number');
  const snB = await b.ev(tb, `[...document.querySelectorAll('.hc-safety span')].map((s) => s.textContent).join(' ')`);
  await b.activate(ta);
  await hash(ta, `#/c/${gidAB}/verify/${encodeURIComponent('bob@example.com')}`);
  await b.waitFor(ta, `!!document.querySelector('.hc-safety')`, 'ann\'s safety number');
  const snA = await b.ev(ta, `[...document.querySelectorAll('.hc-safety span')].map((s) => s.textContent).join(' ')`);
  check(/^(\d{5} ){11}\d{5}$/.test(snA) && snA === snB, 'both see the same 60-digit safety number');
  await a11y(ta, 'verify');
  await shootAll(ta, '11-verify');
  await clickText(ta, '.hc-page button', 'mark as verified');
  await b.waitFor(ta, `document.querySelector('.hc-page .pill--ok')?.textContent === 'Verified'`, 'verified');
  await hash(ta, `#/c/${gidAB}`);
  await b.waitFor(ta, `document.querySelector('.hc-pane__sub')?.innerText.includes('Verified')`, 'the mark in the thread');
  check(true, 'marked verified; the thread says so');

  // ---- settings, verify this page, new chat ----------------------------------------------------------------------------
  await b.activate(tb);
  await hash(tb, '#/settings');
  await b.waitFor(tb, `!!document.querySelector('input[name=hc-who]')`, 'settings');
  await a11y(tb, 'settings');
  await shootAll(tb, '12-settings', null, { full: true });
  await click(tb, 'input[name=hc-who][value=known]');
  await clickText(tb, '.hc-section button', 'Save');
  await b.waitFor(tb, `document.querySelector('.hc-section [role=status]')?.textContent === 'Saved.'`, 'saved');
  const s = srv.relay.handle('GET', '/chat/settings', { authorization: 'Bearer bob@example.com' }, {}).body;
  check(s.who_may_start === 'known', 'the setting reached the relay');
  await click(tb, 'input[name=hc-who][value=anyone]');
  await clickText(tb, '.hc-section button', 'Save');
  await hash(tb, '#/verify-page');
  await b.waitFor(tb, `!!document.querySelector('.hc-page table')`, 'verify page', 30000);
  const vp = await b.ev(tb, `({ rows: document.querySelectorAll('.hc-page tbody tr').length, ok: document.querySelectorAll('.hc-page tbody .pill--ok').length, list: document.querySelector('.kv').innerText.includes('recomputed here') })`);
  check(vp.rows >= 14 && vp.ok === vp.rows && vp.list, `"Verify this page": every file hashed in the browser matches (${vp.ok}/${vp.rows}), the list's hash recomputed`);
  await shootAll(tb, '13-verify-page', null, { full: true });
  await hash(tb, '#/new');
  await b.waitFor(tb, `!!document.querySelector('.hc-page input[type=email]')`, 'new');
  await shootAll(tb, '14-new-chat');

  // ---- reopening: nothing is typed ------------------------------------------------------------------------------------
  await b.reload(tb);
  await b.waitFor(tb, `!!document.querySelector('.hc-layout') || !!document.querySelector('.hc-setup')`, 'after reload');
  check(await q(tb, '.hc-layout') && !(await q(tb, '.hc-lock')), 'bob: a reload opens chat by itself (no lock, nothing typed)');
  await hash(tb, '#/settings');
  await b.waitFor(tb, `!!document.querySelector('.hc-page')`, 'settings');
  check(!/Lock now|App lock|four words/i.test(await text(tb, '.hc-page')) && (await text(tb, '.hc-page')).includes('Nothing is typed to open chat here'), 'settings: no lock, no words; the chat key section');
  await shootAll(tb, '20-settings', null, { full: true });
  // a browser restart: every tab of the origin closed, a new one opened (a new browser session): still no question
  await b.close(tb);
  const tb2 = await b.newTab();
  await b.viewport(tb2, 1280, 860);
  await b.nav(tb2, `${B}/`);
  await b.waitFor(tb2, `!!document.querySelector('.hc-layout') || !!document.querySelector('.hc-setup')`, 'after restart');
  check(await q(tb2, '.hc-layout'), 'after a browser restart chat opens by itself too');
  check(await b.ev(tb2, ALPHA_SEEN), 'the alpha notice on the chat screen after the restart');
  await hash(tb2, `#/c/${gidAB}`);
  await b.waitFor(tb2, `document.querySelector('.hc-msgs')?.innerText.includes(${JSON.stringify(CANARY)})`, 'history after the restart');
  check(true, 'the history came back from the encrypted store');

  // ann: a reload opens by itself
  await b.activate(ta);
  await b.reload(ta);
  await b.waitFor(ta, `!!document.querySelector('.hc-layout')`, 'ann reopened', 60000);
  check(true, 'ann: a reload opens chat by itself');

  // a second tab of the same account and browser
  const ta2 = await b.newTab();
  await b.viewport(ta2, 1280, 860);
  await b.nav(ta2, `${A}/`);
  await b.waitFor(ta2, `document.querySelector('.hc-notice h1')?.textContent.includes('another tab')`, 'second tab');
  check(true, 'a second tab says chat is open in another tab (one tab holds the store)');
  await shootAll(ta2, '18-other-tab');
  await b.close(ta2);

  // the long-poll fallback: no WebSocket
  await fetch(`${A}/test/ws?off=1`);
  await b.activate(ta);
  await b.reload(ta);
  await b.waitFor(ta, `!!document.querySelector('.hc-layout')`, 'ann reopened again', 60000);
  await b.waitFor(ta, `document.querySelector('.hc-live')?.textContent === 'Connected'`, 'polling', 20000);
  await hash(ta, `#/c/${gidAB}`);
  await b.activate(tb2);
  await fill(tb2, '.hc-composer textarea', 'over the long poll');
  await click(tb2, '.hc-send');
  await b.activate(ta);
  await b.waitFor(ta, `document.querySelector('.hc-msgs')?.innerText.includes('over the long poll')`, 'delivered by long poll', 20000);
  check(true, 'without WebSocket the page falls back to the long poll and still gets messages at once');
  await fetch(`${A}/test/ws?off=0`);

  // notifications: the title counts, never says what
  await b.activate(tb2);
  await cat.sync();
  const before2 = await b.ev(ta, 'document.title');
  await b.ev(tb2, `(location.hash = '#/c/${gidAB}', true)`);
  await fill(tb2, '.hc-composer textarea', `secret words ${CANARY}`);
  await click(tb2, '.hc-send');
  await b.waitFor(ta, `/^\\(\\d+\\) /.test(document.title) || document.hidden === false`, 'the title badge', 10000).catch(() => {});
  const titleA = await b.ev(ta, 'document.title');
  check(!titleA.includes('secret') && !titleA.includes(CANARY), `the title carries a count at most ("${before2}" -> "${titleA}")`);

  // ---- the alpha notice: its page, hidden for this session only, back on the next visit ------------------------------
  await b.activate(tb2);
  await click(tb2, '.hc-alpha a[href="#/alpha"]');
  await b.waitFor(tb2, `!!document.querySelector('.hc-alpha-page h1')`, 'the alpha page');
  check((await text(tb2, '.hc-alpha-page')).includes('What may go wrong') && (await text(tb2, '.hc-alpha-page')).includes('ciphertext'), 'the alpha page: what may go wrong, what is already true');
  await a11y(tb2, 'alpha page');
  await shootAll(tb2, '19-alpha-page', null, { full: true });
  await click(tb2, '.hc-alpha-page a.btn');
  await b.waitFor(tb2, `!!document.querySelector('.hc-layout')`, 'back from the alpha page');
  await click(tb2, '.hc-alpha__hide');
  check(!(await q(tb2, '.hc-alpha')), 'the notice can be hidden');
  await b.reload(tb2);
  await b.waitFor(tb2, `!!document.querySelector('.hc-layout') || !!document.querySelector('.hc-lock')`, 'after reload');
  check(!(await q(tb2, '.hc-alpha')), 'hidden for the rest of this browser session (a reload)');
  check(await b.ev(tb2, `Object.keys(localStorage).every((k) => !k.includes('alpha'))`), 'never hidden for good (nothing in localStorage)');
  const tb3 = await b.newTab();
  await b.nav(tb3, `${B}/`);
  await b.waitFor(tb3, `!!document.querySelector('.hc-notice') || !!document.querySelector('.hc-lock') || !!document.querySelector('.hc-layout')`, 'a new visit');
  check(await b.ev(tb3, ALPHA_SEEN), 'back on the next visit (a new tab: a new session)');
  await b.close(tb3);

  // ---- nothing in clear ---------------------------------------------------------------------------------------------------
  const IDB_DUMP = `(async () => {
    const out = [];
    for (const d of await indexedDB.databases()) {
      const db = await new Promise((r, j) => { const o = indexedDB.open(d.name); o.onsuccess = () => r(o.result); o.onerror = () => j(o.error); });
      const tx = db.transaction('journal');
      const all = await new Promise((r) => { const q = tx.objectStore('journal').getAll(); q.onsuccess = () => r(q.result); });
      const keys = await new Promise((r) => { const q = db.transaction('journal').objectStore('journal').getAllKeys(); q.onsuccess = () => r(q.result); });
      out.push({ name: d.name, n: all.length, text: keys.join('') + all.map((v) => atob(v)).join('') });
      db.close();
    }
    return out;
  })()`;
  for (const [ctx, who] of [[ta, 'ann'], [tb2, 'bob']]) {
    const dbs = await b.ev(ctx, IDB_DUMP);
    const all = dbs.map((d) => d.text).join('');
    check(dbs.length === 1 && dbs[0].n > 10, `${who}: one IndexedDB database of ${dbs[0]?.n} encrypted records`);
    check(!all.includes(CANARY) && !all.includes('Book club') && !all.includes('nice to see you') && !all.includes('example.com'), `${who}: nothing in clear in IndexedDB (no canary, no name, no address)`);
    const ls = await b.ev(ctx, `Object.keys(localStorage).join(',') + '|' + Object.values(localStorage).join(',')`);
    check(!ls.includes(CANARY) && !/hello|Book/.test(ls), `${who}: localStorage holds no chat data ("${ls}")`);
    const loc = await b.ev(ctx, 'location.href + document.title');
    check(!loc.includes(CANARY), `${who}: no text in the URL or the title`);
  }
  const dump = await (await fetch(`${A}/test/dump`)).text();
  check(!dump.includes(CANARY) && !dump.includes('Book club') && !dump.includes('nice to see you'), 'the relay\'s bytes hold no canary, no group name, no message');
  check(!srv.state.log.join('\n').includes(CANARY), 'no text in any request path');
  check(!b.console.some((c) => c.text.includes(CANARY)), 'the console never saw the canary');
  const csp = b.console.filter((c) => /Content-Security-Policy|Content Security Policy|TrustedTypes|Trusted Type/i.test(c.text));
  check(csp.length === 0, `no Content-Security-Policy or Trusted Types violation${csp.length ? ': ' + csp[0].text : ''}`);
  // the long-poll test refused WebSockets on purpose: those connection errors are expected
  const errs = b.console.filter((c) => c.level === 'error' && !/establish a connection to the server at ws:.*\/api\/live/.test(c.text));
  check(errs.length === 0, `no error in the console${errs.length ? ': ' + errs.map((e) => e.text).slice(0, 3).join(' | ') : ''}`);

  // ---- bob sets chat up again in a fresh browser profile (hearth-chat-core 0.1.1, format-v1 8.5) --------------------
  // the realm holds the removal back at first: the old device stays registered, a third party's new chat skips it and
  // works; the next open removes it; ann accepts the new safety number and removes bob's old device from their
  // conversation ("Remove old devices"), then adds his new one
  const liveDevs = (a) => srv.relay.handle('GET', '/chat/devices', { authorization: `Bearer ${a}` }, {}).body.devices.filter((d) => !d.revoked_at).map((d) => d.device_id);
  const bobOld = liveDevs('bob@example.com');
  check(bobOld.length === 1, 'bob has one chat device before setting chat up again');
  await fetch(`${A}/test/hold-removals?on=1`);
  const b2 = await launch();
  try {
    const [n0] = await b2.tabs();
    const tn = await b2.newTab();
    await b2.close(n0);
    await b2.viewport(tn, 1280, 860);
    const ev2 = (js) => b2.ev(tn, js);
    const click2 = (sel) => ev2(`(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) throw new Error('no ' + ${JSON.stringify(sel)}); e.click(); return true; })()`);
    const fill2 = (sel, v) => ev2(`(() => { for (const e of document.querySelectorAll(${JSON.stringify(sel)})) { e.value = ${JSON.stringify(v)}; e.dispatchEvent(new Event('input', { bubbles: true })); } return true; })()`);
    await b2.nav(tn, `${B}/test/login?as=bob@example.com`);
    await b2.waitFor(tn, `!!document.querySelector('.hc-setup')`, 'bob\'s setup in a fresh profile');
    await b2.waitFor(tn, `document.querySelector('.hc-setup').innerText.includes('Your other chat devices are removed')`, 'the existing-identity warning', 15000);
    check(true, 'a fresh browser profile of bob: the setup says his other chat devices will be removed');
    await b2.waitFor(tn, `!!document.querySelector('[data-testid=setup]')`, 'the one button', 60000);
    await click2('.hc-setup .banner--warn input[type=checkbox]');   // "I understand: start a new chat identity here"
    await click2('[data-testid=setup]');
    await b2.waitFor(tn, `!!document.querySelector('.hc-layout')`, 'bob set up again', 60000);
    const both = liveDevs('bob@example.com');
    check(both.length === 2 && both.includes(bobOld[0]), 'with the removal held back by the realm, bob\'s old device stays registered');
    // a third party who never met bob starts a chat: the old device is skipped (one line), the chat works
    const dan = nodeEngine('dan@example.com');
    await dan.open();
    await dan.create();
    const gidD = await dan.newConversation(['bob@example.com']);
    check(dan.thread(gidD).messages.some((m) => m.kind === 'system' && m.text === 'bob@example.com has an old device that was left out.'), 'the third party is told: "bob@example.com has an old device that was left out."');
    await dan.send(gidD, 'hello new bob');
    await b2.waitFor(tn, `document.querySelector('.hc-tab[href="#/requests"] .badge')?.textContent === '1'`, 'dan\'s request at bob\'s new browser', 20000);
    await b2.ev(tn, `(location.hash = '#/c/${gidD}', true)`);
    await b2.waitFor(tn, `document.querySelector('.hc-msgs')?.innerText.includes('hello new bob')`, 'dan\'s message', 20000);
    check(true, 'the third party\'s chat reaches bob\'s new browser');
    // the realm lets removals through again: the next open finishes the job
    await fetch(`${A}/test/hold-removals?on=0`);
    await b2.reload(tn);
    await b2.waitFor(tn, `!!document.querySelector('.hc-layout')`, 'bob\'s new browser reopened by itself', 60000);
    const one = liveDevs('bob@example.com');
    check(one.length === 1 && !one.includes(bobOld[0]), 'at the next open the old device is removed from the account');
    // bob's old browser is told it is no longer a chat device
    await b.activate(tb2);
    await b.waitFor(tb2, `document.querySelector('.hc-notice h1')?.textContent.includes('no longer a chat device')`, 'the old browser told', 40000);
    check(true, 'bob\'s old browser says it is no longer a chat device');
    // bob's new browser starts a chat with ann: ann's page learns his new identity
    await b2.ev(tn, `(location.hash = '#/new', true)`);
    await b2.waitFor(tn, `!!document.querySelector('.hc-page input[type=email]')`, 'new chat at bob\'s new browser');
    await fill2('.hc-page input[type=email]', 'ann@example.com');
    await click2('.hc-page button[type=submit]');
    await b2.waitFor(tn, `!!document.querySelector('.hc-composer')`, 'bob\'s new thread with ann', 30000);
    await b.activate(ta);
    await hash(ta, `#/c/${gidAB}/verify/${encodeURIComponent('bob@example.com')}`);
    await b.waitFor(ta, `[...document.querySelectorAll('.hc-page button')].some((x) => x.textContent.includes('Accept the new safety number'))`, 'ann sees bob\'s changed safety number', 30000);
    await clickText(ta, '.hc-page button', 'Accept the new safety number');
    await b.waitFor(ta, `![...document.querySelectorAll('.hc-page button')].some((x) => x.textContent.includes('Accept the new safety number'))`, 'accepted', 20000);
    check(true, 'ann accepts bob\'s new safety number');
    await hash(ta, `#/c/${gidAB}`);
    await b.waitFor(ta, `document.querySelector('.hc-stale')?.innerText.includes('bob@example.com has an old device')`, 'the old-devices banner', 20000);
    check(true, 'ann\'s thread with bob says he has an old device in it, with "Remove old devices"');
    await shootAll(ta, '22-old-devices');
    await hash(ta, `#/c/${gidAB}/about`);
    await b.waitFor(ta, `!!document.querySelector('.hc-people')`, 'about');
    check(!(await text(ta, '.hc-people')).includes('bob@example.com') && (await text(ta, '.hc-page')).includes('Old devices'), 'the member list shows bob\'s current devices only (none here yet); "Old devices" apart');
    await a11y(ta, 'about with old devices');
    await clickText(ta, '.hc-stale button', 'Remove old devices');
    await b.waitFor(ta, `!document.querySelector('.hc-stale')`, 'the old devices removed', 30000);
    await fill(ta, '.hc-page input[type=email]', 'bob@example.com');
    await clickText(ta, '.hc-page button', 'Add');
    await b.waitFor(ta, `document.querySelector('.hc-people')?.innerText.includes('bob@example.com')`, 'bob\'s new device added', 30000);
    check(true, '"Remove old devices" commits the removal; adding bob again brings his new device in');
    await hash(ta, `#/c/${gidAB}`);
    await b.waitFor(ta, `document.querySelector('.hc-msgs')?.innerText.includes('You removed old devices of bob@example.com')`, 'the system line', 10000);
    await fill(ta, '.hc-composer textarea', 'welcome back bob');
    await click(ta, '.hc-send');
    await b2.ev(tn, `(location.hash = '#/c/${gidAB}', true)`);
    await b2.waitFor(tn, `document.querySelector('.hc-msgs')?.innerText.includes('welcome back bob')`, 'ann\'s message at bob\'s new browser', 30000);
    check(true, 'bob\'s new browser reads the old conversation from now on');
    // a person with no current device: refused in plain words
    const gus = nodeEngine('gus@example.com');
    await gus.open();
    await gus.create();
    const g1 = liveDevs('gus@example.com')[0];
    srv.relay.handle('DELETE', `/chat/devices/${g1}`, { authorization: 'Bearer gus@example.com' }, {});
    const gx = srv.relay.handle('POST', '/chat/devices', { authorization: 'Bearer gus@example.com' }, { label: 'x', kind: 'web', setup_epoch: srv.relay.epoch() }).body.device_id;
    srv.relay.handle('POST', '/chat/keypackages', { authorization: 'Bearer gus@example.com', 'x-hearth-device': gx }, JSON.parse(new w.ChatClient('gus@example.com', gx).key_packages_body(2)));
    await hash(ta, '#/new');
    await b.waitFor(ta, `!!document.querySelector('.hc-page input[type=email]')`, 'new chat');
    await fill(ta, '.hc-page input[type=email]', 'gus@example.com');
    await click(ta, '.hc-page button[type=submit]');
    await b.waitFor(ta, `document.querySelector('.hc-page .form-error')?.textContent === 'gus@example.com has not set chat up again on any current device.'`, 'the plain refusal', 20000);
    check(true, 'a person with no current device: "gus@example.com has not set chat up again on any current device."');
  } finally {
    await b2.quit();
  }
  await b.close(tb2).catch(() => {});
} catch (e) {
  check(false, `the run stopped: ${e.message}`); console.log(e.stack);
  try { for (const x of await b.tabs()) console.log('TAB:', (await b.ev(x, 'document.querySelector("#chat-app")?.innerText.slice(0, 3500) || ""'))); } catch { /* none */ }
  console.log(JSON.stringify(b.console.slice(-10), null, 1));
} finally {
  await b.quit();
  await srv.close();
  fs.rmSync(webDir, { recursive: true, force: true });
}
fs.writeFileSync(path.join(shots, 'e2e-results.txt'), results.join('\n') + `\n# ${failures ? failures + ' failure(s)' : 'all ok'}\n`);
console.log(failures ? `# ${failures} failure(s)` : '# all ok');
process.exit(failures ? 1 : 0);
