// Vault model V1a, web half, in headless Firefox through tests/harness/server.mjs (the chat site's strict CSP and Trusted
// Types): first use is one button (no words, no passcode, no lock), a reload opens chat by itself, the non-extractable
// device key is in IndexedDB, and the reset (the server's epoch goes up, or the browser's key is gone: the page wipes its
// local store and the wrapped key and shows "Chat has been reset. Set it up again.", then the same one button again).
// The Vault's pieces (four words, save form, recovery sheet, ten animals) are checked on the preview route.
//   node tests/e2e/setup.mjs [<screenshot directory>]
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { startServer } from '../harness/server.mjs';
import { launch, KEY } from './bidi.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const top = path.resolve(here, '../..');
const shots = path.resolve(process.argv[2] || path.join(os.tmpdir(), 'chat-web-strict-shots'));
fs.mkdirSync(shots, { recursive: true });
const webDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hc-web-'));
execFileSync(path.join(top, 'build.sh'), [webDir]);
let failures = 0;
const check = (ok, what) => { console.log(`${ok ? 'ok' : 'NOT OK'} - ${what}`); if (!ok) failures++; };

const srv = await startServer({ webDir, themeDir: path.resolve(top, '../../share/theme/default') });
const A = `http://127.0.0.1:${srv.port}`;
const b = await launch();
const click = (ctx, sel) => b.ev(ctx, `(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) throw new Error('no ' + ${JSON.stringify(sel)}); e.click(); return true; })()`);
const fill = (ctx, sel, value) => b.ev(ctx, `(() => { const e = document.querySelector(${JSON.stringify(sel)}); e.value = ${JSON.stringify(value)}; e.dispatchEvent(new Event('input', { bubbles: true })); return true; })()`);
const has = (ctx, sel) => b.ev(ctx, `!!document.querySelector(${JSON.stringify(sel)})`);
const txt = (ctx, sel = '#chat-app') => b.ev(ctx, `document.querySelector(${JSON.stringify(sel)})?.innerText || ''`);
const getWords = async (ctx) => (await txt(ctx, '[data-testid=words]')).trim().split(/\s+/);
const setupOnce = async (ctx, what) => { await b.waitFor(ctx, `!!document.querySelector('[data-testid=setup]')`, `the one button (${what})`, 60000); if (await has(ctx, '.banner--warn input[type=checkbox]')) await click(ctx, '.banner--warn input[type=checkbox]');   // the account already has a chat identity on the server: one tick
  await click(ctx, '[data-testid=setup]'); await b.waitFor(ctx, `!!document.querySelector('.hc-layout')`, `chat opens (${what})`, 120000); };
const idbState = (ctx) => b.ev(ctx, `(async () => { const dbs = await indexedDB.databases(); const out = []; for (const d of dbs) { const db = await new Promise((res, rej) => { const r = indexedDB.open(d.name); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); const n = async (s) => new Promise((res) => { const q = db.transaction(s).objectStore(s).count(); q.onsuccess = () => res(q.result); }); out.push({ records: await n('journal'), keys: await n('keys') }); db.close(); } return out; })()`);

try {
  const [first] = await b.tabs();
  const t = await b.newTab();
  await b.close(first);
  await b.viewport(t, 1000, 900);
  await b.nav(t, `${A}/test/login?as=ann@example.com`);

  // ---- first use: one sentence, one button ----------------------------------------------------------------------------
  await b.waitFor(t, `!!document.querySelector('[data-testid=setup]')`, 'the one button', 60000);
  const sc = (await txt(t)).replace(/\s+/g, ' ');
  check(sc.includes('Private chat') && sc.includes('Only the people in a chat can read it. Not even example.com.'), 'the first screen: the title and the one sentence with the realm name');
  check(sc.includes('Set up chat'), 'the button says Set up chat');
  check(!(await has(t, 'input[type=password]')) && !(await has(t, '[data-testid=words]')) && !(await has(t, '.hc-animal')) && !(await has(t, '.hc-more')), 'no words, no passcode field, no animals, no options');
  check(!/four words|passcode|lock/i.test(await txt(t, '.hc-setup')), 'the setup screen says nothing of words or locks');
  check(!/end-to-end|MLS|encrypt/i.test(await txt(t, '.hc-setup')), 'no jargon on the first screen');
  await b.shot(t, path.join(shots, 'setup-1.png'));
  await click(t, '[data-testid=setup]');
  await b.waitFor(t, `!!document.querySelector('.hc-layout')`, 'chat opens after ONE click', 120000);
  check(true, 'one click: chat is open (no second screen, nothing typed)');
  const st = await b.ev(t, `(async () => { const dbs = await indexedDB.databases(); const db = await new Promise((res) => { const r = indexedDB.open(dbs[0].name); r.onsuccess = () => res(r.result); }); const get = (k) => new Promise((res) => { const q = db.transaction('keys').objectStore('keys').get(k); q.onsuccess = () => res(q.result); }); const d = await get('device'); const out = { epoch: await get('epoch'), extractable: d && d.key && d.key.extractable, ct: d && d.ct && d.ct.byteLength, type: d && d.key && d.key.algorithm.name }; db.close(); return out; })()`);
  check(st.epoch === 1, `the epoch the setup belongs to is recorded next to the store (${st.epoch})`);
  check(st.extractable === false && st.type === 'AES-GCM' && st.ct === 48, `the device key is a wrapped 32-byte blob under a non-extractable AES-GCM key (${JSON.stringify(st)})`);
  check(!(await b.ev(t, `JSON.stringify([localStorage, sessionStorage]).length > 200`)), 'nothing sizeable in localStorage or sessionStorage');
  // settings: no lock section, a key section
  await b.ev(t, `(location.hash = '#/settings', true)`);
  await b.waitFor(t, `!!document.querySelector('.hc-page')`, 'settings');
  const set = (await txt(t, '.hc-page')).replace(/\s+/g, ' ');
  check(!/App lock|Lock now|lock setting|four words/i.test(set), 'settings: no lock, no lock setting, no words');
  check(set.includes('Chat on this browser') && set.includes('Nothing is typed to open chat here'), 'settings: the chat key section says nothing is typed');
  await b.waitFor(t, `document.querySelector('.hc-page')?.innerText.includes('This browser is named')`, 'the device name line');
  check((await txt(t, '.hc-page')).includes('Changing the name comes in a later version.'), 'settings: the browser name is shown');
  await b.ev(t, `(location.hash = '', true)`);

  // ---- a reload opens chat by itself ---------------------------------------------------------------------------------
  await b.reload(t);
  await b.waitFor(t, `!!document.querySelector('.hc-layout') || !!document.querySelector('[data-testid=setup]')`, 'after reload', 60000);
  check(await has(t, '.hc-layout'), 'a reload opens chat with nothing typed');
  check(!(await has(t, '.hc-lock')), 'there is no lock screen');

  // ---- the reset: the server's epoch goes up --------------------------------------------------------------------------------
  const before = await idbState(t);
  check(before.some((d) => d.records > 0 && d.keys >= 2), `before the reset: encrypted records and the wrapped device key are stored (${JSON.stringify(before)})`);
  const r = await (await fetch(`${A}/test/reset`)).json();
  check(r.reset_epoch === 2, 'the server resets chat (epoch 2)');
  await b.reload(t);
  await b.waitFor(t, `!!document.querySelector('.hc-reset')`, 'the reset screen', 60000);
  check((await txt(t, '.hc-reset')).includes('Chat has been reset. Set it up again.') && (await txt(t, '.hc-reset')).includes('Set up chat'), 'the reset screen: "Chat has been reset. Set it up again." / "Set up chat"');
  await b.shot(t, path.join(shots, 'setup-reset.png'));
  const after = await idbState(t);
  check(after.every((d) => d.records === 0 && d.keys === 0), `the local store and the wrapped key are gone (${JSON.stringify(after)})`);
  await click(t, '[data-testid=reset-button]');
  await setupOnce(t, 'after the reset');
  check(true, 'set up again after the reset: ONE button, chat opens (setup_epoch 2 accepted)');

  // ---- an old-format or epoch-less store in the browser: the reset screen at once -----------------------------------------------
  await b.ev(t, `(async () => { const dbs = await indexedDB.databases(); const db = await new Promise((res) => { const r = indexedDB.open(dbs[0].name); r.onsuccess = () => res(r.result); }); await new Promise((res) => { const tx = db.transaction('keys', 'readwrite'); tx.objectStore('keys').delete('epoch'); tx.oncomplete = res; }); db.close(); return true; })()`);
  await b.reload(t);
  await b.waitFor(t, `!!document.querySelector('.hc-reset')`, 'the reset screen for a store with no epoch', 60000);
  check(true, 'a store with no recorded epoch is recognised and reset');
  await click(t, '[data-testid=reset-button]');
  await setupOnce(t, 'after the epoch-less store');

  // ---- the browser lost its key (the wrapped key is gone, the records stay) --------------------------------------------------------
  await b.ev(t, `(async () => { const dbs = await indexedDB.databases(); const db = await new Promise((res) => { const r = indexedDB.open(dbs[0].name); r.onsuccess = () => res(r.result); }); await new Promise((res) => { const tx = db.transaction('keys', 'readwrite'); tx.objectStore('keys').delete('device'); tx.oncomplete = res; }); db.close(); return true; })()`);
  await b.reload(t);
  await b.waitFor(t, `!!document.querySelector('.hc-reset')`, 'the reset screen for a lost key', 60000);
  check((await idbState(t)).every((d) => d.records === 0), 'a browser that lost its key: the unreadable store is wiped and chat is set up again');
  await click(t, '[data-testid=reset-button]');
  await setupOnce(t, 'after the lost key');

  // ---- the Vault's pieces, on the preview route: four words, save form, recovery sheet, type them once ---------------------------------
  await b.ev(t, `(location.hash = '#/vault-preview', true)`);
  await b.waitFor(t, `!!document.querySelector('[data-testid=words]')`, 'the four words (preview)', 60000);
  check((await txt(t)).includes('Preview of the Vault enrolment (not in use yet)'), 'preview: says it is not in use and saves nothing');
  const w1 = await getWords(t);
  check(w1.length === 4 && w1.every((x) => /^[a-z]+$/.test(x)), `preview: four words from the core (${w1.length})`);
  const pv = await txt(t); check(['Save to password manager', 'Print recovery sheet', 'I saved them'].every((x) => pv.includes(x)), 'preview: the three buttons');
  await click(t, '.hc-words-row button');
  check((await txt(t, '[data-testid=words]')).includes('••••') && !(await txt(t, '[data-testid=words]')).includes(w1[0]), 'preview: Hide hides the words');
  await click(t, '.hc-words-row button');
  await b.ev(t, `(() => { window.__sub = []; document.addEventListener('submit', (e) => { const f = e.target; if (f.id === 'hc-save-form') window.__sub.push([f.querySelector('input[type=text]').value, f.querySelector('input[type=password]').value]); }, true); return true; })()`);
  await click(t, '[data-testid=save]');
  await b.waitFor(t, `window.__sub.length === 1`, 'the save form submitted');
  const sub = await b.ev(t, `window.__sub[0]`);
  check(sub[0] === 'ann@example.com' && sub[1] === w1.join(' '), 'preview: the password-manager form carried the address and the four words');
  await b.ev(t, `(() => { window.print = () => { const s = document.querySelector('.hc-sheet-print'); window.__sheet = s ? { text: s.innerText, svg: !!s.querySelector('svg path'), display: getComputedStyle(s).display } : null; }; return true; })()`);
  await click(t, '[data-testid=print]');
  await b.waitFor(t, `!!window.__sheet`, 'the sheet rendered');
  const sheet = await b.ev(t, `window.__sheet`);
  check(sheet.text.includes('Hearth chat recovery sheet') && sheet.text.includes(w1.join(' ')) && /Made on .+ for ann@example\.com/.test(sheet.text) && sheet.svg && sheet.display === 'none', 'preview: the recovery sheet (title, words, made-on line, a QR), hidden on screen');
  await b.ev(t, `(window.dispatchEvent(new Event('afterprint')), true)`);
  await click(t, '[data-testid=saved]');
  await b.waitFor(t, `!!document.querySelector('.hc-ceremony[data-step="2"]')`, 'type them once');
  await fill(t, '.hc-ceremony input.form-input', `${w1[0]} ${w1[1]} ${w1[2]} ${w1[0]}`);
  await click(t, '.hc-ceremony button[type=submit]');
  await b.waitFor(t, `document.querySelector('.hc-ceremony .form-error')?.textContent.includes('Those are not the same words. Look again.')`, 'wrong words refused');
  await fill(t, '.hc-ceremony input.form-input', `  ${w1[0].toUpperCase()},${w1[1]}  ${w1[2]}-${w1[3]} `);
  await click(t, '.hc-ceremony button[type=submit]');
  await b.waitFor(t, `!!document.querySelector('[data-testid=vault-preview-done]')`, 'the words typed right');
  check(true, 'preview: wrong words refused, the right ones (capitals, comma, hyphen) accepted');
  const dump = await (await fetch(`${A}/test/dump`)).text();
  check(!dump.includes(w1.join(' ')) && !dump.includes(w1.join('-')), 'the preview\'s words are nowhere in the relay');
  check(!(await b.ev(t, `JSON.stringify([localStorage, sessionStorage]).includes(${JSON.stringify(w1[1])})`)), 'and in neither localStorage nor sessionStorage');
  // the animal grid (ten in order), the same checks the page had when chat used it
  const order1 = await b.ev(t, `[...document.querySelectorAll('.hc-animal')].map((e) => e.dataset.animal).join(',')`);
  await b.reload(t);
  await b.waitFor(t, `!!document.querySelector('.hc-animal')`, 'the grid again', 60000);
  const order2 = await b.ev(t, `[...document.querySelectorAll('.hc-animal')].map((e) => e.dataset.animal).join(',')`);
  check(order1.split(',').length === 24 && order1 !== order2, 'preview: the grid shows the 24 animals, shuffled on each display');
  check(await b.ev(t, `[...document.querySelectorAll('.hc-animal')].every((e) => e.getAttribute('aria-label') && e.querySelector('svg[aria-hidden="true"]') && e.querySelector('.hc-animal__name').textContent.trim())`), 'preview: every tile has an icon, a visible name and an accessible name');
  await b.ev(t, `(document.querySelector('.hc-animal').focus(), true)`);
  const firstAnimal = await b.ev(t, `document.activeElement.dataset.animal`);
  await b.keys(t, [KEY.Enter]);
  check(await b.ev(t, `document.querySelector(${JSON.stringify(`.hc-animal[data-animal="${firstAnimal}"]`)}).classList.contains('is-picked') && document.querySelectorAll('.hc-picks .hc-chip:not(.hc-chip--empty)').length === 1`), 'preview: the keyboard picks an animal (Enter)');
  await b.ev(t, `(window.dispatchEvent(new Event('blur')), true)`);
  check(await b.ev(t, `document.querySelector('.hc-animals').classList.contains('hc-veiled')`), 'preview: the grid hides when the page loses focus');
  await b.ev(t, `(window.dispatchEvent(new Event('focus')), true)`);
  for (const a of ['cat', 'gerbil', 'hamster', 'monkey', 'elephant', 'giraffe', 'penguin', 'badger', 'lion', 'dog'].filter((x) => x !== firstAnimal).slice(0, 9)) await click(t, `.hc-animal[data-animal="${a}"]:not([disabled])`);
  check(await b.ev(t, `[...document.querySelectorAll('.hc-animal')].filter((e) => !e.disabled).length === 0 && document.querySelectorAll('.hc-picks .hc-chip:not(.hc-chip--empty)').length === 10`), 'preview: exactly ten can be picked; the rest of the grid is disabled');
  check(await b.ev(t, `[...document.querySelectorAll('.hc-animal.is-picked')].every((x) => x.getAttribute('aria-label') === 'picked')`), 'preview: picks are masked by default');
  await b.ev(t, `(location.hash = '', true)`);

  const errs = b.console.filter((c) => c.level === 'error' && !/favicon|Content-Security|blocked/i.test(c.text));
  check(errs.length === 0, `no console errors (${errs.map((e) => e.text).join(' | ').slice(0, 200)})`);
} catch (e) {
  console.log(`FAILED: ${e.message}`);
  failures++;
  try { const [x] = await b.tabs(); await b.shot(x, path.join(shots, 'setup-failure.png')); } catch { /* none */ }
} finally {
  await b.quit();
  srv.close?.();
}
console.log(failures ? `${failures} FAILED` : 'all ok');
process.exit(failures ? 1 : 0);
