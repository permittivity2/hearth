// Chat release 1, web half, in headless Firefox through tests/harness/server.mjs (the chat site's strict CSP and Trusted Types):
// the strict setup (four words from the core, Show/Hide, the save form, the recovery sheet, type them once, chat is ready),
// the unlock with the words typed in another case, the ten-animal alternative behind More options, and the reset (the server's
// epoch goes up: the page wipes its local store and the device key and shows "Chat has been reset. Set it up again.", then the
// same strict setup again).   node tests/e2e/strict.mjs [<screenshot directory>]
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { startServer } from '../harness/server.mjs';
import { launch } from './bidi.mjs';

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
const idbState = (ctx) => b.ev(ctx, `(async () => { const dbs = await indexedDB.databases(); const out = []; for (const d of dbs) { const db = await new Promise((res, rej) => { const r = indexedDB.open(d.name); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }); const n = async (s) => new Promise((res) => { const q = db.transaction(s).objectStore(s).count(); q.onsuccess = () => res(q.result); }); out.push({ records: await n('journal'), keys: await n('keys') }); db.close(); } return out; })()`);

try {
  const [first] = await b.tabs();
  const t = await b.newTab();
  await b.close(first);
  await b.viewport(t, 1000, 900);
  await b.nav(t, `${A}/test/login?as=ann@example.com`);

  // ---- first setup: screen 1 ----------------------------------------------------------------------------------------
  await b.waitFor(t, `!!document.querySelector('[data-testid=words]')`, 'the four words', 60000);
  const w1 = await getWords(t);
  check(w1.length === 4 && w1.every((x) => /^[a-z]+$/.test(x)), `screen 1 shows four words (${w1.length})`);
  const sc1 = await txt(t);
  check(sc1.includes('Your chat key') && sc1.includes('These four words are the only key to your chats. Hearth cannot reset them.'), 'the copy deck text: title and body');
  check(['Save to password manager', 'Print recovery sheet', 'I saved them'].every((x) => sc1.includes(x)), 'the three buttons');
  check(!/end-to-end|MLS|encrypt/i.test((await txt(t, '.hc-ceremony')).replace(/\s+/g, ' ')), 'no jargon on the first screen');
  check(!(await has(t, '.hc-kind')) && !(await has(t, 'input[value=pin]')), 'no PIN, no kind chooser');
  await b.shot(t, path.join(shots, 'strict-1-words.png'));
  // Show / Hide
  await click(t, '.hc-words-row button');
  check((await txt(t, '[data-testid=words]')).includes('••••') && !(await txt(t, '[data-testid=words]')).includes(w1[0]), 'Hide hides the words');
  await click(t, '.hc-words-row button');
  check((await getWords(t)).join(' ') === w1.join(' '), 'Show shows the same words again');
  // Save to password manager: a real form with the address and the four words, submitted without leaving the page
  await b.ev(t, `(() => { window.__sub = []; document.addEventListener('submit', (e) => { const f = e.target; if (f.id === 'hc-save-form') window.__sub.push([f.querySelector('input[type=text]').value, f.querySelector('input[type=password]').value]); }, true); return true; })()`);
  await click(t, '[data-testid=save]');
  await b.waitFor(t, `window.__sub.length === 1`, 'the save form submitted');
  const sub = await b.ev(t, `window.__sub[0]`);
  check(sub[0] === 'ann@example.com' && sub[1] === w1.join(' '), 'the password-manager form carried the address and the four words');
  check((await txt(t)).includes('Your browser may now offer to save them'), 'and says the browser may offer (or print the sheet)');
  check(await b.ev(t, `location.hash === '' || location.hash === '#'`), 'the page did not navigate');
  // Print recovery sheet (window.print stubbed to read what would be printed)
  await b.ev(t, `(() => { window.print = () => { const s = document.querySelector('.hc-sheet-print'); window.__sheet = s ? { text: s.innerText, svg: !!s.querySelector('svg path'), display: getComputedStyle(s).display } : null; }; return true; })()`);
  await click(t, '[data-testid=print]');
  await b.waitFor(t, `!!window.__sheet`, 'the sheet rendered');
  const sheet = await b.ev(t, `window.__sheet`);
  check(sheet.text.includes('Hearth chat recovery sheet') && sheet.text.includes(w1.join(' ')) && /Made on .+ for ann@example\.com/.test(sheet.text)
    && sheet.text.includes('Keep it somewhere safe. Anyone with this sheet and your Hearth password can read your chats.') && sheet.svg, 'the sheet: title, the four words, made-on line, the warning, a QR');
  check(sheet.display === 'none', 'on screen the sheet is not shown (the print style sheet shows it)');
  await b.ev(t, `(window.dispatchEvent(new Event('afterprint')), true)`);
  check(!(await has(t, '.hc-sheet-print')), 'removed again after printing');
  // More options
  await click(t, '.hc-more summary');
  check(await b.ev(t, `[...document.querySelectorAll('.hc-more input[name=hc-window]')].length === 3 && !!document.querySelector('.hc-more select[name=hc-wipe]')`), 'More options: the lock timing and the wipe, unchanged');
  await fill(t, '.hc-more input.form-input', 'Test Firefox');
  await click(t, '.hc-more input[name=hc-window][value=daily]');

  // ---- screen 2: type them once -------------------------------------------------------------------------------------
  await click(t, '[data-testid=saved]');
  await b.waitFor(t, `!!document.querySelector('.hc-ceremony[data-step="2"]')`, 'screen 2');
  check((await txt(t)).includes('Type them once') && (await txt(t)).includes('To make sure you have them.'), 'screen 2: the copy deck text');
  await fill(t, '.hc-ceremony input.form-input', `${w1[0]} ${w1[1]} ${w1[2]} ${w1[0]}`);
  await click(t, '.hc-ceremony button[type=submit]');
  await b.waitFor(t, `document.querySelector('.hc-ceremony .form-error')?.textContent.includes('Those are not the same words. Look again.')`, 'wrong words refused');
  check(true, 'other words are refused: "Those are not the same words. Look again."');
  await fill(t, '.hc-ceremony input.form-input', `  ${w1[0].toUpperCase()},${w1[1]}  ${w1[2]}-${w1[3]} `);
  await click(t, '.hc-ceremony button[type=submit]');
  await b.waitFor(t, `document.querySelector('.hc-ready')`, 'chat is ready', 120000);
  check((await txt(t)).includes('Chat is ready'), 'screen 3: Chat is ready (typed in capitals, with a comma and a hyphen: the core normalises)');
  await b.shot(t, path.join(shots, 'strict-3-ready.png'));
  await click(t, '[data-testid=open]');
  await b.waitFor(t, `!!document.querySelector('.hc-layout')`, 'the chat');
  check(true, 'chat opens');
  const epoch = await b.ev(t, `(async () => { const dbs = await indexedDB.databases(); const db = await new Promise((res) => { const r = indexedDB.open(dbs[0].name); r.onsuccess = () => res(r.result); }); const v = await new Promise((res) => { const q = db.transaction('keys').objectStore('keys').get('epoch'); q.onsuccess = () => res(q.result); }); db.close(); return v; })()`);
  check(epoch === 1, `the epoch the setup belongs to is recorded next to the store (${epoch})`);
  check(!(await b.ev(t, `JSON.stringify([localStorage, sessionStorage]).includes(${JSON.stringify(w1[1])})`)), 'the words are in neither localStorage nor sessionStorage');
  const dump = await (await fetch(`${A}/test/dump`)).text();
  check(!dump.includes(w1.join(' ')) && !dump.includes(w1.join('-')), 'the words are nowhere in the relay');

  // ---- the lock: a reload asks for the words (daily window: the same session reopens without them) ------------------------
  await b.reload(t);
  await b.waitFor(t, `!!document.querySelector('.hc-layout') || !!document.querySelector('.hc-lock')`, 'after reload');
  check(await has(t, '.hc-layout'), 'daily window: a reload in the same browser session opens without the words (the session secret kept in sessionStorage)');
  await click(t, 'a[href="#/settings"]').catch(() => b.ev(t, `(location.hash = '#/settings', true)`));
  await b.ev(t, `(location.hash = '#/settings', true)`);
  await b.waitFor(t, `[...document.querySelectorAll('.hc-section button')].some((x) => x.textContent.includes('Lock now'))`, 'settings');
  await b.ev(t, `([...document.querySelectorAll('.hc-section button')].find((x) => x.textContent.includes('Lock now')).click(), true)`);
  await b.waitFor(t, `!!document.querySelector('.hc-lock')`, 'locked');
  check((await txt(t)).includes('Chat is locked') && (await has(t, '.hc-lock input[autocomplete=username]')), 'the lock screen asks for the words (with a hidden username so a password manager can fill them)');
  await fill(t, '.hc-lock input[type=password]', 'not the words at all');
  await click(t, '.hc-lock button[type=submit]');
  await b.waitFor(t, `!!document.querySelector('.hc-lock .form-error')?.textContent`, 'refused');
  check(true, 'words that are not on the list are refused before the core is asked');
  await fill(t, '.hc-lock input[type=password]', `${w1[3]} ${w1[2]} ${w1[1]} ${w1[0]}`);
  await click(t, '.hc-lock button[type=submit]');
  await b.waitFor(t, `document.querySelector('.hc-lock .form-error')?.textContent.includes('not your words')`, 'wrong order refused');
  check((await txt(t, '.hc-wait')).includes('1 wrong try'), 'the wrong try is counted');
  await fill(t, '.hc-lock input[type=password]', w1.map((x, i) => (i % 2 ? x.toUpperCase() : x)).join('   '));
  await click(t, '.hc-lock button[type=submit]');
  await b.waitFor(t, `!!document.querySelector('.hc-layout')`, 'unlocked', 60000);
  check(true, 'the right words, any case and spacing, open it');

  // ---- the reset ------------------------------------------------------------------------------------------------------------
  const before = await idbState(t);
  check(before.some((d) => d.records > 0 && d.keys >= 2), `before the reset: encrypted records and the device key are stored (${JSON.stringify(before)})`);
  const r = await (await fetch(`${A}/test/reset`)).json();
  check(r.reset_epoch === 2, 'the server resets chat (epoch 2)');
  await b.reload(t);
  await b.waitFor(t, `!!document.querySelector('.hc-reset')`, 'the reset screen', 60000);
  check((await txt(t, '.hc-reset')).includes('Chat has been reset. Set it up again.') && (await txt(t, '.hc-reset')).includes('Set up chat'), 'the reset screen: "Chat has been reset. Set it up again." / "Set up chat"');
  await b.shot(t, path.join(shots, 'strict-reset.png'));
  const after = await idbState(t);
  check(after.every((d) => d.records === 0 && d.keys === 0), `the local store and the device key are gone (${JSON.stringify(after)})`);
  await click(t, '[data-testid=reset-button]');
  await b.waitFor(t, `!!document.querySelector('[data-testid=words]')`, 'the strict setup again', 60000);
  const w2 = await getWords(t);
  check(w2.length === 4 && w2.join(' ') !== w1.join(' '), 'the strict setup again: four new words');
  await click(t, '[data-testid=saved]');
  await fill(t, '.hc-ceremony input.form-input', w2.join(' '));
  await click(t, '.hc-ceremony button[type=submit]');
  await b.waitFor(t, `document.querySelector('.hc-ready')`, 'ready again', 120000);
  await click(t, '[data-testid=open]');
  await b.waitFor(t, `!!document.querySelector('.hc-layout')`, 'the chat again');
  check(true, 'set up again after the reset: chat opens (setup_epoch 2 accepted)');

  // ---- an alpha store in the browser: no epoch recorded -> reset screen at once --------------------------------------------
  await b.ev(t, `(async () => { const dbs = await indexedDB.databases(); const db = await new Promise((res) => { const r = indexedDB.open(dbs[0].name); r.onsuccess = () => res(r.result); }); await new Promise((res) => { const tx = db.transaction('keys', 'readwrite'); tx.objectStore('keys').delete('epoch'); tx.oncomplete = res; }); db.close(); return true; })()`);
  await b.reload(t);
  await b.waitFor(t, `!!document.querySelector('.hc-reset')`, 'the reset screen for an alpha store', 60000);
  check(true, 'a store with no recorded epoch (made by the alpha build) is recognised and reset');

  // ---- the ten-animal alternative behind More options --------------------------------------------------------------------------
  await click(t, '[data-testid=reset-button]');
  await b.waitFor(t, `!!document.querySelector('[data-testid=words]')`, 'setup');
  await click(t, '.hc-more summary');
  await click(t, '[data-testid=mode]');
  await b.waitFor(t, `!!document.querySelector('.hc-animal')`, 'the animal grid');
  const ANI = ['dog', 'cat', 'gerbil', 'hamster', 'monkey', 'elephant', 'giraffe', 'penguin', 'badger', 'lion'];
  for (const a of ANI.slice(0, 9)) await click(t, `.hc-animal[data-animal="${a}"]:not([disabled])`);
  await click(t, '.hc-setup button.btn:not([type=submit]):not(.btn-sm)');
  await b.waitFor(t, `document.querySelector('.form-error')?.textContent.includes('exactly 10')`, 'nine refused');
  check(true, 'nine animals are refused: exactly ten');
  await click(t, `.hc-animal[data-animal="lion"]:not([disabled])`);
  check(await b.ev(t, `[...document.querySelectorAll('.hc-animal')].filter((e) => !e.disabled).length === 0`), 'at most ten can be picked');
  await b.shot(t, path.join(shots, 'strict-animals.png'));

  const errs = b.console.filter((c) => c.level === 'error' && !/favicon|Content-Security|blocked/i.test(c.text));
  check(errs.length === 0, `no console errors (${errs.map((e) => e.text).join(' | ').slice(0, 200)})`);
} catch (e) {
  console.log(`FAILED: ${e.message}`);
  failures++;
  try { const [x] = await b.tabs(); await b.shot(x, path.join(shots, 'strict-failure.png')); } catch { /* none */ }
} finally {
  await b.quit();
  srv.close?.();
}
console.log(failures ? `${failures} FAILED` : 'all ok');
process.exit(failures ? 1 : 0);
