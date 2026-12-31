// The web client against a real realm's chat site (a sandbox with features.chat.preview on and these files in
// /usr/share/hearth/chat-web): two accounts, each in its own headless Firefox (one cookie jar each), signing in
// through the realm's login page, then first use (animals / PIN), a chat request accepted, messages both ways over
// the real relay and its WebSocket, a reply, a reaction, a named group, safety numbers, "Verify this page" against
// the daemon's own manifest, the lock (reload in the window, Lock now, wrong and right passcodes, every-open), and
// nothing in clear in either browser's IndexedDB. The server-side greps for the canary (the chat schema, journals,
// nginx logs) are the caller's: the canary is written to <secrets>/canary.
//
//   REALM=example.com REALM_IP=10.20.3.52 SECRETS=<dir with pw-ann, pw-bob (0600)> node tests/e2e/real.mjs [<shots>]
// Accounts: chat-web-ann@<realm>, chat-web-bob@<realm>, chat-web-cat@<realm> (pw-cat). Passwords are read from the files and typed into the login
// page; never printed.
import fs from 'node:fs';
import path from 'node:path';
import { launch } from './bidi.mjs';
import { ALPHA_NOTICE } from '../../src/alpha.js';

const REALM = process.env.REALM || 'example.com';
const IP = process.env.REALM_IP;
const SECRETS = process.env.SECRETS;
const shots = path.resolve(process.argv[2] || '/tmp/chat-web-real-shots');
fs.mkdirSync(shots, { recursive: true });
const CHAT = `https://chat.${REALM}/`;
const CANARY = `HEARTH-PLAINTEXT-CANARY-real-${Date.now()}`;
fs.writeFileSync(path.join(SECRETS, 'canary'), CANARY);
const ANN = ['owl', 'frog', 'lion', 'ant', 'cat', 'penguin', 'turkey', 'octopus', 'giraffe'];
const BOB_PIN = '50826174';
const CAT_PIN = '73920461';
let failures = 0;
const results = [];
const check = (ok, what) => { results.push(`${ok ? 'ok' : 'NOT OK'} - ${what}`); console.log(results.at(-1)); if (!ok) failures++; };

// every name of the realm resolves to the sandbox (the Firefox pref network.dns.forceResolve)
async function browser() {
  const b = await launch({ prefs: { 'network.dns.forceResolve': IP } });
  const [first] = await b.tabs();
  const t = await b.newTab();
  await b.close(first);
  await b.viewport(t, 1280, 860);
  return [b, t];
}
const H = (b) => ({
  click: (ctx, sel) => b.ev(ctx, `(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) throw new Error('no ' + ${JSON.stringify(sel)}); e.click(); return true; })()`),
  clickText: (ctx, sel, text) => b.ev(ctx, `(() => { const e = [...document.querySelectorAll(${JSON.stringify(sel)})].find((x) => x.textContent.includes(${JSON.stringify(text)})); if (!e) throw new Error('no ' + ${JSON.stringify(text)}); e.click(); return true; })()`),
  fill: (ctx, sel, v) => b.ev(ctx, `(() => { for (const e of document.querySelectorAll(${JSON.stringify(sel)})) { e.value = ${JSON.stringify(v)}; e.dispatchEvent(new Event('input', { bubbles: true })); } return true; })()`),
  text: (ctx, sel) => b.ev(ctx, `document.querySelector(${JSON.stringify(sel)})?.innerText || ''`),
  hash: (ctx, h) => b.ev(ctx, `(location.hash = ${JSON.stringify(h)}, true)`),
  pick: async (ctx, list) => { for (const a of list) await b.ev(ctx, `document.querySelector('.hc-animal[data-animal="${a}"]:not([disabled])').click()`); },
});
async function signIn(b, ctx, who) {
  await b.nav(ctx, CHAT);
  await b.waitFor(ctx, `location.host === 'login.${REALM}' && !!document.querySelector('#password')`, 'the login page');
  const pw = fs.readFileSync(path.join(SECRETS, `pw-${who}`), 'utf8').trim();
  await b.ev(ctx, `(() => { document.querySelector('#email').value = ${JSON.stringify(`chat-web-${who}@${REALM}`)}; document.querySelector('#password').value = ${JSON.stringify(pw)}; document.querySelector('form').submit(); return true; })()`);
  await b.waitFor(ctx, `location.host === 'chat.${REALM}' && !!document.querySelector('.hc-setup, .hc-lock, .hc-layout')`, `${who} on the chat page`, 60000);
}

const [ba, ta] = await browser();
const [bb, tb] = await browser();
const a = H(ba), bh = H(bb);
let bc = null, tc = null;
try {
  await signIn(ba, ta, 'ann');
  check(true, 'ann signed in through the realm\'s login and came back to chat.' + REALM);
  check(await ba.ev(ta, `!!document.querySelector('.hc-alpha[role=note]') && document.querySelector('.hc-alpha').innerText.includes(${JSON.stringify(ALPHA_NOTICE)})`), 'the alpha notice on the real page');
  check(await ba.ev(ta, `!!document.querySelector('.topbar .launcher') && !!document.querySelector('link[href="/_theme/theme.css"]')`), 'the realm\'s own header (launcher, account menu) and skin');
  await a.pick(ta, ANN);
  await a.clickText(ta, 'button', 'Next: confirm them');
  await a.pick(ta, ANN);
  await a.click(ta, '.hc-warn input[type=checkbox]');
  await ba.shot(ta, path.join(shots, 'real-01-setup-desktop-dark.png'), true);
  await a.click(ta, '.hc-setup button[type=submit]');
  await ba.waitFor(ta, `!!document.querySelector('.hc-layout')`, 'ann ready', 90000);
  check(true, 'ann: set up with the animal grid against the real relay (device, identity, key packages)');
  const mode = await ba.waitFor(ta, `['Live', 'Connected'].includes(document.querySelector('.hc-live')?.textContent) && document.querySelector('.hc-live').textContent`, 'a live connection', 60000);
  check(mode === 'Live', `ann: live over the WebSocket through nginx (wss://chat.${REALM}/api/live)${mode === 'Live' ? '' : ': NO, the page fell back to the long poll (/api/wait)'}`);

  await signIn(bb, tb, 'bob');
  await bh.click(tb, '.hc-kind input[value=pin]');
  await bh.fill(tb, '.hc-entry input[type=password]', BOB_PIN);
  await bh.click(tb, 'input[name=hc-window][value=daily]');
  await bh.click(tb, '.hc-warn input[type=checkbox]');
  await bh.click(tb, '.hc-setup button[type=submit]');
  await bb.waitFor(tb, `!!document.querySelector('.hc-layout')`, 'bob ready', 90000);
  check(true, 'bob: set up with a PIN');

  await a.hash(ta, '#/new');
  await ba.waitFor(ta, `!!document.querySelector('.hc-page input[type=email]')`, 'new chat');
  await a.fill(ta, '.hc-page input[type=email]', `nobody-${Date.now()}@${REALM}`);
  await a.click(ta, '.hc-page button[type=submit]');
  await ba.waitFor(ta, `document.querySelector('.hc-page .form-error')?.textContent.includes('no one there')`, 'refused');
  check(true, 'an unknown address: the plain words');
  await a.fill(ta, '.hc-page input[type=email]', `chat-web-bob@${REALM}`);
  await a.click(ta, '.hc-page button[type=submit]');
  await ba.waitFor(ta, `!!document.querySelector('.hc-composer')`, 'the thread', 30000);
  await a.fill(ta, '.hc-composer textarea', `hello bob ${CANARY}`);
  await a.click(ta, '.hc-send');
  await ba.waitFor(ta, `[...document.querySelectorAll('.hc-msg.is-mine .hc-meta')].some((m) => !m.textContent.includes('sending') && !m.textContent.includes('not sent'))`, 'sent', 30000);

  await bb.waitFor(tb, `!!document.querySelector('.hc-tab[href="#/requests"] .badge')`, 'bob\'s request', 30000);
  check(true, 'bob: the request arrived live');
  await bh.hash(tb, '#/requests');
  await bb.waitFor(tb, `!!document.querySelector('.hc-conv')`, 'requests');
  await bh.click(tb, '.hc-conv');
  await bb.waitFor(tb, `!!document.querySelector('.hc-request')`, 'request banner');
  check((await bh.text(tb, '.hc-msgs')).includes(CANARY), 'bob reads ann\'s message (decrypted in bob\'s browser only)');
  await bh.clickText(tb, '.hc-request button', 'Accept');
  await bb.waitFor(tb, `!!document.querySelector('.hc-composer') && !document.querySelector('.hc-request')`, 'accepted', 30000);
  check(true, 'accepted (the realm\'s request record answered too)');
  await bh.click(tb, '.hc-msg.is-theirs .hc-act[aria-label=Reply]');
  await bh.fill(tb, '.hc-composer textarea', 'hello ann, over the real relay');
  await bh.click(tb, '.hc-send');
  await bb.ev(tb, `(document.querySelector('.hc-msg.is-theirs details.hc-react').open = true, true)`);
  await bh.click(tb, '.hc-msg.is-theirs .hc-emoji');
  await ba.waitFor(ta, `[...document.querySelectorAll('.hc-msg.is-theirs')].some((m) => m.querySelector('.hc-quote') && m.innerText.includes('over the real relay')) && !!document.querySelector('.hc-msg.is-mine .hc-reaction')`, 'the reply and reaction at ann', 30000);
  check(true, 'ann: the reply (with its quote) and the reaction arrived live');
  await ba.shot(ta, path.join(shots, 'real-02-thread-desktop-dark.png'));
  await bb.viewport(tb, 390, 844, 2);
  await bb.shot(tb, path.join(shots, 'real-03-thread-phone-dark.png'));
  await bb.viewport(tb, 1280, 860, 1);
  const gid = await ba.ev(ta, `location.hash.split('/')[2]`);

  // a named group (two people, a name: the name travels inside MLS)
  await a.hash(ta, '#/new-group');
  await ba.waitFor(ta, `!!document.querySelector('.hc-page textarea')`, 'new group');
  await a.fill(ta, '.hc-page input.form-input', 'Real relay club');
  await a.fill(ta, '.hc-page textarea', `chat-web-bob@${REALM}`);
  await a.click(ta, '.hc-page button[type=submit]');
  await ba.waitFor(ta, `document.querySelector('.hc-pane__titles h2')?.textContent === 'Real relay club'`, 'the group', 30000);
  await bb.waitFor(tb, `[...document.querySelectorAll('.hc-conv__title')].some((t) => t.textContent.includes('Real relay club'))`, 'the group at bob', 30000);
  check(true, 'a named group reached bob with its name');

  // a third person, removed and added back while away (her browser closed for both): she rejoins on her next open
  const gidG = await ba.ev(ta, `location.hash.split('/')[2]`);
  [bc, tc] = await browser();
  const ch = H(bc);
  await signIn(bc, tc, 'cat');
  await ch.click(tc, '.hc-kind input[value=pin]');
  await ch.fill(tc, '.hc-entry input[type=password]', CAT_PIN);
  await ch.click(tc, '.hc-warn input[type=checkbox]');
  await ch.click(tc, '.hc-setup button[type=submit]');
  await bc.waitFor(tc, `!!document.querySelector('.hc-layout')`, 'cat ready', 90000);
  const addCat = async () => {
    await a.hash(ta, `#/c/${gidG}/about`);
    await ba.waitFor(ta, `!!document.querySelector('.hc-page input[type=email]')`, 'about');
    await a.fill(ta, '.hc-page input[type=email]', `chat-web-cat@${REALM}`);
    await a.clickText(ta, '.hc-page button', 'Add');
    await ba.waitFor(ta, `document.querySelector('.hc-people')?.innerText.includes('chat-web-cat@${REALM}')`, 'cat added', 30000);
  };
  await addCat();
  await bc.waitFor(tc, `!!document.querySelector('.hc-tab[href="#/requests"] .badge')`, 'cat\'s request', 30000);
  await ch.hash(tc, `#/c/${gidG}`);
  await bc.waitFor(tc, `!!document.querySelector('.hc-request')`, 'cat request banner', 30000);
  await ch.clickText(tc, '.hc-request button', 'Accept');
  await bc.waitFor(tc, `!!document.querySelector('.hc-composer')`, 'cat in', 30000);
  await bc.nav(tc, `https://login.${REALM}/`);   // away: chat closed in cat's browser (its only tab left the page)
  await ba.ev(ta, '(window.confirm = () => true, true)');
  await ba.ev(ta, `[...document.querySelectorAll('.hc-person')].find((li) => li.innerText.includes('chat-web-cat@${REALM}')).querySelector('button').click()`);
  await ba.waitFor(ta, `!document.querySelector('.hc-people').innerText.includes('chat-web-cat@${REALM}')`, 'cat removed', 30000);
  await addCat();
  await bc.nav(tc, CHAT);
  // (the closed tab may hold the one-tab lock a moment longer: the page takes over by itself once it is let go)
  const catScreen = await bc.waitFor(tc, `(document.querySelector('.hc-lock') && 'hc-lock') || false`, 'cat\'s lock screen', 30000).catch(() => bc.ev(tc, `document.querySelector('.hc-lock, .hc-notice, .hc-setup, .hc-layout')?.className || 'nothing'`));
  if (!/hc-lock/.test(catScreen)) await bc.shot(tc, path.join(shots, 'real-failure-cat.png'));
  check(/hc-lock/.test(catScreen), `cat reopens to the lock screen (${catScreen})`);
  await ch.fill(tc, '.hc-lock input[type=password]', CAT_PIN);
  await ch.click(tc, '.hc-lock button[type=submit]');
  await bc.waitFor(tc, `!!document.querySelector('.hc-layout')`, 'cat back', 60000);
  await ch.hash(tc, `#/c/${gidG}`);
  await bc.waitFor(tc, `!!document.querySelector('.hc-composer')`, 'cat active in the group', 30000);
  await ch.fill(tc, '.hc-composer textarea', 'cat is back after being away');
  await ch.click(tc, '.hc-send');
  await a.hash(ta, `#/c/${gidG}`);
  await ba.waitFor(ta, `document.querySelector('.hc-msgs')?.innerText.includes('cat is back after being away')`, 'cat\'s message', 30000);
  check(true, 'a member removed and added back while away (the relay keeps her earlier span) rejoins and is read');

  // safety numbers
  await a.hash(ta, `#/c/${gid}/verify/${encodeURIComponent(`chat-web-bob@${REALM}`)}`);
  await bh.hash(tb, `#/c/${gid}/verify/${encodeURIComponent(`chat-web-ann@${REALM}`)}`);
  await ba.waitFor(ta, `!!document.querySelector('.hc-safety')`, 'safety ann');
  await bb.waitFor(tb, `!!document.querySelector('.hc-safety')`, 'safety bob');
  const sa = await ba.ev(ta, `[...document.querySelectorAll('.hc-safety span')].map((s) => s.textContent).join(' ')`);
  const sb = await bb.ev(tb, `[...document.querySelectorAll('.hc-safety span')].map((s) => s.textContent).join(' ')`);
  check(/^(\d{5} ){11}\d{5}$/.test(sa) && sa === sb, 'both browsers show the same safety number');
  await a.clickText(ta, '.hc-page button', 'mark as verified');
  await ba.waitFor(ta, `document.querySelector('.hc-page .pill--ok')?.textContent === 'Verified'`, 'verified', 30000);
  check(true, 'marked verified (kept in the core\'s trust store)');

  // verify this page against the daemon's manifest
  await bh.hash(tb, '#/verify-page');
  await bb.waitFor(tb, `!!document.querySelector('.hc-page table')`, 'verify page', 30000);
  const vp = await bb.ev(tb, `({ rows: document.querySelectorAll('.hc-page tbody tr').length, ok: document.querySelectorAll('.hc-page tbody .pill--ok').length, list: document.querySelector('.kv').innerText.includes('recomputed here'), hearthd: document.querySelector('.kv').innerText })`);
  check(vp.rows >= 15 && vp.ok === vp.rows && vp.list, `"Verify this page" on the real realm: ${vp.ok}/${vp.rows} files match what Hearth::Chat::Web lists, the list's hash recomputed`);
  await bb.shot(tb, path.join(shots, 'real-04-verify-page-desktop-dark.png'), true);

  // the lock
  await bb.reload(tb);
  await bb.waitFor(tb, `!!document.querySelector('.hc-layout, .hc-lock')`, 'after reload');
  check(await bb.ev(tb, `!!document.querySelector('.hc-layout')`), 'bob (daily): a reload opens without the passcode');
  await bh.hash(tb, '#/settings');
  await bb.waitFor(tb, `[...document.querySelectorAll('.hc-section button')].some((x) => x.textContent.includes('Lock now'))`, 'settings');
  await bh.clickText(tb, '.hc-section button', 'Lock now');
  await bb.waitFor(tb, `!!document.querySelector('.hc-lock')`, 'locked');
  await bb.reload(tb);
  await bb.waitFor(tb, `!!document.querySelector('.hc-layout, .hc-lock')`, 'after reload');
  check(await bb.ev(tb, `!!document.querySelector('.hc-lock')`), 'after Lock now a reload in the same session asks for the passcode (lock_hard)');
  await bh.fill(tb, '.hc-lock input[type=password]', '99998888');
  await bh.click(tb, '.hc-lock button[type=submit]');
  await bb.waitFor(tb, `document.querySelector('.hc-lock .form-error')?.textContent.includes('not the passcode')`, 'wrong refused', 30000);
  await bh.fill(tb, '.hc-lock input[type=password]', BOB_PIN);
  await bh.click(tb, '.hc-lock button[type=submit]');
  await bb.waitFor(tb, `!!document.querySelector('.hc-layout')`, 'unlocked', 60000);
  check(true, 'Lock now; a wrong PIN refused; the right one opens');
  await ba.reload(ta);
  await ba.waitFor(ta, `!!document.querySelector('.hc-lock .hc-animal')`, 'ann locked');
  await a.pick(ta, ANN);
  await a.click(ta, '.hc-lock button[type=submit]');
  await ba.waitFor(ta, `!!document.querySelector('.hc-layout')`, 'ann unlocked', 60000);
  await a.hash(ta, `#/c/${gid}`);
  await ba.waitFor(ta, `document.querySelector('.hc-msgs')?.innerText.includes(${JSON.stringify(CANARY)})`, 'history', 30000);
  check(true, 'ann (every open): the animals again after a reload; the history back from the encrypted store');
  await bh.hash(tb, `#/c/${gid}`);
  await bb.waitFor(tb, `!!document.querySelector('.hc-composer')`, 'bob thread');
  await bh.fill(tb, '.hc-composer textarea', 'after the unlock');
  await bh.click(tb, '.hc-send');
  await ba.waitFor(ta, `document.querySelector('.hc-msgs')?.innerText.includes('after the unlock')`, 'live after unlock', 30000);
  check(true, 'live delivery resumes from the cursor after the unlock');

  // nothing in clear in either browser
  const DUMP = `(async () => { let n = 0, t = ''; for (const d of await indexedDB.databases()) { const db = await new Promise((r) => { const o = indexedDB.open(d.name); o.onsuccess = () => r(o.result); });
    const st = db.transaction('journal').objectStore('journal'); const v = await new Promise((r) => { const q = st.getAll(); q.onsuccess = () => r(q.result); }); n += v.length; t += v.map((x) => atob(x)).join(''); db.close(); } return { n, t }; })()`;
  for (const [b, t, who] of [[ba, ta, 'ann'], [bb, tb, 'bob']]) {
    const d = await b.ev(t, DUMP);
    check(d.n > 10 && !d.t.includes(CANARY) && !d.t.includes('Real relay club') && !d.t.includes(REALM), `${who}: ${d.n} IndexedDB records, nothing in clear`);
    check(!b.console.some((c) => c.text.includes(CANARY)), `${who}: the console never saw the canary`);
    const errs = b.console.filter((c) => c.level === 'error' || /Content.Security.Policy/i.test(c.text));
    check(errs.length === 0, `${who}: no error or CSP report in the console${errs.length ? ': ' + errs.slice(0, 2).map((e) => e.text).join(' | ') : ''}`);
  }
} catch (e) {
  check(false, `the run stopped: ${e.message}`);
  await ba.shot(ta, path.join(shots, 'real-failure-ann.png')).catch(() => {});
  await bb.shot(tb, path.join(shots, 'real-failure-bob.png')).catch(() => {});
} finally {
  await ba.quit();
  await bb.quit();
  if (bc) await bc.quit();
}
fs.writeFileSync(path.join(shots, 'real-results.txt'), results.join('\n') + `\n# ${failures ? failures + ' failure(s)' : 'all ok'}\n`);
console.log(failures ? `# ${failures} failure(s)` : '# all ok');
process.exit(failures ? 1 : 0);
