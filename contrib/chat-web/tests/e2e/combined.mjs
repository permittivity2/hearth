// Hearth Chat M1, both clients against ONE relay: a web account (chat-web-ann, headless Firefox on this box) and two
// terminal accounts (chat-cli-bob, chat-cli-cat: hearth-cli chat with the chat core's program from the package
// hearth-chat) on the sandbox, through contrib/chat/m1-combined-proof.sh there (over ssh). Requests both ways, messages
// both ways, a named group of three, a leave and a re-add, the lock on both sides, the live connection through nginx
// on both sides, and the canary in no server-side place, in neither terminal device's files, in nothing of the
// browser's IndexedDB.
//
//   SANDBOX=gardner@10.20.3.52 REALM_IP=10.20.3.52 SECRETS=<0700 dir> node tests/e2e/combined.mjs [<shots>]
// The sandbox holds /tmp/chat-combined/{m1-combined-proof.sh,cli/}. ann's password is made here, kept in SECRETS
// (0600), handed to the sandbox on standard input and typed into the login page; never printed. Message text reaches
// the terminal clients only on standard input.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { launch } from './bidi.mjs';
import { ALPHA_NOTICE } from '../../src/alpha.js';

const REALM = 'example.com';
const IP = process.env.REALM_IP;
const SANDBOX = process.env.SANDBOX;
const SECRETS = process.env.SECRETS;
const REMOTE = '/tmp/chat-combined/m1-combined-proof.sh';
const shots = path.resolve(process.argv[2] || '/tmp/chat-combined-shots');
fs.mkdirSync(shots, { recursive: true });
const CHAT = `https://chat.${REALM}/`;
const CANARY = `HEARTH-PLAINTEXT-CANARY-combined-${crypto.randomBytes(6).toString('hex')}`;
const ANN_PIN = String(10000000 + crypto.randomInt(89999999));
const BOB = `chat-cli-bob@${REALM}`, CAT = `chat-cli-cat@${REALM}`, ANN = `chat-web-ann@${REALM}`;
let failures = 0;
const results = [];
const check = (ok, what) => { results.push(`${ok ? 'ok' : 'NOT OK'} - ${what}`); console.log(results.at(-1)); if (!ok) failures++; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// the sandbox half; words are ids and addresses only, text goes on standard input
function sb(words, input = '') {
  const r = spawnSync('ssh', [SANDBOX, 'bash', REMOTE, ...words], { input, encoding: 'utf8', timeout: 180000 });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
}
const json = (out) => out.split('\n').filter((l) => l.startsWith('{')).map((l) => { try { return JSON.parse(l); } catch { return {}; } });
const cli = (who, ...words) => sb(['h', who, ...words]);
const say = (who, conv, text) => sb(['h', who, 'chat', 'send', conv, '-'], text + '\n');
const acceptIfAsked = (who, conv) => {
  const r = cli(who, 'chat', 'requests');
  if (json(r.out).some((x) => x.conversation === conv)) return cli(who, 'chat', 'accept', conv).code === 0 ? 'accepted' : 'accept failed';
  return 'no request (known)';
};
const readHas = (who, conv, text) => cli(who, 'chat', 'read', conv).out.includes(text);   // read syncs first (there is no chat sync)

const H = (b) => ({
  click: (ctx, sel) => b.ev(ctx, `(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) throw new Error('no ' + ${JSON.stringify(sel)}); e.click(); return true; })()`),
  clickText: (ctx, sel, text) => b.ev(ctx, `(() => { const e = [...document.querySelectorAll(${JSON.stringify(sel)})].find((x) => x.textContent.includes(${JSON.stringify(text)})); if (!e) throw new Error('no ' + ${JSON.stringify(text)}); e.click(); return true; })()`),
  fill: (ctx, sel, v) => b.ev(ctx, `(() => { for (const e of document.querySelectorAll(${JSON.stringify(sel)})) { e.value = ${JSON.stringify(v)}; e.dispatchEvent(new Event('input', { bubbles: true })); } return true; })()`),
  hash: (ctx, h) => b.ev(ctx, `(location.hash = ${JSON.stringify(h)}, true)`),
});

const pwFile = path.join(SECRETS, 'pw-ann');
fs.writeFileSync(pwFile, crypto.randomBytes(18).toString('base64url'), { mode: 0o600 });
const started = sb(['start'], `${fs.readFileSync(pwFile, 'utf8')}\n${CANARY}\n`);
check(started.code === 0, `the sandbox half started (${started.out.trim().split('\n').at(-1)})`);
if (started.code !== 0) process.exit(1);

const b = await launch({ prefs: { 'network.dns.forceResolve': IP } });
const [first] = await b.tabs();
const t = await b.newTab();
await b.close(first);
await b.viewport(t, 1280, 860);
const a = H(b);
try {
  // ---- set up: ann on the web (PIN, every open), bob and cat in the terminal
  await b.nav(t, CHAT);
  await b.waitFor(t, `location.host === 'login.${REALM}' && !!document.querySelector('#password')`, 'the login page');
  const pw = fs.readFileSync(pwFile, 'utf8').trim();
  await b.ev(t, `(() => { document.querySelector('#email').value = ${JSON.stringify(ANN)}; document.querySelector('#password').value = ${JSON.stringify(pw)}; document.querySelector('form').submit(); return true; })()`);
  await b.waitFor(t, `location.host === 'chat.${REALM}' && !!document.querySelector('.hc-setup, .hc-lock, .hc-layout')`, 'ann on the chat page', 60000);
  check(await b.ev(t, `document.querySelector('.hc-alpha')?.innerText.includes(${JSON.stringify(ALPHA_NOTICE)})`), 'web: the alpha notice');
  await a.click(t, '.hc-kind input[value=pin]');
  await a.fill(t, '.hc-entry input[type=password]', ANN_PIN);
  check(await b.ev(t, `document.querySelector('input[name=hc-window][value=every-open]')?.checked === true`), 'web: the unlock window defaults to every open');
  await a.click(t, '.hc-warn input[type=checkbox]');
  await a.click(t, '.hc-setup button[type=submit]');
  await b.waitFor(t, `!!document.querySelector('.hc-layout')`, 'ann ready', 90000);
  const mode = await b.waitFor(t, `['Live', 'Connected'].includes(document.querySelector('.hc-live')?.textContent) && document.querySelector('.hc-live').textContent`, 'a live connection', 60000);
  check(mode === 'Live', `web: ann set up (PIN) and live over the WebSocket through nginx (${mode})`);
  for (const who of ['bob', 'cat']) {
    const r = cli(who, 'chat', 'setup', '--label', `${who}-terminal`);
    const dev = json(r.out).find((x) => x.type === 'device');
    check(r.code === 0 && dev && dev.window === 'every-open', `cli: ${who} set up (window ${dev?.window}; the program found in /usr/libexec by the module)`);
  }

  // ---- web -> terminal: a request, accepted in the terminal, both ways
  await a.hash(t, '#/new');
  await b.waitFor(t, `!!document.querySelector('.hc-page input[type=email]')`, 'new chat');
  await a.fill(t, '.hc-page input[type=email]', BOB);
  await a.click(t, '.hc-page button[type=submit]');
  await b.waitFor(t, `!!document.querySelector('.hc-composer')`, 'the thread', 30000);
  await a.fill(t, '.hc-composer textarea', `hello bob ${CANARY}-1`);
  await a.click(t, '.hc-send');
  await b.waitFor(t, `[...document.querySelectorAll('.hc-msg.is-mine .hc-meta')].some((m) => !m.textContent.includes('sending') && !m.textContent.includes('not sent'))`, 'sent', 30000);
  const g1 = await b.ev(t, `location.hash.split('/')[2]`);
  const req = json(cli('bob', 'chat', 'requests').out).find((x) => x.conversation === g1);
  check(!!req, `cli: bob's Requests list the web account's conversation (${g1})`);
  check(cli('bob', 'chat', 'accept', g1).code === 0, 'cli: bob accepts');
  check(readHas('bob', g1, `${CANARY}-1`), 'cli: bob reads ann\'s web message');
  check(say('bob', g1, `hello ann from the terminal ${CANARY}-2`).code === 0, 'cli: bob answers (text on standard input)');
  await b.waitFor(t, `document.querySelector('.hc-msgs')?.innerText.includes(${JSON.stringify(`${CANARY}-2`)})`, 'bob\'s answer at ann', 30000);
  check(true, 'web: bob\'s answer arrived live');

  // ---- terminal -> web: cat asks, ann accepts in the browser
  const n3 = cli('cat', 'chat', 'new', ANN);
  const g3 = json(n3.out).find((x) => x.type === 'conversation')?.conversation;
  check(!!g3 && say('cat', g3, `hi ann, cat here ${CANARY}-3`).code === 0, `cli: cat starts a conversation with the web account (${g3}) and writes`);
  await b.waitFor(t, `!!document.querySelector('.hc-tab[href="#/requests"] .badge')`, 'ann\'s request badge', 30000);
  await a.hash(t, `#/c/${g3}`);
  await b.waitFor(t, `!!document.querySelector('.hc-request')`, 'the request banner', 30000);
  check((await b.ev(t, `document.querySelector('.hc-msgs')?.innerText || ''`)).includes(`${CANARY}-3`), 'web: ann reads cat\'s request before accepting');
  await a.clickText(t, '.hc-request button', 'Accept');
  await b.waitFor(t, `!!document.querySelector('.hc-composer') && !document.querySelector('.hc-request')`, 'accepted', 30000);
  await a.fill(t, '.hc-composer textarea', `welcome cat ${CANARY}-4`);
  await a.click(t, '.hc-send');
  await sleep(3000);
  check(readHas('cat', g3, `${CANARY}-4`), 'web: ann accepted; cli: cat reads her answer');

  // ---- a named group of three (web, terminal, terminal)
  await a.hash(t, '#/new-group');
  await b.waitFor(t, `!!document.querySelector('.hc-page textarea')`, 'new group');
  await a.fill(t, '.hc-page input.form-input', 'Both clients club');
  await a.fill(t, '.hc-page textarea', `${BOB}\n${CAT}`);
  await a.click(t, '.hc-page button[type=submit]');
  await b.waitFor(t, `document.querySelector('.hc-pane__titles h2')?.textContent === 'Both clients club'`, 'the group', 30000);
  const g2 = await b.ev(t, `location.hash.split('/')[2]`);
  const accB = acceptIfAsked('bob', g2), accC = acceptIfAsked('cat', g2);
  const lsB = json(cli('bob', 'chat', 'ls').out).find((x) => x.conversation === g2);
  check(!!lsB && lsB.name === 'Both clients club', `cli: the group reached bob with its name (bob: ${accB}, cat: ${accC})`);
  await a.fill(t, '.hc-composer textarea', `to the group ${CANARY}-5`);
  await a.click(t, '.hc-send');
  await sleep(3000);
  check(readHas('bob', g2, `${CANARY}-5`) && readHas('cat', g2, `${CANARY}-5`), 'cli: bob and cat both read the web message in the group');
  say('bob', g2, `bob to the group ${CANARY}-6`);
  say('cat', g2, `cat to the group ${CANARY}-7`);
  await b.waitFor(t, `['-6', '-7'].every((s) => document.querySelector('.hc-msgs')?.innerText.includes(${JSON.stringify(CANARY)} + s))`, 'both terminal messages at ann', 30000);
  check(true, 'web: both terminal accounts\' group messages arrived');
  const mem = json(cli('cat', 'chat', 'members', g2).out).filter((x) => x.type === 'member').length;
  check(mem === 3, `cli: cat sees ${mem} people in the group`);
  await b.shot(t, path.join(shots, 'combined-01-group.png'));

  // ---- a leave (terminal) and a re-add (web)
  check(cli('cat', 'chat', 'leave', g2).code === 0, 'cli: cat leaves the group (a proposal)');
  await a.hash(t, `#/c/${g2}/about`);
  await b.waitFor(t, `!!document.querySelector('.hc-people') && !document.querySelector('.hc-people').innerText.includes(${JSON.stringify(CAT)})`, 'cat gone at ann', 60000);
  check(true, 'web: ann\'s client committed the leave; cat is out of the group');
  cli('bob', 'chat', 'read', g2);   // read syncs first: bob's device applies the leave
  const outB = json(cli('bob', 'chat', 'members', g2).out).filter((x) => x.type === 'member').length;
  check(outB === 2, `cli: bob sees ${outB} people after the leave`);
  await a.fill(t, '.hc-page input[type=email]', CAT);
  await a.clickText(t, '.hc-page button', 'Add');
  await b.waitFor(t, `document.querySelector('.hc-people')?.innerText.includes(${JSON.stringify(CAT)})`, 'cat added again', 30000);
  const reacc = acceptIfAsked('cat', g2);
  await a.hash(t, `#/c/${g2}`);
  await b.waitFor(t, `!!document.querySelector('.hc-composer')`, 'the group thread');
  await a.fill(t, '.hc-composer textarea', `cat is back ${CANARY}-8`);
  await a.click(t, '.hc-send');
  await sleep(3000);
  check(readHas('cat', g2, `${CANARY}-8`), `web: ann re-added cat; cli: cat reads the group again (${reacc})`);
  say('cat', g2, `cat back in ${CANARY}-9`);
  await b.waitFor(t, `document.querySelector('.hc-msgs')?.innerText.includes(${JSON.stringify(`${CANARY}-9`)})`, 'cat after the re-add', 30000);
  check(true, 'web: cat\'s message after the re-add arrived');

  // ---- the terminal's live connection through nginx (read --follow) while the web sends
  const follow = spawn('ssh', [SANDBOX, 'bash', REMOTE, 'follow', 'bob', g1, '30'], { stdio: ['ignore', 'pipe', 'pipe'] });
  let fout = '';
  follow.stdout.on('data', (d) => { fout += d; });
  const done = new Promise((r) => follow.on('close', r));
  await sleep(10000);
  await a.hash(t, `#/c/${g1}`);
  await b.waitFor(t, `!!document.querySelector('.hc-composer')`, 'thread 1');
  await a.fill(t, '.hc-composer textarea', `for the follow ${CANARY}-10`);
  await a.click(t, '.hc-send');
  await done;
  const ups = Number((fout.match(/during it: (\d+)/) || [])[1] || 0);
  check(fout.includes('the canary arrived') && ups >= 1, `cli: read --follow got the web message live (nginx upgrades on /api/live during it: ${ups})`);

  // ---- the lock, both sides
  await a.hash(t, '#/settings');
  await b.waitFor(t, `[...document.querySelectorAll('.hc-section button')].some((x) => x.textContent.includes('Lock now'))`, 'settings');
  await a.clickText(t, '.hc-section button', 'Lock now');
  await b.waitFor(t, `!!document.querySelector('.hc-lock')`, 'locked');
  await a.fill(t, '.hc-lock input[type=password]', ANN_PIN === '99998888' ? '99998887' : '99998888');
  await a.click(t, '.hc-lock button[type=submit]');
  await b.waitFor(t, `document.querySelector('.hc-lock .form-error')?.textContent.includes('not the passcode')`, 'wrong refused', 30000);
  await a.fill(t, '.hc-lock input[type=password]', ANN_PIN);
  await a.click(t, '.hc-lock button[type=submit]');
  await b.waitFor(t, `!!document.querySelector('.hc-layout')`, 'unlocked', 60000);
  check(true, 'web: Lock now; a wrong PIN refused; the right one opens');
  await b.reload(t);
  await b.waitFor(t, `!!document.querySelector('.hc-layout, .hc-lock')`, 'after reload');
  check(await b.ev(t, `!!document.querySelector('.hc-lock')`), 'web (every open): a reload asks for the PIN again');
  await a.fill(t, '.hc-lock input[type=password]', ANN_PIN);
  await a.click(t, '.hc-lock button[type=submit]');
  await b.waitFor(t, `!!document.querySelector('.hc-layout')`, 'unlocked again', 60000);
  check(sb(['hn', 'bob', 'chat', 'ls']).code !== 0, 'cli (every open): without the passcode the store stays shut');
  const ls = cli('bob', 'chat', 'lock-settings', '--window', 'daily');
  check(ls.code === 0 && cli('bob', 'chat', 'unlock').code === 0 && sb(['hn', 'bob', 'chat', 'ls']).code === 0, 'cli: daily window, unlocked once: the next command opens without the passcode');
  check(sb(['hn', 'bob', 'chat', 'lock']).code === 0 && sb(['hn', 'bob', 'chat', 'ls']).code !== 0, 'cli: lock; the passcode is needed again');
  check(cli('bob', 'chat', 'ls').code === 0, 'cli: the right passcode opens it');

  // ---- nothing in clear in the browser
  const DUMP = `(async () => { let n = 0, t = ''; for (const d of await indexedDB.databases()) { const db = await new Promise((r) => { const o = indexedDB.open(d.name); o.onsuccess = () => r(o.result); });
    const st = db.transaction('journal').objectStore('journal'); const v = await new Promise((r) => { const q = st.getAll(); q.onsuccess = () => r(q.result); }); n += v.length; t += v.map((x) => atob(x)).join(''); db.close(); } return { n, t }; })()`;
  const d = await b.ev(t, DUMP);
  check(d.n > 10 && !d.t.includes(CANARY) && !d.t.includes('Both clients club'), `web: ${d.n} IndexedDB records, nothing in clear`);
  check(!b.console.some((c) => c.text.includes(CANARY)), 'web: the console never saw the canary');
  const errs = b.console.filter((c) => c.level === 'error' || /Content.Security.Policy/i.test(c.text));
  check(errs.length === 0, `web: no error or CSP report in the console${errs.length ? ': ' + errs.slice(0, 2).map((e) => e.text).join(' | ') : ''}`);
} catch (e) {
  check(false, `the run stopped: ${e.message}`);
  await b.shot(t, path.join(shots, 'combined-failure.png')).catch(() => {});
} finally {
  await b.quit();
}

// ---- the server side and the terminal devices: the canary nowhere
const fin = sb(['finish']);
for (const line of fin.out.trim().split('\n')) {
  const m = line.match(/^(.*): (\d+)$/);
  if (m && !/nginx 101|capture size/.test(m[1])) check(m[2] === '0', `the canary in ${m[1]}: ${m[2]}`);
  else console.log(`# ${line}`);
}
const clean = sb(['cleanup']);
console.log(clean.out.trim().split('\n').map((l) => `# ${l}`).join('\n'));
fs.rmSync(pwFile, { force: true });
fs.writeFileSync(path.join(shots, 'combined-results.txt'), results.join('\n') + `\n# ${failures ? failures + ' failure(s)' : 'all ok'}\n`);
console.log(failures ? `# ${failures} failure(s)` : `# all ok (${results.length} checks)`);
process.exit(failures ? 1 : 0);
