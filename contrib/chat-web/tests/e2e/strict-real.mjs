// The strict setup and the reset against a REAL realm's chat site on a sandbox (hearth-sb52, realm example.com), in one
// headless Firefox that lives through the upgrade:
//   1. the sandbox runs hearthd 0.146.0 with the OLD web client: a throwaway account sets chat up the old way (PIN)
//   2. the sandbox is upgraded to this worktree (dev-push.sh: `hearth apply` runs schema chat/004, the reset) and the new web
//      client is installed in /usr/share/hearth/chat-web
//   3. the same browser reloads: "Chat has been reset. Set it up again." -> Set up chat -> four words -> typed back -> ready -> chat
//   4. an unlock with the words; then the server resets AGAIN (epoch 2, done in SQL on the sandbox): the page wipes and shows the reset
//      screen; set up again under epoch 2
// Needs ssh + sudo on the sandbox. The account's password is generated into SECRETS/pw-sann (0600) and never printed.
//
//   REALM=example.com REALM_IP=10.20.3.52 HOST=gardner@10.20.3.52 WT=<this worktree> SECRETS=<dir> node tests/e2e/strict-real.mjs [<shots>]
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { launch } from './bidi.mjs';

const REALM = process.env.REALM || 'example.com';
const IP = process.env.REALM_IP, HOST = process.env.HOST, WT = process.env.WT, SECRETS = process.env.SECRETS;
const shots = path.resolve(process.argv[2] || '/tmp/chat-web-strict-real');
fs.mkdirSync(shots, { recursive: true });
const ADDR = `strict-ann@${REALM}`;
let failures = 0;
const check = (ok, what) => { console.log(`${ok ? 'ok' : 'NOT OK'} - ${what}`); if (!ok) failures++; };
const ssh = (cmd, input) => execFileSync('ssh', ['-o', 'BatchMode=yes', HOST, cmd], { input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
const sh = (cmd, args) => execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });

// the throwaway account (its password never printed)
const pwFile = path.join(SECRETS, 'pw-sann');
if (!fs.existsSync(pwFile)) fs.writeFileSync(pwFile, crypto.randomBytes(18).toString('base64url') + 'aA1!', { mode: 0o600 });
const pw = fs.readFileSync(pwFile, 'utf8').trim();
try { ssh('sudo hearth account show ' + ADDR); } catch { ssh(`sudo hearth account add ${ADDR} --name "Strict Ann"`, pw + '\n'); }

const b = await launch({ prefs: { 'network.dns.forceResolve': IP } });
const [first] = await b.tabs();
const t = await b.newTab();
await b.close(first);
await b.viewport(t, 1100, 900);
const click = (sel) => b.ev(t, `(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) throw new Error('no ' + ${JSON.stringify(sel)}); e.click(); return true; })()`);
const fill = (sel, v) => b.ev(t, `(() => { for (const e of document.querySelectorAll(${JSON.stringify(sel)})) { e.value = ${JSON.stringify(v)}; e.dispatchEvent(new Event('input', { bubbles: true })); } return true; })()`);
const txt = (sel) => b.ev(t, `document.querySelector(${JSON.stringify(sel)})?.innerText || ''`);
const has = (sel) => b.ev(t, `!!document.querySelector(${JSON.stringify(sel)})`);
const idb = () => b.ev(t, `(async () => { const out = []; for (const d of await indexedDB.databases()) { const db = await new Promise((res) => { const r = indexedDB.open(d.name); r.onsuccess = () => res(r.result); }); const n = (s) => new Promise((res) => { const q = db.transaction(s).objectStore(s).count(); q.onsuccess = () => res(q.result); }); const ep = await new Promise((res) => { const q = db.transaction('keys').objectStore('keys').get('epoch'); q.onsuccess = () => res(q.result ?? null); }); out.push({ records: await n('journal'), keys: await n('keys'), epoch: ep }); db.close(); } return out; })()`);
const CHAT = `https://chat.${REALM}/`;

try {
  // ---- 1. the old client, the old setup ---------------------------------------------------------------------------------
  const before = ssh('sudo hearth --version 2>&1 | head -1; cat /usr/share/hearth/chat-web/VERSION').trim();
  console.log(`# sandbox before: ${before.replace(/\n/g, ' | ')}`);
  await b.nav(t, CHAT);
  await b.waitFor(t, `location.host === 'login.${REALM}' && !!document.querySelector('#password')`, 'the login page');
  await b.ev(t, `(() => { document.querySelector('#email').value = ${JSON.stringify(ADDR)}; document.querySelector('#password').value = ${JSON.stringify(pw)}; document.querySelector('form').submit(); return true; })()`);
  await b.waitFor(t, `location.host === 'chat.${REALM}' && !!document.querySelector('.hc-setup, .hc-lock, .hc-layout, .hc-reset')`, 'the chat page', 60000);
  if (await has('.hc-setup')) {
    check(await has('.hc-kind input[value=pin]'), 'the OLD client is installed: its setup offers a PIN');
    await b.shot(t, path.join(shots, 'real-0-old-setup.png'));
    // (the alpha's own first screen: a PIN kind, two password fields, the boxes, a submit button)
    await click('.hc-kind input[value=pin]');
    await fill('input[type=password]', '50826174');
    await b.ev(t, `(() => { for (const c of document.querySelectorAll('.hc-setup input[type=checkbox]')) if (!c.checked) c.click(); return true; })()`);
    await b.ev(t, `((document.querySelector('.hc-setup button[type=submit]') || [...document.querySelectorAll('button')].find((x) => x.textContent.trim() === 'Set up chat')).click(), true)`);
    await b.waitFor(t, `!!document.querySelector('.hc-layout')`, 'the old setup done', 90000);
    check(true, 'before the upgrade: chat set up the old way (PIN) on the real relay');
  } else check(false, 'expected the old setup screen');
  const oldState = await idb();
  check(oldState.some((d) => d.records > 0 && d.epoch === null), `the alpha browser holds an encrypted store and no epoch (${JSON.stringify(oldState)})`);
  const rows = ssh(`sudo hearth db psql -At -c "select (select count(*) from chat.devices), (select count(*) from chat.identities)"`).trim();
  check(/^\d+\|\d+$/.test(rows) && !rows.startsWith('0|'), `the sandbox holds alpha chat rows before the upgrade (devices|identities: ${rows})`);

  const wssOld = b.console.filter((c) => c.level === 'error' && /wss:\/\//.test(c.text)).length;
  // ---- 2. upgrade the sandbox: code + schema chat/004 + the new web client --------------------------------------------------
  const out = sh(path.join(path.dirname(WT), 'dev-push.sh'), [WT, HOST]);
  console.log(`# dev-push: ${out.split('\n').slice(-3).join(' | ').slice(0, 300)}`);
  const web = fs.mkdtempSync(path.join(os.tmpdir(), 'hc-web-'));
  sh(path.join(WT, 'contrib/chat-web/build.sh'), [web]);
  sh('rsync', ['-rl', '--delete', '--rsync-path=sudo rsync', `${web}/`, `${HOST}:/usr/share/hearth/chat-web/`]);
  ssh('sudo chmod -R a+rX /usr/share/hearth/chat-web; sudo systemctl restart hearth-chat; for i in $(seq 1 40); do ss -tln | grep -q :8089 && break; sleep 1; done; sleep 4');
  console.log(`# sandbox after: ${ssh('cat /usr/share/hearth/chat-web/VERSION').trim()}`);
  const rs = ssh('sudo hearth chat reset-status').trim();
  console.log(`# ${rs.replace(/\n/g, ' | ')}`);
  check(/epoch 1|reset epoch: 1|1/.test(rs), 'chat/004 ran: the server records reset epoch 1');
  const after = ssh(`sudo hearth db psql -At -c "select (select count(*) from chat.devices), (select count(*) from chat.identities)"`).trim();
  check(after === '0|0', `the alpha chat rows are gone (devices|identities: ${after})`);

  // ---- 3. the same browser: the reset screen, then the strict setup ---------------------------------------------------------
  await b.nav(t, CHAT);
  await b.waitFor(t, `!!document.querySelector('.hc-reset')`, 'the reset screen', 90000);
  check((await txt('.hc-reset')).includes('Chat has been reset. Set it up again.'), 'the alpha browser shows "Chat has been reset. Set it up again."');
  await b.shot(t, path.join(shots, 'real-1-reset.png'));
  const wiped = await idb();
  check(wiped.every((d) => d.records === 0 && d.keys === 0), `its local store and device key were erased (${JSON.stringify(wiped)})`);
  await click('[data-testid=reset-button]');
  await b.waitFor(t, `!!document.querySelector('[data-testid=words]')`, 'the four words', 60000);
  const w1 = (await txt('[data-testid=words]')).trim();
  check(w1.split(/\s+/).length === 4, 'the strict setup: four words');
  await b.shot(t, path.join(shots, 'real-2-words.png'));
  await click('[data-testid=saved]');
  await fill('.hc-ceremony input.form-input', w1);
  await click('.hc-ceremony button[type=submit]');
  await b.waitFor(t, `!!document.querySelector('.hc-ready')`, 'chat is ready', 120000);
  check((await txt('.hc-ready')).includes('Chat is ready'), 'Chat is ready (registered with setup_epoch 1 on the real relay)');
  await click('[data-testid=open]');
  await b.waitFor(t, `!!document.querySelector('.hc-layout')`, 'the chat');
  const s1 = await idb();
  check(s1.some((d) => d.epoch === 1 && d.records > 0), `epoch 1 recorded with the new store (${JSON.stringify(s1)})`);
  const rows2 = ssh(`sudo hearth db psql -At -c "select (select count(*) from chat.devices), (select count(*) from chat.identities)"`).trim();
  check(rows2 === '1|1', `the server holds exactly the one new device and identity (${rows2})`);

  // ---- an unlock with the words (the same browser, after a reload the every-open window asks) --------------------------------
  await b.reload(t);
  await b.waitFor(t, `!!document.querySelector('.hc-lock')`, 'locked after a reload');
  await fill('.hc-lock input[type=password]', w1.toUpperCase());
  await click('.hc-lock button[type=submit]');
  await b.waitFor(t, `!!document.querySelector('.hc-layout')`, 'unlocked', 90000);
  check(true, 'the four words (in capitals) open it');

  const quiet = b.console.length;
  // ---- 4. a second reset on the server (epoch 2) ------------------------------------------------------------------------------
  ssh(`sudo hearth db psql -c "begin; insert into chat.reset_epochs (epoch, note) values (2, 'proof: a second reset'); delete from chat.links; delete from chat.groups; delete from chat.devices; delete from chat.identities; commit;"`);
  await b.reload(t);
  await b.waitFor(t, `!!document.querySelector('.hc-reset')`, 'the reset screen again', 90000);
  check(true, 'epoch 2: the locked browser shows the reset screen before the lock screen');
  const w2s = await idb();
  check(w2s.every((d) => d.records === 0 && d.keys === 0), `and erased its store and device key (${JSON.stringify(w2s)})`);
  await click('[data-testid=reset-button]');
  await b.waitFor(t, `!!document.querySelector('[data-testid=words]')`, 'four new words', 60000);
  const w2 = (await txt('[data-testid=words]')).trim();
  check(w2 !== w1, 'four NEW words');
  await click('[data-testid=saved]');
  await fill('.hc-ceremony input.form-input', w2);
  await click('.hc-ceremony button[type=submit]');
  await b.waitFor(t, `!!document.querySelector('.hc-ready')`, 'ready under epoch 2', 120000);
  await click('[data-testid=open]');
  await b.waitFor(t, `!!document.querySelector('.hc-layout')`, 'the chat');
  const s2 = await idb();
  check(s2.some((d) => d.epoch === 2), `set up again under epoch 2 (${JSON.stringify(s2)})`);
  // the live socket: refused sockets are counted, not failed on (the old client has them too on this sandbox: the page falls back to the
  // long poll after two that never open); every OTHER console error fails
  const wssAll = b.console.filter((c) => c.level === 'error' && /wss:\/\//.test(c.text)).length;
  console.log(`# refused live sockets (wss): ${wssOld} with the old client, ${wssAll - wssOld} since`);
  const errs = b.console.filter((c) => c.level === 'error' && !/favicon/i.test(c.text) && !/wss:\/\//.test(c.text));
  check(errs.length === 0, `no other console errors (${errs.map((e) => e.text).join(' | ').slice(0, 200)})`);
} catch (e) {
  console.log(`FAILED: ${e.message}`);
  failures++;
  try { const [x] = await b.tabs(); await b.shot(x, path.join(shots, 'real-failure.png')); console.log('TAB:', (await b.ev(x, 'document.body.innerText.slice(0, 1500)'))); } catch { /* none */ }
} finally {
  await b.quit();
}
console.log(failures ? `${failures} FAILED` : 'all ok');
process.exit(failures ? 1 : 0);
