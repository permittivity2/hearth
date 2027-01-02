// Vault model V1a, the one-click setup against a REAL realm's chat site on a sandbox (hearth-sb52, realm example.com): one
// headless Firefox (ann) that lives through the upgrade from the release-1 client (four words) to this one, a second one
// (bob), and a terminal account (cat: hearth-cli chat with hearth-chat 0.3.0, run on the sandbox over ssh WITHOUT a tty, so any
// prompt would fail the proof):
//   1. ann sets chat up with the release-1 client (four words) if that client is installed
//   2. this worktree's web client is installed: the same browser reloads: the old store is recognised, "Chat has been reset.
//      Set it up again." -> ONE button -> chat
//   3. a reload opens by itself; bob sets up with one click; ann <-> bob both ways; ann <-> cat (terminal) both ways
//   4. the server resets again (epoch bump in SQL): ann sees the reset screen, one button again; the terminal is told (exit 5),
//      erases, sets up again
//   5. the canary is in no row of the chat schema
// Needs ssh + sudo on the sandbox. The accounts' passwords live in SECRETS (ann, bob) and on the sandbox (cat), 0600, never printed.
//
//   REALM=example.com REALM_IP=10.20.3.52 HOST=gardner@10.20.3.52 WT=<this worktree> SECRETS=<dir> HCBIN=<hearth-chat 0.3.0> node tests/e2e/setup-real.mjs [<shots>]
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { launch } from './bidi.mjs';

const REALM = process.env.REALM || 'example.com';
const IP = process.env.REALM_IP, HOST = process.env.HOST, WT = process.env.WT, SECRETS = process.env.SECRETS, HCBIN = process.env.HCBIN;
const shots = path.resolve(process.argv[2] || '/tmp/chat-web-setup-real');
fs.mkdirSync(shots, { recursive: true });
// SUF: the realm limits how often an account may replace its chat identity (1 an hour without a second factor), so a second run
// within the hour uses fresh throwaway accounts
const SUF = process.env.SUF || '';
const ANN = `strict-ann${SUF}@${REALM}`, BOB = `strict-bob${SUF}@${REALM}`, CAT = `strict-cat${SUF}@${REALM}`;
const CANARY = `HEARTH-PLAINTEXT-CANARY-v1a-${crypto.randomBytes(5).toString('hex')}`;
let failures = 0;
const check = (ok, what) => { console.log(`${ok ? 'ok' : 'NOT OK'} - ${what}`); if (!ok) failures++; };
const ssh = (cmd, input) => execFileSync('ssh', ['-o', 'BatchMode=yes', HOST, cmd], { input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
const sshRaw = (cmd, input) => spawnSync('ssh', ['-o', 'BatchMode=yes', HOST, cmd], { input: input ?? '', encoding: 'utf8' });
const sh = (cmd, args) => execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
const psql = (q) => ssh(`sudo hearth db psql -At -c ${JSON.stringify(q)}`).trim();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const pw = (who) => {
  const f = path.join(SECRETS, `pw-${who}${SUF}`);
  if (!fs.existsSync(f)) fs.writeFileSync(f, crypto.randomBytes(18).toString('base64url') + 'aA1!', { mode: 0o600 });
  return fs.readFileSync(f, 'utf8').trim();
};
for (const [addr, who] of [[ANN, 'sann'], [BOB, 'sbob']]) {
  try { ssh('sudo hearth account show ' + addr); } catch { ssh(`sudo hearth account add ${addr} --name "Strict ${who}"`, pw(who) + '\n'); }
}

// ---- the terminal account on the sandbox: its own password file, config and data directory under ~/vproof, no tty ---------------
ssh(`mkdir -p ~/vproof/cli && chmod 700 ~/vproof && rm -rf ~/vproof/cfg ~/vproof/data ${SUF ? '~/vproof/pw-cat' : ''} && [ -s ~/vproof/pw-cat ] || (head -c 48 /dev/urandom | base64 | tr -dc A-Za-z0-9 | head -c 24 > ~/vproof/pw-cat; chmod 600 ~/vproof/pw-cat)`);
sh('rsync', ['-a', '--delete', `${WT}/cli/hearth_cli/`, `${HOST}:vproof/cli/hearth_cli/`]);
sh('rsync', ['-a', '--delete', `${WT}/cli/hearth_chat_cli/`, `${HOST}:vproof/cli/hearth_chat_cli/`]);
sh('rsync', ['-a', HCBIN, `${HOST}:vproof/hearth-chat`]);
try { ssh('sudo hearth account show ' + CAT); } catch { ssh(`sudo hearth account add ${CAT} --name "Strict cat" < ~/vproof/pw-cat`); }
const TERM = 'cd ~/vproof && export PYTHONPATH=$HOME/vproof/cli HEARTH_CLI_CONFIG=$HOME/vproof/cfg XDG_DATA_HOME=$HOME/vproof/data HEARTH_CHAT_BIN=$HOME/vproof/hearth-chat HEARTH_CHAT_NO_ALPHA_NOTICE=1';
const term = (args, { input } = {}) => sshRaw(`${TERM}; python3 -m hearth_cli.cli ${args} < ${input ? '/dev/stdin' : '/dev/null'}; echo "rc=$?"`, input);
const rc = (r) => Number(/rc=(\d+)\s*$/.exec(r.stdout)?.[1] ?? 99);

const newBrowser = async () => {
  const b = await launch({ prefs: { 'network.dns.forceResolve': IP } });
  const [first] = await b.tabs();
  const t = await b.newTab();
  await b.close(first);
  await b.viewport(t, 1100, 900);
  const f = {
    b, t,
    click: (sel) => b.ev(t, `(() => { const e = document.querySelector(${JSON.stringify(sel)}); if (!e) throw new Error('no ' + ${JSON.stringify(sel)}); e.click(); return true; })()`),
    fill: (sel, v) => b.ev(t, `(() => { for (const e of document.querySelectorAll(${JSON.stringify(sel)})) { e.value = ${JSON.stringify(v)}; e.dispatchEvent(new Event('input', { bubbles: true })); } return true; })()`),
    txt: (sel) => b.ev(t, `document.querySelector(${JSON.stringify(sel)})?.innerText || ''`),
    has: (sel) => b.ev(t, `!!document.querySelector(${JSON.stringify(sel)})`),
    idb: () => b.ev(t, `(async () => { const out = []; for (const d of await indexedDB.databases()) { const db = await new Promise((res) => { const r = indexedDB.open(d.name); r.onsuccess = () => res(r.result); }); const n = (s) => new Promise((res) => { const q = db.transaction(s).objectStore(s).count(); q.onsuccess = () => res(q.result); }); const get = (k) => new Promise((res) => { const q = db.transaction('keys').objectStore('keys').get(k); q.onsuccess = () => res(q.result ?? null); }); const dk = await get('device'); out.push({ records: await n('journal'), keys: await n('keys'), epoch: await get('epoch'), wrapped: !!dk && dk.key ? { extractable: dk.key.extractable, ct: dk.ct?.byteLength } : null }); db.close(); } return out; })()`),
  };
  f.login = async (addr, password) => {
    await b.nav(t, `https://chat.${REALM}/`);
    await b.waitFor(t, `location.host === 'login.${REALM}' && !!document.querySelector('#password')`, `the login page (${addr})`);
    await b.ev(t, `(() => { document.querySelector('#email').value = ${JSON.stringify(addr)}; document.querySelector('#password').value = ${JSON.stringify(password)}; document.querySelector('form').submit(); return true; })()`);
    await b.waitFor(t, `location.host === 'chat.${REALM}' && !!document.querySelector('.hc-setup, .hc-layout, .hc-reset')`, `the chat page (${addr})`, 90000);
  };
  f.oneClick = async (what, { tick = false } = {}) => {
    await b.waitFor(t, `!!document.querySelector('[data-testid=setup]')`, `the one button (${what})`, 60000);
    if (tick && await f.has('.banner--warn input[type=checkbox]')) await f.click('.banner--warn input[type=checkbox]');
    await f.click('[data-testid=setup]');
    await b.waitFor(t, `!!document.querySelector('.hc-layout')`, `chat opens (${what})`, 120000);
  };
  f.say = async (text) => { await f.fill('.hc-composer textarea', text); await f.click('.hc-send'); };
  f.newChat = async (addr) => {
    await b.ev(t, `(location.hash = '#/new', true)`);
    await b.waitFor(t, `!!document.querySelector('.hc-page input[type=email]')`, 'new chat');
    await f.fill('.hc-page input[type=email]', addr);
    await f.click('.hc-page button[type=submit]');
    await b.waitFor(t, `!!document.querySelector('.hc-composer')`, `the thread with ${addr}`, 60000);
  };
  return f;
};

const installWeb = (dir) => {
  sh('rsync', ['-rl', '--delete', '--rsync-path=sudo rsync', `${dir}/`, `${HOST}:/usr/share/hearth/chat-web/`]);
  ssh('sudo chmod -R a+rX /usr/share/hearth/chat-web; sudo systemctl restart hearth-chat; for i in $(seq 1 40); do ss -tln | grep -q :8089 && break; sleep 1; done; sleep 4');
};
// OLDWEB=<a worktree of the release-1 client>: its bundle is put on the sandbox first, so the upgrade is proven whatever was there
if (process.env.OLDWEB) {
  const old = fs.mkdtempSync(path.join(os.tmpdir(), 'hc-oldweb-'));
  sh(path.join(process.env.OLDWEB, 'contrib/chat-web/build.sh'), [old]);
  installWeb(old);
}
const A = await newBrowser();
let B = null;
try {
  const before = ssh('cat /usr/share/hearth/chat-web/VERSION').trim();
  console.log(`# sandbox web client before: ${before}`);

  // ---- 1. the release-1 client (four words), if it is the one installed --------------------------------------------------------
  await A.login(ANN, pw('sann'));
  if (/chat-web 2/.test(before) && await A.has('.hc-setup, .hc-reset')) {
    if (await A.has('.hc-reset')) { await A.click('[data-testid=reset-button]'); }
    await A.b.waitFor(A.t, `!!document.querySelector('[data-testid=words]')`, 'the release-1 four words', 60000);
    const w = (await A.txt('[data-testid=words]')).trim();
    if (await A.has('.hc-setup .banner--warn input[type=checkbox]')) await A.click('.hc-setup .banner--warn input[type=checkbox]');
    await A.click('[data-testid=saved]');
    await A.fill('.hc-ceremony input.form-input', w);
    await A.click('.hc-ceremony button[type=submit]');
    await A.b.waitFor(A.t, `!!document.querySelector('.hc-ready')`, 'release-1 ready', 120000);
    await A.click('[data-testid=open]');
    await A.b.waitFor(A.t, `!!document.querySelector('.hc-layout')`, 'release-1 chat', 60000);
    check(true, 'before: the release-1 client set chat up with four words on the real relay');
    const old = await A.idb();
    check(old.some((d) => d.records > 0 && d.epoch !== null), `the browser holds a words-locked store (${JSON.stringify(old)})`);
  } else console.log('# the release-1 client is not installed (or ann already has a store): the upgrade part is skipped');

  // ---- 2. install this worktree and its web client ------------------------------------------------------------------------------
  console.log(`# dev-push: ${sh(path.join(path.dirname(WT), 'dev-push.sh'), [WT, HOST]).split('\n').slice(-3).join(' | ').slice(0, 240)}`);
  const web = fs.mkdtempSync(path.join(os.tmpdir(), 'hc-web-'));
  sh(path.join(WT, 'contrib/chat-web/build.sh'), [web]);
  installWeb(web);
  console.log(`# sandbox web client after: ${ssh('cat /usr/share/hearth/chat-web/VERSION').trim()}`);
  console.log(`# ${ssh('sudo hearth chat reset-status').trim().replace(/\n/g, ' | ')}`);
  const epoch0 = Number(psql('select max(epoch) from chat.reset_epochs'));

  // ---- the same browser, the new client ---------------------------------------------------------------------------------------------
  await A.b.nav(A.t, `https://chat.${REALM}/`);
  await A.b.waitFor(A.t, `!!document.querySelector('.hc-reset, .hc-setup, .hc-layout')`, 'the page after the upgrade', 90000);
  if (await A.has('.hc-reset')) {
    check((await A.txt('.hc-reset')).includes('Chat has been reset. Set it up again.'), 'the browser with a words-locked store: "Chat has been reset. Set it up again."');
    const wiped = await A.idb();
    check(wiped.every((d) => d.records === 0 && d.keys === 0), `the old store and key were erased (${JSON.stringify(wiped)})`);
    await A.b.shot(A.t, path.join(shots, 'real-reset.png'));
    await A.click('[data-testid=reset-button]');
  }
  await A.b.waitFor(A.t, `!!document.querySelector('[data-testid=setup]')`, 'the one button', 60000);
  await A.b.shot(A.t, path.join(shots, 'real-setup.png'));
  const sc = (await A.txt('.hc-setup')).replace(/\s+/g, ' ');
  check(sc.includes('Private chat') && sc.includes('Only the people in a chat can read it. Not even') && !(await A.has('input[type=password]')) && !(await A.has('[data-testid=words]')), 'the first screen: Private chat, one sentence, one button; no words, no password field');
  await A.oneClick('ann', { tick: true });
  check(true, 'ann: ONE click and chat is open (registered with the real relay)');
  const s1 = await A.idb();
  check(s1.some((d) => d.epoch === epoch0 && d.records > 0 && d.wrapped && d.wrapped.extractable === false && d.wrapped.ct === 48), `epoch ${epoch0} recorded; the device key is wrapped (48 bytes) under a non-extractable key (${JSON.stringify(s1)})`);
  await A.b.reload(A.t);
  await A.b.waitFor(A.t, `!!document.querySelector('.hc-layout, .hc-setup, .hc-reset')`, 'after reload', 60000);
  check(await A.has('.hc-layout'), 'a reload opens chat by itself: nothing typed');
  const devs = psql("select count(*) from chat.devices where revoked_at is null and account_id = (select account_id from identity.accounts where email = '" + ANN + "')");
  check(devs === '1', `ann has exactly one live chat device on the server (${devs})`);

  // ---- 3. bob (a second browser): one click; messages both ways ----------------------------------------------------------------------
  B = await newBrowser();
  await B.login(BOB, pw('sbob'));
  if (await B.has('.hc-reset')) await B.click('[data-testid=reset-button]');
  await B.oneClick('bob', { tick: true });
  check(true, 'bob: ONE click, chat open');
  await A.newChat(BOB);
  await A.say(`hello bob ${CANARY}`);
  await B.b.activate(B.t);
  await B.b.ev(B.t, `(location.hash = '#/requests', true)`);
  await B.b.waitFor(B.t, `!!document.querySelector('.hc-conv')`, 'bob\'s request', 60000);
  await B.click('.hc-conv');
  await B.b.waitFor(B.t, `document.querySelector('.hc-msgs')?.innerText.includes(${JSON.stringify(CANARY)})`, 'bob reads ann', 60000);
  await B.b.ev(B.t, `([...document.querySelectorAll('.hc-request button')].find((x) => x.textContent.includes('Accept')).click(), true)`);
  await B.b.waitFor(B.t, `!document.querySelector('.hc-request') && !!document.querySelector('.hc-composer')`, 'accepted');
  await B.say('hi ann, bob here');
  await A.b.activate(A.t);
  await A.b.waitFor(A.t, `document.querySelector('.hc-msgs')?.innerText.includes('hi ann, bob here')`, 'ann reads bob', 60000);
  check(true, 'ann <-> bob: a request accepted, messages both ways between two browsers on the real relay');

  // ---- the terminal: cat, no tty ---------------------------------------------------------------------------------------------------------
  const login = sshRaw(`${TERM}; python3 -m hearth_cli.cli login --api https://api.${REALM} --ca /etc/hearth/tls/ca.crt ${CAT} < ~/vproof/pw-cat >/dev/null 2>&1; echo "rc=$?"`);
  check(rc(login) === 0, 'cat: signed in with hearth-cli on the sandbox');
  const st0 = term('chat setup --label "proof terminal"');
  check(rc(st0) === 0 && !/four words|passcode|PIN/i.test(st0.stdout + st0.stderr), `cat: chat setup over ssh WITHOUT a tty asked nothing (rc ${rc(st0)})`);
  console.log(`# ${(st0.stdout + st0.stderr).replace(/\s+/g, ' ').slice(0, 400)}`);
  const key = ssh('ls -l ~/vproof/data/hearth-chat/*/*/device.key 2>&1 | cut -c1-10,40-').trim();
  check(/^-rw-------/.test(key), `the device key is a 0600 file (this sandbox has no keyring): ${key.split('\n')[0].slice(0, 120)}`);
  const status = JSON.parse(term('-j chat status').stdout.split('\n').find((l) => l.startsWith('{')));
  check(status.set_up && status.format === 3 && status.device_key === 'file' && !status.locked, `status is honest: ${JSON.stringify({ format: status.format, device_key: status.device_key, set_up: status.set_up })}`);
  const uns = term('chat unlock');
  check(rc(uns) === 0 && /no lock|nothing to unlock/.test(uns.stderr + uns.stdout), 'chat unlock: a note, exit 0');
  await A.newChat(CAT);
  await A.say(`hello cat ${CANARY}`);
  let g = null;
  for (let i = 0; i < 20 && !g; i++) {
    const r = term('-j chat requests');
    const o = r.stdout.split('\n').filter((l) => l.startsWith('{')).map((l) => JSON.parse(l)).find((x) => x.conversation);
    if (o) g = o.conversation; else await sleep(1500);
  }
  check(!!g, 'cat (terminal) has the request from ann');
  check(rc(term(`chat accept ${g}`)) === 0, 'cat accepts it');
  const rd = term(`chat read ${g}`);
  check(rd.stdout.includes(CANARY), 'the terminal reads ann\'s message (no passcode, no tty)');
  const snd = sshRaw(`${TERM}; python3 -m hearth_cli.cli chat send ${g} - < /dev/stdin; echo "rc=$?"`, 'hello ann, cat in the terminal');
  check(rc(snd) === 0, 'the terminal sends a reply');
  await A.b.waitFor(A.t, `document.querySelector('.hc-msgs')?.innerText.includes('cat in the terminal')`, 'ann reads the terminal', 60000);
  check(true, 'ann (web) <-> cat (terminal): messages both ways on the real relay');
  await A.b.shot(A.t, path.join(shots, 'real-thread.png'));

  // ---- 4. a second reset on the server ----------------------------------------------------------------------------------------------------------
  const nextEpoch = epoch0 + 1;
  psql(`begin; insert into chat.reset_epochs (epoch, note) values (${nextEpoch}, 'proof: a reset'); delete from chat.links; delete from chat.groups; delete from chat.devices; delete from chat.identities; commit;`);
  await A.b.reload(A.t);
  await A.b.waitFor(A.t, `!!document.querySelector('.hc-reset')`, 'the reset screen again', 90000);
  check(true, `epoch ${nextEpoch}: ann's browser shows "Chat has been reset. Set it up again."`);
  const w2 = await A.idb();
  check(w2.every((d) => d.records === 0 && d.keys === 0), `and erased its store and wrapped key (${JSON.stringify(w2)})`);
  await A.click('[data-testid=reset-button]');
  await A.oneClick('ann again');
  const s2 = await A.idb();
  check(s2.some((d) => d.epoch === nextEpoch), `ann set up again with one click under epoch ${nextEpoch} (${JSON.stringify(s2)})`);
  const r5 = term('chat ls');
  check(rc(r5) === 5 && /Chat has been reset\. Set it up again\./.test(r5.stderr + r5.stdout), `the terminal is told: exit ${rc(r5)}, "Chat has been reset. Set it up again."`);
  check(ssh('ls ~/vproof/data/hearth-chat/*/*/ 2>&1; ls ~/vproof/data/hearth-chat/*/*/device.key 2>&1 | head -1').includes('No such file'), 'and its chats and key file were erased');
  const again = term('chat setup --label "proof terminal"');
  check(rc(again) === 0, 'the terminal sets up again, asking nothing');

  // ---- 5. the canary in no row of the chat schema ----------------------------------------------------------------------------------------
  const tables = psql("select table_name from information_schema.tables where table_schema = 'chat' and table_type = 'BASE TABLE'").split('\n').filter(Boolean);
  let hits = 0, rows = 0;
  for (const tb of tables) {
    const dump = psql(`select row_to_json(t)::text from chat.${tb} t`);
    rows += dump ? dump.split('\n').length : 0;
    if (dump.includes(CANARY) || dump.includes('hello ann, cat in the terminal') || dump.includes('hi ann, bob here')) hits++;
  }
  check(hits === 0, `the canary and the messages are in none of the ${tables.length} chat tables (${rows} rows read; the server holds ciphertext only)`);
  const errs = A.b.console.filter((c) => c.level === 'error' && !/favicon/i.test(c.text) && !/wss:\/\//.test(c.text));
  check(errs.length === 0, `no console errors in ann's browser (${errs.map((e) => e.text).join(' | ').slice(0, 200)})`);
} catch (e) {
  console.log(`FAILED: ${e.message}`);
  failures++;
  try { const [x] = await A.b.tabs(); await A.b.shot(x, path.join(shots, 'real-failure.png')); console.log('TAB:', (await A.b.ev(x, 'document.body.innerText.slice(0, 1500)'))); } catch { /* none */ }
} finally {
  await A.b.quit();
  if (B) await B.b.quit();
}
console.log(failures ? `${failures} FAILED` : 'all ok');
process.exit(failures ? 1 : 0);
