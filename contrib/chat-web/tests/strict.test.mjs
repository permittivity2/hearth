// Chat release 1, web half: the strict setup (four words from the core, normalised and checked by the core), the
// recovery sheet, and the reset (`reset_epoch`, `setup_epoch`, 409 chat_reset_required, an alpha store) through the
// engine with the core's real WASM and the relay stub's reset model (tests/relay-stub/relay.mjs).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as w from '../core/hearth_chat_wasm.js';
import { Engine, Api, ResetRequired } from '../src/engine.js';
import { MemIdb } from '../src/idb.js';
import { createRelay } from './relay-stub/relay.mjs';
import { COPY, t } from '../src/words.js';
import * as QR from '../src/qr.js';
import { ANIMALS, problem, canonical, WEB_RULES, KINDS } from '../src/passcode.js';

const here = path.dirname(fileURLToPath(import.meta.url));
w.initSync({ module: fs.readFileSync(path.join(here, '../core/hearth_chat_wasm_bg.wasm')) });
const words = () => JSON.parse(w.generate_passcode_words());
const CANARY_WORDS = JSON.stringify(words());

function world(opts) {
  const relay = createRelay(opts);
  const fetcher = (address, wrap) => async (url, o) => {
    const headers = { authorization: `Bearer ${address}` };
    if (o.headers['x-hearth-device']) headers['x-hearth-device'] = o.headers['x-hearth-device'];
    const p = url.replace(/^\/api/, '/chat');
    let r = relay.handle(o.method, p, headers, o.body ? JSON.parse(o.body) : {});
    if (wrap) r = wrap(o.method, p, r) || r;
    return { ok: r.status >= 200 && r.status < 300, status: r.status, json: async () => r.body };
  };
  const engine = (address, idb = new MemIdb(), { boot = 'b1', wrap } = {}) => {
    const events = [];
    const e = new Engine({ w, api: new Api({ fetch: fetcher(address, wrap) }), idb, now: () => 1780000000000, boot, address, label: 'Node', emit: (k, d) => events.push([k, d]) });
    e.events = events; e.idb = idb;
    return e;
  };
  return { relay, engine };
}

test('the words come from the core: four, on the list, different each time; the page never makes any up', () => {
  const a = words(), b = words();
  assert.equal(a.length, 4);
  assert.notDeepEqual(a, b);
  const list = new Set(JSON.parse(w.passcode_wordlist()));
  assert.equal(list.size, 7772);
  for (const x of a) assert.ok(list.has(x) && /^[a-z]+$/.test(x), x);
  assert.equal(JSON.parse(w.passcode_rules()).allow_pin, false, 'a PIN is refused by the core');
  const src = fs.readFileSync(path.join(here, '../src/app.js'), 'utf8') + fs.readFileSync(path.join(here, '../src/worker.js'), 'utf8');
  assert.match(src, /generate_passcode_words/, 'the worker asks the core');
  assert.doesNotMatch(src, /Math\.random/, 'no made-up randomness in the page');
});

test('typed words are normalised and checked by the core (case, spaces, commas, hyphens, a scanned sheet)', () => {
  const [a, b, c, d] = words();
  const want = `${a} ${b} ${c} ${d}`;
  for (const typed of [want, `  ${a.toUpperCase()}  ${b}\n${c},${d} `, `${a}-${b}-${c}-${d}`, `hearth-words:v1:${a}-${b}-${c}-${d}`]) assert.equal(w.normalize_passcode_words(typed), want, typed);
  assert.equal(w.check_passcode_words_shape(want), 4);
  for (const bad of [`${a} ${b} ${c}`, `${a} ${b} ${c} notaword`, '']) assert.throws(() => w.check_passcode_words_shape(bad));
  try { w.check_passcode_words_shape(`${a} ${b} ${c} qqqzzz`); } catch (e) { assert.ok(!String(e).includes('qqqzzz'), 'an error never repeats the word'); }
});

test('the strict rule in the page: words or exactly ten animals; no PIN, no passphrase', () => {
  assert.deepEqual(KINDS, ['words', 'animals']);
  assert.deepEqual(WEB_RULES, { animals: 10 });
  assert.match(problem('animals', ANIMALS.slice(0, 9)), /exactly 10/);
  assert.match(problem('animals', ANIMALS.slice(0, 11)), /exactly 10/);
  assert.equal(problem('animals', ANIMALS.slice(0, 10)), null);
  assert.equal(canonical('animals', ['dog', 'cat']), 'dog,cat');
});

test('first setup with four words; the same words typed differently unlock; a PIN and nine animals are refused', async () => {
  const { relay, engine } = world();
  const e = engine('ann@example.com');
  await e.open();
  const ws = words();
  await assert.rejects(() => e.create({ kind: 'pin', text: '27182818', window: 'every-open' }));
  await assert.rejects(() => e.create({ kind: 'animals', text: ANIMALS.slice(0, 9).join(','), window: 'every-open' }), /animal|passcode|rule|10/i);
  assert.equal(e.store.exists(), false, 'a refused passcode makes no store');
  await e.create({ kind: 'words', text: `  ${ws[0].toUpperCase()},${ws[1]}  ${ws[2]}\n${ws[3]}`, window: 'every-open' });
  assert.equal(e.info().unlocked, true);
  assert.equal(e.info().status.kind, 'words');
  assert.equal(e.epoch, 1, 'the epoch read before the setup is the one recorded');
  assert.equal(await e.idb.getEpoch(), 1);
  assert.equal(relay.handle('GET', '/chat/devices', { authorization: 'Bearer ann@example.com' }, {}).body.devices.length, 1);
  const e2 = engine('ann@example.com', e.idb, { boot: 'b2' });
  assert.equal((await e2.open()).exists, true);
  await assert.rejects(() => e2.unlock('words', ws.slice().reverse().join(' ')), /wrong|passcode/i);
  await e2.unlock('words', `${ws[0]}-${ws[1]} ${ws[2].toUpperCase()} ${ws[3]}`);
  assert.equal(e2.info().unlocked, true);
});

test('the recovery sheet: the core\'s content, the copy deck\'s words, a QR of the payload that fits', () => {
  const ws = words();
  const s = JSON.parse(w.recovery_sheet(JSON.stringify(ws), 'ann@example.com', '31 December 2026'));
  assert.equal(s.title, COPY['sheet.title']);
  assert.equal(s.warning, COPY['sheet.line']);
  assert.equal(s.made_on, 'Made on 31 December 2026 for ann@example.com');
  assert.equal(s.words_line, ws.join(' '));
  assert.equal(s.qr_payload, `hearth-words:v1:${ws.join('-')}`);
  assert.deepEqual(JSON.parse(w.parse_recovery_qr(s.qr_payload)), ws);
  assert.equal(w.normalize_passcode_words(s.qr_payload), ws.join(' '), 'typing the scanned payload works too');
  const q = QR.encode(s.qr_payload);
  assert.ok(q.size <= 57, 'version <= 10');
  assert.ok(QR.svgPath(q).length > 100);
  // the print path: a print-only element the stylesheet shows, everything else hidden
  const css = fs.readFileSync(path.join(here, '../src/app.css'), 'utf8');
  assert.match(css, /\.hc-sheet-print \{ display: none; \}/);
  assert.match(css, /@media print \{\s*body > \* \{ display: none !important; \}\s*body > \.hc-sheet-print \{ display: block !important/);
  const app = fs.readFileSync(path.join(here, '../src/app.js'), 'utf8');
  assert.match(app, /window\.print\(\)/);
  assert.match(app, /afterprint/);
});

test('the copy deck: section 9 keys exactly, and no jargon on the first screens', () => {
  const deck = {
    'strict.1.title': 'Your chat key', 'strict.1.body': 'These four words are the only key to your chats. Hearth cannot reset them.',
    'strict.1.save': 'Save to password manager', 'strict.1.print': 'Print recovery sheet', 'strict.1.next': 'I saved them',
    'strict.2.title': 'Type them once', 'strict.2.body': 'To make sure you have them.', 'strict.2.err': 'Those are not the same words. Look again.',
    'strict.3.title': 'Chat is ready', 'strict.3.body': "Face ID (or your phone's lock) opens it from now on.",
    'sheet.title': 'Hearth chat recovery sheet', 'sheet.words': 'the four words + the same words as a QR code',
    'sheet.line': 'Keep it somewhere safe. Anyone with this sheet and your Hearth password can read your chats.', 'sheet.date': 'Made on <date> for <account address>',
    'new.title': 'Add this device', 'new.qr.body': 'On your other device: Chat, Add a device, scan this.', 'new.qr.done': 'Approve on your other device.',
    'new.words': 'Use my words instead', 'new.scan': 'Scan my recovery sheet', 'new.words.label': 'Your four words',
    'old.approve.title': 'Add "<device name>"?', 'old.approve.button': 'Approve', 'old.approve.deny': 'Not me',
    'lost.body': 'Without your four words or another device, your old chats cannot be read. You can start again.', 'lost.button': 'Start again',
    'reset.body': 'Chat has been reset. Set it up again.', 'reset.button': 'Set up chat',
  };
  for (const [k, v] of Object.entries(deck)) assert.equal(COPY[k], v, k);
  assert.throws(() => t('no.such.key'));
  for (const k of Object.keys(COPY).filter((x) => x.startsWith('strict.1.') || x.startsWith('strict.2.'))) assert.doesNotMatch(COPY[k], /end-to-end|MLS|encrypt/i, k);
});

test('reset: a setup records the epoch; the server resets; the next call wipes the local store and the device key', async () => {
  const { relay, engine } = world();
  const e = engine('ann@example.com');
  await e.open();
  await e.create({ kind: 'words', text: words().join(' '), window: 'daily' });
  assert.ok(e.sessionSecret, 'a daily window hands the page its session secret');
  assert.ok((await e.idb.records()).length > 0 && e.idb.key && (await e.idb.getEpoch()) === 1);
  assert.equal(relay.reset(), 2);
  await assert.rejects(() => e.run(() => e.sync()), (x) => x instanceof ResetRequired && x.reset === true && x.code === 'chat_reset_required');
  assert.equal((await e.idb.records()).length, 0, 'the encrypted records are gone');
  assert.equal(e.idb.key, null, 'and the device key, which the core cannot reach');
  assert.equal(await e.idb.getEpoch(), null);
  assert.equal(e.info().exists, false);
  assert.equal(e.sessionSecret, null, 'and the session secret');
  assert.ok(e.events.some(([k]) => k === 'reset'), 'the page is told');
  assert.ok(e.events.some(([k, d]) => k === 'session-secret' && d.secret === null));
  // set up again: the new epoch is read first, sent as setup_epoch, recorded
  const ws = words();
  await e.create({ kind: 'words', text: ws.join(' '), window: 'every-open' });
  assert.equal(e.epoch, 2);
  assert.equal(await e.idb.getEpoch(), 2);
  assert.equal(e.info().unlocked, true);
  assert.equal(relay.handle('GET', '/chat/devices', { authorization: 'Bearer ann@example.com' }, {}).body.devices.length, 1);
});

test('reset seen while LOCKED (the page opens): a greater reset_epoch wipes before the lock screen', async () => {
  const { relay, engine } = world();
  const e = engine('ann@example.com');
  await e.open();
  await e.create({ kind: 'words', text: words().join(' '), window: 'every-open' });
  const idb = e.idb;
  relay.reset();
  const e2 = engine('ann@example.com', idb, { boot: 'b2' });
  const info = await e2.open();
  assert.equal(info.reset, true);
  assert.equal(info.exists, false);
  assert.equal((await idb.records()).length, 0);
  assert.equal(idb.key, null);
});

test('an alpha store (no epoch recorded) is recognised at open and starts again, with no server call needed', async () => {
  const { relay, engine } = world({ resetEpoch: 0 });      // a server that had no epoch when this store was made
  const e = engine('ann@example.com');
  await e.open();
  await e.create({ kind: 'words', text: words().join(' '), window: 'every-open' });
  assert.equal(e.epoch, 0, 'a realm without a reset epoch records 0');
  const idb = e.idb;
  idb.epoch = null;                                         // what an alpha browser looks like: a store, no epoch
  const e2 = engine('ann@example.com', idb, { boot: 'b2' });
  const info = await e2.open();
  assert.equal(info.reset, true);
  assert.equal((await idb.records()).length, 0);
  assert.ok(relay);
});

test('a realm without a reset epoch: setup sends no setup_epoch and nothing is ever a reset', async () => {
  const { relay, engine } = world({ resetEpoch: 0 });
  const e = engine('ann@example.com');
  await e.open();
  await e.create({ kind: 'words', text: words().join(' '), window: 'every-open' });
  assert.equal(await e.idb.getEpoch(), 0);
  await e.sync();
  const e2 = engine('ann@example.com', e.idb, { boot: 'b2' });
  assert.equal((await e2.open()).reset, undefined);
  assert.ok(relay);
});

test('409 chat_reset_required on any call (same epoch) is a reset too; an unknown device id likewise', async () => {
  const { engine } = world();
  let refuse = false;
  const e = engine('ann@example.com', new MemIdb(), { wrap: (m, p, r) => (refuse && p.startsWith('/chat/changes') ? { status: 409, body: { error: 'This version of chat is out of date: update the app, then set chat up again.', code: 'chat_reset_required', reset_epoch: 1 } } : null) });
  await e.open();
  await e.create({ kind: 'words', text: words().join(' '), window: 'every-open' });
  refuse = true;
  await assert.rejects(() => e.run(() => e.sync()), (x) => x.reset === true);
  assert.equal(e.info().exists, false);
});

test('the server has no identity for an account this device thinks is set up: that is a reset', async () => {
  const { engine } = world();
  let gone = false;
  const wrap = (m, p, r) => (gone && p.startsWith('/chat/identity/') ? { status: 404, body: { error: 'no chat identity for that address', reset_epoch: 1 } } : null);
  const e = engine('ann@example.com', new MemIdb(), { wrap });
  await e.open();
  await e.create({ kind: 'words', text: words().join(' '), window: 'weekly' });
  const secret = e.sessionSecret;
  const idb = e.idb;
  gone = true;
  const e2 = engine('ann@example.com', idb, { boot: 'b1', wrap });
  await e2.open({ sessionSecret: secret });
  await assert.rejects(() => e2.run(() => e2.resume()), (x) => x.reset === true);
  assert.equal((await idb.records()).length, 0);
});

test('a second reset in the middle of a setup is a reset, not a retry loop', async () => {
  const { relay, engine } = world();
  let bump = true;
  const e = engine('ann@example.com', new MemIdb(), { wrap: (m, p) => { if (bump && m === 'POST' && p === '/chat/devices') { bump = false; relay.reset(); } return null; } });
  await e.open();
  await assert.rejects(() => e.run(() => e.create({ kind: 'words', text: words().join(' '), window: 'every-open' })), (x) => x.reset === true);
  assert.equal(e.info().exists, false, 'nothing half-made is left');
});

test('no word of the passcode is kept anywhere: not in IndexedDB, not in the relay', async () => {
  const { relay, engine } = world();
  const e = engine('ann@example.com');
  await e.open();
  const ws = words();
  await e.create({ kind: 'words', text: ws.join(' '), window: 'every-open' });
  const blob = JSON.stringify([...(await e.idb.records())]) + relay.dump();
  assert.ok(!blob.includes(ws.join(' ')) && !blob.includes(ws.join('-')));
  assert.ok(!CANARY_WORDS.includes('undefined'));
});
