// The web client's engine (src/engine.js) with the core's real WASM (core/, the reproducible CI build) through the
// core's relay stub, in Node: what the Worker does in the browser, minus the DOM. Three accounts, the passcode kinds,
// requests, messages both ways, replies, reactions, names, a group with add/leave/remove, safety numbers, the lock
// (wrong passcodes counted and delayed, the restart rule, the wipe), a passcode change, and the canary nowhere but on
// the clients.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as w from '../core/hearth_chat_wasm.js';
import { Engine, Api } from '../src/engine.js';
import { MemIdb } from '../src/idb.js';
import { createRelay } from './relay-stub/relay.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
w.initSync({ module: fs.readFileSync(path.join(here, '../core/hearth_chat_wasm_bg.wasm')) });

const CANARY = `HEARTH-PLAINTEXT-CANARY-web-${Date.now()}`;
const relay = createRelay();
const ANN_ANIMALS = 'dog,cat,gerbil,hamster,monkey,elephant,giraffe,penguin,badger,lion';
// four words as the CORE generates them (the page never makes any up): one set per person
const fresh = () => JSON.parse(w.generate_passcode_words()).join(' ');
const [BOB, CAT, DAN, WIPEW, BOB2, FAY, GUS, BOB3, WRONG] = Array.from({ length: 9 }, fresh);

// the page's fetch, answered by the stub in-process (the stub's bearer "token" is the address)
function fetcher(address) {
  return async (url, opts) => {
    const p = url.replace(/^\/api/, '/chat');
    const headers = { authorization: `Bearer ${address}` };
    if (opts.headers['x-hearth-device']) headers['x-hearth-device'] = opts.headers['x-hearth-device'];
    const r = relay.handle(opts.method, p, headers, opts.body ? JSON.parse(opts.body) : {});
    return { ok: r.status >= 200 && r.status < 300, status: r.status, json: async () => r.body };
  };
}
let clock = Date.UTC(2026, 11, 30, 12, 0, 0);
const now = () => clock;
function engine(address, idb = new MemIdb(), boot = 'boot-1') {
  const events = [];
  const e = new Engine({ w, api: new Api({ fetch: fetcher(address) }), idb, now, boot, address, label: 'Node test', emit: (t, d) => events.push([t, d]) });
  e.events = events;
  return e;
}

const people = {};

test('first use: three accounts, each a device with its own passcode kind', async () => {
  people.ann = engine('ann@example.com');
  await people.ann.open();
  assert.equal(people.ann.info().exists, false);
  assert.equal(await people.ann.existingIdentity(), false);
  await people.ann.create({ kind: 'animals', text: ANN_ANIMALS, window: 'every-open' });
  people.bob = engine('bob@example.com');
  await people.bob.open();
  await people.bob.create({ kind: 'words', text: BOB, window: 'daily' });
  people.cat = engine('cat@example.com');
  await people.cat.open();
  await people.cat.create({ kind: 'words', text: CAT, window: 'weekly' });
  for (const p of Object.values(people)) assert.equal(p.info().unlocked, true);
  assert.equal(await people.ann.existingIdentity(), true);
  assert.equal(people.ann.key.extractable, false, 'the device key is not extractable');
});

test('a first chat lands in Requests; accepting it; messages both ways, a reply, a reaction, a name', async () => {
  const { ann, bob } = people;
  await assert.rejects(() => ann.newConversation(['nobody@example.com']), /no one there can be reached/);
  const gid = await ann.newConversation(['bob@example.com']);
  people.gid = gid;
  await bob.sync();
  let list = bob.conversations();
  assert.equal(list.length, 1);
  assert.equal(list[0].request, true, 'a stranger\'s first chat is a request');
  assert.ok(!bob.thread(gid).messages.some((m) => /Warning/.test(m.text || '')), 'no warning: every member is on its signed device list');
  assert.ok(bob.events.some(([t, d]) => t === 'arrived' && d.count >= 1));
  await bob.answerRequest(gid, 'accept');
  assert.equal(bob.conversations()[0].request, false);

  clock += 60000;
  await ann.send(gid, `hello bob ${CANARY}`);
  await bob.sync();
  let t = bob.thread(gid);
  const hello = t.messages.find((m) => m.text === `hello bob ${CANARY}`);
  assert.ok(hello, 'bob reads ann\'s message');
  assert.equal(bob.conversations()[0].unread, 1);
  await bob.view(gid);
  assert.equal(bob.conversations()[0].unread, 0);

  clock += 60000;
  await bob.send(gid, 'hello ann', hello.id);
  await bob.react(gid, hello.id, '\u{1F44D}');
  await bob.rename(gid, 'Lunch crew');
  await ann.sync();
  t = ann.thread(gid);
  const reply = t.messages.find((m) => m.text === 'hello ann');
  assert.equal(reply.quote.text, `hello bob ${CANARY}`, 'the reply quotes ann\'s message');
  const mine = t.messages.find((m) => m.id === hello.id);
  assert.deepEqual(mine.reactions, { '\u{1F44D}': ['bob@example.com'] });
  assert.equal(t.title, 'Lunch crew');
  assert.equal(t.messages.filter((m) => m.state === 'sent' && m.mine).length, 1);
  assert.equal(ann.search('hello').length, 2, 'the device\'s own index finds both');
});

test('safety numbers agree; verified marks are the device\'s own', async () => {
  const { ann, bob } = people;
  const a = ann.safety('bob@example.com'), b = bob.safety('ann@example.com');
  assert.equal(a.number, b.number);
  assert.match(a.number, /^(\d{5} ){11}\d{5}$/);
  assert.equal(a.qr, `hcsn1:${a.number.replace(/ /g, '')}`);
  await ann.setVerified('bob@example.com', true);
  assert.equal(ann.safety('bob@example.com').verified, true);
  assert.equal(ann.thread(people.gid).idents['bob@example.com'].verified, true);
});

test('a group: add, leave (another member commits it), remove; at most 50 people', async () => {
  const { ann, bob, cat } = people;
  const gid = await ann.newConversation(['bob@example.com', 'cat@example.com'], 'Book club');
  await bob.sync(); await cat.sync();
  await cat.answerRequest(gid, 'accept');
  assert.equal(cat.thread(gid).title, 'Book club');
  assert.deepEqual(cat.thread(gid).people.sort(), ['ann@example.com', 'bob@example.com', 'cat@example.com']);
  await cat.send(gid, 'hi all');
  await ann.sync(); await bob.sync();
  assert.ok(bob.thread(gid).messages.some((m) => m.text === 'hi all'));
  await cat.leave(gid);
  await ann.sync();           // ann sees the leave and commits it
  await bob.sync(); await cat.sync();
  assert.deepEqual(bob.thread(gid).people.sort(), ['ann@example.com', 'bob@example.com']);
  assert.equal(cat.conversations().find((c) => c.gid === gid).active, false);
  await ann.add(gid, ['cat@example.com']);
  await bob.sync(); await cat.sync();
  assert.equal(cat.conversations().find((c) => c.gid === gid).active, true, 'a member who left can be added back (and reads on)');
  assert.ok(cat.thread(gid).messages.some((m) => m.text === 'hi all'), 'what it kept before leaving is still there');
  assert.deepEqual(bob.thread(gid).people.sort(), ['ann@example.com', 'bob@example.com', 'cat@example.com']);
  await ann.remove(gid, 'cat@example.com');
  await bob.sync(); await cat.sync();
  assert.deepEqual(bob.thread(gid).people.sort(), ['ann@example.com', 'bob@example.com']);
  assert.ok(bob.thread(gid).messages.some((m) => m.kind === 'system' && /cat@example.com left/.test(m.text)));
  // removed and added back while away: one sync, back in
  await ann.add(gid, ['cat@example.com']);
  await bob.sync(); await cat.sync();
  assert.equal(cat.conversations().find((c) => c.gid === gid).active, true);
  await ann.remove(gid, 'cat@example.com');
  await ann.add(gid, ['cat@example.com']);
  await bob.sync(); await cat.sync();
  assert.equal(cat.conversations().find((c) => c.gid === gid).active, true, 'removed and re-added while away: rejoined');
  await cat.send(gid, 'back again');
  await bob.sync();
  assert.ok(bob.thread(gid).messages.some((m) => m.text === 'back again'));
  const many = Array.from({ length: 50 }, (_, i) => `p${i}@example.com`);
  await assert.rejects(() => ann.newConversation(many), /50 people/);
});

test('message request settings: who may start, requests off', async () => {
  const { bob } = people;
  let s = await bob.settings();
  assert.deepEqual([s.whoMayStart, s.messageRequests], ['anyone', true]);
  s = await bob.setSettings({ whoMayStart: 'known', messageRequests: false });
  assert.deepEqual([s.whoMayStart, s.messageRequests], ['known', false]);
  const dan = engine('dan@example.com');
  await dan.open();
  await dan.create({ kind: 'words', text: DAN, window: 'every-open' });
  await assert.rejects(() => dan.newConversation(['bob@example.com']), /no one there can be reached/);
  await bob.setSettings({ whoMayStart: 'anyone', messageRequests: true });
});

test('the lock: reload, wrong passcodes counted with growing delays, the right one; the restart rule', async () => {
  const { ann, bob } = people;
  // ann: every open -- a reload always asks
  const a2 = engine('ann@example.com', ann.idb, 'boot-1');
  let info = await a2.open();
  assert.deepEqual([info.exists, info.unlocked, info.status.resumable, info.status.kind], [true, false, false, 'animals']);
  for (let i = 1; i <= 5; i++) {
    await assert.rejects(() => a2.unlock('animals', 'cat,dog,gerbil,hamster,monkey,elephant,giraffe,penguin,badger,lion'), /wrong|passcode/i);
  }
  info = a2.info();
  assert.equal(info.status.failed, 5);
  assert.equal(info.status.retry_in_ms, 30000, 'from the fifth wrong passcode a delay');
  await assert.rejects(() => a2.unlock('animals', ANN_ANIMALS), /try again/, 'refused during the delay, even the right one');
  const reloaded = engine('ann@example.com', ann.idb, 'boot-1');
  assert.equal((await reloaded.open()).status.failed, 5, 'a reload does not forget the count');
  clock += 31000;
  info = await a2.unlock('animals', ANN_ANIMALS);
  assert.equal(info.unlocked, true);
  assert.equal(info.status.failed, 0);
  assert.equal(a2.thread(people.gid).title, 'Lunch crew', 'the conversation came back from the encrypted store');

  // bob: once a day -- the same browser session reopens without the passcode, a restart never does
  const secret = bob.sessionSecret;
  assert.ok(secret, 'a daily unlock hands the page its session secret (the page keeps it in sessionStorage)');
  assert.ok(![...(await bob.idb.records())].some(([, v]) => v === secret), 'the secret is in none of the IndexedDB records');
  const noSecret = engine('bob@example.com', bob.idb, 'boot-1');
  assert.equal((await noSecret.open()).status.resumable, false, 'a reload without the session secret resumes nothing (core 0.1.2)');
  const b2 = engine('bob@example.com', bob.idb, 'boot-1');
  info = await b2.open({ sessionSecret: secret });
  assert.equal(info.status.resumable, true);
  await b2.resume();
  assert.equal(b2.info().unlocked, true);
  const b3 = engine('bob@example.com', bob.idb, 'boot-2');
  info = await b3.open();
  assert.equal(info.status.resumable, false, 'after a browser restart the passcode is asked');
  await assert.rejects(() => b3.resume());
  const b4 = engine('bob@example.com', bob.idb, 'boot-1');
  clock += 25 * 3600 * 1000;
  assert.equal((await b4.open()).status.resumable, false, 'past the day the passcode is asked');
  await b4.unlock('words', BOB);
  people.bob = b4;
  people.ann = a2;
});

test('changing the lock setting and the passcode keeps everything (the core\'s calls, no rebuild)', async () => {
  const { bob } = people;
  const before = bob.thread(people.gid).messages.length;
  const recsBefore = (await bob.idb.records()).length;
  assert.deepEqual(await bob.setLock({ window: 'weekly', wipeAfter: 10 }), { kind: 'words', window: 'weekly', wipeAfter: 10 });
  await assert.rejects(() => bob.changePasscode({ oldKind: 'words', oldText: WRONG, kind: 'animals', text: 'owl,frog,octopus,turkey,lion,snake,ant,scorpion,marmot,raccoon' }), /wrong|passcode/i);
  assert.equal(bob.info().status.failed, 1, 'a wrong current passcode counts like a wrong unlock');
  const s = await bob.changePasscode({ oldKind: 'words', oldText: BOB, kind: 'animals', text: 'owl,frog,octopus,turkey,lion,snake,ant,scorpion,marmot,raccoon' });
  assert.deepEqual(s, { kind: 'animals', window: 'weekly', wipeAfter: 10 });
  assert.ok(Math.abs((await bob.idb.records()).length - recsBefore) < 5, 'the store was not rebuilt');
  const b2 = engine('bob@example.com', bob.idb, 'boot-9');
  await b2.open();
  await assert.rejects(() => b2.unlock('words', BOB));
  await b2.unlock('animals', 'owl,frog,octopus,turkey,lion,snake,ant,scorpion,marmot,raccoon');
  assert.equal(b2.thread(people.gid).messages.length, before);
  assert.equal(b2.search('hello').length, 2, 'the search index is intact');
  await people.ann.send(people.gid, 'still there?');
  await b2.sync();
  assert.ok(b2.thread(people.gid).messages.some((m) => m.text === 'still there?'));
  // Lock now is lock_hard: the same session needs the passcode again
  const b3 = engine('bob@example.com', bob.idb, 'boot-9');
  const kept = b2.sessionSecret;
  assert.equal((await b3.open({ sessionSecret: kept })).status.resumable, true, 'weekly: the same session reopens without the passcode');
  await b2.lock();
  assert.equal(b2.sessionSecret, null, 'Lock now forgets the session secret');
  const b4 = engine('bob@example.com', bob.idb, 'boot-9');
  assert.equal((await b4.open({ sessionSecret: kept })).status.resumable, false, 'after Lock now, a reload in the same session asks for the passcode');
  await b4.unlock('animals', 'owl,frog,octopus,turkey,lion,snake,ant,scorpion,marmot,raccoon');
  people.bob = b4;
});

test('verified marks live in the core\'s trust store; an older build\'s marks are moved there once', async () => {
  const { ann } = people;
  assert.equal(ann.client.is_verified('bob@example.com'), true);
  assert.equal(JSON.parse(ann.client.trust_info('bob@example.com')).verified, true);
  assert.equal(ann.keysOf('verified').length, 0, 'no side store');
  await ann.setVerified('bob@example.com', false);
  const ident = ann.getJ('ident', 'bob@example.com');
  ann.putJ('verified', 'bob@example.com', { key: ident.key, at: 1 });   // what the earlier build kept
  await ann.persist();
  const a2 = engine('ann@example.com', ann.idb, 'boot-1');
  await a2.open();
  await a2.unlock('animals', ANN_ANIMALS);
  assert.equal(a2.client.is_verified('bob@example.com'), true, 'migrated');
  assert.equal(a2.keysOf('verified').length, 0, 'and the old namespace emptied');
  people.ann = a2;
});

test('wipe after N wrong passcodes erases the store on this browser', async () => {
  const e = engine('erin@example.com');
  await e.open();
  await e.create({ kind: 'words', text: WIPEW, window: 'every-open', wipeAfter: 5 });
  const e2 = engine('erin@example.com', e.idb);
  await e2.open();
  for (let i = 0; i < 4; i++) await assert.rejects(() => e2.unlock('words', WRONG));
  clock += 31000;
  await assert.rejects(() => e2.unlock('words', WRONG), /wiped|erased/i);
  assert.ok(e2.events.some(([t]) => t === 'wiped'));
  assert.equal(e2.info().exists, false);
  assert.equal((await e.idb.records()).length, 0, 'no record left in IndexedDB');
});

test('setting chat up again: old devices removed, skipped, shown apart, removed from a conversation (core 0.1.1)', async () => {
  const { ann } = people;
  const gid = people.gid;
  const relayDevices = (a) => relay.handle('GET', '/chat/devices', { authorization: `Bearer ${a}` }, {}).body.devices;
  const live = (a) => relayDevices(a).filter((d) => !d.revoked_at).map((d) => d.device_id);
  const oldBob = live('bob@example.com');
  assert.equal(oldBob.length, 1);
  // bob forgets chat on a browser (or uses a fresh profile) and sets it up again: a new identity; his old device goes
  const bob2 = engine('bob@example.com');
  await bob2.open();
  assert.equal(await bob2.existingIdentity(), true);
  await bob2.create({ kind: 'words', text: BOB2, window: 'every-open' });
  const nowBob = live('bob@example.com');
  assert.equal(nowBob.length, 1);
  assert.notEqual(nowBob[0], oldBob[0], 'only the new device is left on the relay');
  assert.ok(bob2.events.some(([t, d]) => t === 'stale-removed' && d.count === 1), 'the page is told');
  assert.equal(bob2.getJ('state', 'me').retireStale, false, 'done once');
  // ann: the new safety number, then bob's old device is an old one in their conversation, not a member
  await ann.sync();
  assert.equal(await ann.fetchTrust('bob@example.com'), 'changed');
  await ann.acceptIdentityChange('bob@example.com');
  let c = ann.conversations().find((x) => x.gid === gid);
  assert.equal(c.stale.length, 1);
  assert.equal(c.stale[0].address, 'bob@example.com');
  assert.ok(!c.people.includes('bob@example.com'), 'the member list is the member view');
  assert.equal(await ann.removeStale(gid), 1);
  c = ann.conversations().find((x) => x.gid === gid);
  assert.equal(c.stale.length, 0);
  assert.ok(ann.thread(gid).messages.some((m) => m.kind === 'system' && /removed old devices of bob@example.com/.test(m.text)));
  assert.equal(await ann.removeStale(gid), 0, 'nothing left to remove');
  await ann.add(gid, ['bob@example.com']);
  await bob2.sync();
  await ann.send(gid, 'welcome back');
  await bob2.sync();
  assert.ok(bob2.thread(gid).messages.some((m) => m.text === 'welcome back'), 'bob\'s new device reads on');
  // a third party who never met bob starts a chat: it works
  const fay = engine('fay@example.com');
  await fay.open();
  await fay.create({ kind: 'words', text: FAY, window: 'every-open' });
  const g2 = await fay.newConversation(['bob@example.com']);
  await fay.send(g2, 'hi bob');
  await bob2.sync();
  assert.ok(bob2.thread(g2).messages.some((m) => m.text === 'hi bob'));
  // a device registered but not on its account's list (left over, or never approved) is left out, said in one line
  const extra = relay.handle('POST', '/chat/devices', { authorization: 'Bearer cat@example.com' }, { label: 'old', kind: 'web', setup_epoch: relay.epoch() }).body.device_id;
  const extraClient = new w.ChatClient('cat@example.com', extra);
  relay.handle('POST', '/chat/keypackages', { authorization: 'Bearer cat@example.com', 'x-hearth-device': extra }, JSON.parse(extraClient.key_packages_body(2)));
  const g3 = await fay.newConversation(['cat@example.com']);
  assert.ok(fay.thread(g3).messages.some((m) => m.kind === 'system' && m.text === 'cat@example.com has an old device that was left out.'));
  // a person whose only device on the relay is not on their list: refused in plain words
  const gus = engine('gus@example.com');
  await gus.open();
  await gus.create({ kind: 'words', text: GUS, window: 'every-open' });
  const g1 = live('gus@example.com')[0];
  relay.handle('DELETE', `/chat/devices/${g1}`, { authorization: 'Bearer gus@example.com' }, {});
  const gx = relay.handle('POST', '/chat/devices', { authorization: 'Bearer gus@example.com' }, { label: 'x', kind: 'web', setup_epoch: relay.epoch() }).body.device_id;
  const gxClient = new w.ChatClient('gus@example.com', gx);
  relay.handle('POST', '/chat/keypackages', { authorization: 'Bearer gus@example.com', 'x-hearth-device': gx }, JSON.parse(gxClient.key_packages_body(2)));
  await assert.rejects(() => fay.newConversation(['gus@example.com']), /^Error: gus@example.com has not set chat up again on any current device\.$/);
  // the devices list shows no removed device
  assert.ok((await bob2.devices()).every((d) => d.id !== oldBob[0]));
  // someone who knew bob's old identity and has not accepted the new one is told that, not "no current device"
  const { cat } = people;
  await assert.rejects(() => cat.newConversation(['bob@example.com']), /bob@example.com's safety number changed/);

  // "Forget chat on this browser" while the realm cannot be reached: the device stays registered; setting chat up
  // again on the same browser removes it
  const before = live('bob@example.com');
  const realF = bob2.api.f;
  bob2.api.f = async (url, o) => (o.method === 'DELETE' ? Promise.reject(new Error('offline')) : realF(url, o));
  await bob2.forget();
  assert.deepEqual(live('bob@example.com'), before, 'the forgotten device is still on the relay');
  const bob3 = engine('bob@example.com', bob2.idb);
  await bob3.open();
  assert.equal(bob3.info().exists, false, 'nothing left on this browser');
  await bob3.create({ kind: 'words', text: BOB3, window: 'every-open' });
  const after = live('bob@example.com');
  assert.equal(after.length, 1);
  assert.ok(!before.includes(after[0]), 'set up again: only the new device is left');
  // the retry: a removal that fails at setup is done at the next unlock
  const extraBob = relay.handle('POST', '/chat/devices', { authorization: 'Bearer bob@example.com' }, { label: 'stray', kind: 'web' }).body.device_id;
  const me = bob3.getJ('state', 'me');
  me.retireStale = true; bob3.putJ('state', 'me', me); await bob3.persist();
  const bob4 = engine('bob@example.com', bob3.idb);
  await bob4.open();
  await bob4.unlock('words', BOB3);
  assert.ok(!live('bob@example.com').includes(extraBob), 'the next unlock finishes the removal');
});

test('nothing in clear: not in the relay\'s bytes, not in the IndexedDB records; present on the clients', async () => {
  assert.ok(people.bob.thread(people.gid).messages.some((m) => (m.text || '').includes(CANARY)), 'the canary is on the client (the test is not vacuous)');
  assert.equal(relay.dump().includes(CANARY), false, 'the relay holds no plaintext');
  assert.equal(relay.dump().includes('Lunch crew'), false, 'nor a conversation name');
  for (const p of [people.ann, people.bob]) {
    const recs = await p.idb.records();
    assert.ok(recs.length > 5);
    const all = recs.map(([n, v]) => n + Buffer.from(v, 'base64').toString('latin1')).join('');
    for (const s of [CANARY, 'Lunch crew', 'hello', 'bob@example.com', 'ann@example.com']) assert.equal(all.includes(s), false, `${s} not in the records`);
  }
});
