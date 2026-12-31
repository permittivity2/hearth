// src/passcode.js against hearth-chat-store's own vectors (passcode.rs tests): the web rules, the names, the
// strength estimate the store computes, the shuffle.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ANIMALS, WEB_RULES, problem, canonical, estimateBits, strength, shuffle, animalLabel } from '../src/passcode.js';

test('the 24 animals in the core\'s order, with labels', () => {
  assert.equal(ANIMALS.length, 24);
  assert.equal(ANIMALS[10], 'water-buffalo'); assert.equal(ANIMALS[19], 'black-bear'); assert.equal(ANIMALS[23], 'frog');
  assert.equal(animalLabel('camel-spider'), 'Camel spider');
});
test('the browser\'s minimums (Rules::web)', () => {
  assert.deepEqual(WEB_RULES, { minPin: 6, minPassphrase: 12, minAnimals: 9, maxAnimals: 10 });
  assert.match(problem('pin', '12345'), /6 digits/); assert.match(problem('pin', '12345a'), /digits only/); assert.equal(problem('pin', '402917'), null);
  assert.match(problem('passphrase', 'eleven char'), /12/); assert.equal(problem('passphrase', 'twelve chars'), null);
  assert.match(problem('animals', ANIMALS.slice(0, 8)), /at least 9/);
  assert.equal(problem('animals', ANIMALS.slice(0, 9)), null);
  assert.match(problem('animals', ANIMALS.slice(0, 11)), /at most 10/);
  assert.match(problem('animals', ['dog', 'dog', ...ANIMALS.slice(2, 9)]), /at most once/);
  assert.equal(canonical('animals', ['dog', 'cat']), 'dog,cat');
  assert.equal(canonical('passphrase', 'café au lait!'), 'café au lait!', 'passphrases in NFC');
});
test('the strength estimate is the store\'s (estimate_bits)', () => {
  assert.ok(Math.abs(estimateBits('animals', ANIMALS.slice(0, 7)) - 30.70) < 0.01);
  assert.ok(Math.abs(estimateBits('animals', ANIMALS.slice(0, 10)) - 42.69) < 0.01);
  assert.ok(Math.abs(estimateBits('pin', '402917') - 19.93) < 0.01);
  for (const p of ['000000', '123456', '987654', '121212']) assert.ok(estimateBits('pin', p) < 10, p);
  assert.ok(estimateBits('passphrase', 'aaaaaaaaaaaa') < 20);
  const words = estimateBits('passphrase', 'correct horse battery staple');
  assert.ok(words > 45 && words < 52, String(words));
  assert.ok(estimateBits('passphrase', 'Tr0ub4dor&3-xQ!') > 70);
  assert.equal(strength(10).level, 'weak'); assert.equal(strength(50).level, 'strong');
});
test('the shuffle is a permutation and moves', () => {
  const a = shuffle(24), b = shuffle(24);
  assert.deepEqual([...a].sort((x, y) => x - y), [...Array(24).keys()]);
  assert.notDeepEqual(a, b);
});
