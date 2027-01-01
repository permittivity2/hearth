// src/passcode.js (strict): the animals in the core's order, exactly ten, the shuffle. The words are the core's (strict.test.mjs).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ANIMALS, WEB_RULES, KINDS, problem, canonical, shuffle, animalLabel } from '../src/passcode.js';

test('the 24 animals in the core\'s order, with labels', () => {
  assert.equal(ANIMALS.length, 24);
  assert.equal(ANIMALS[10], 'water-buffalo'); assert.equal(ANIMALS[19], 'black-bear'); assert.equal(ANIMALS[23], 'frog');
  assert.equal(animalLabel('camel-spider'), 'Camel spider');
});
test('strict: words, or exactly ten animals; a PIN or a passphrase is not a kind any more', () => {
  assert.deepEqual(KINDS, ['words', 'animals']);
  assert.deepEqual(WEB_RULES, { animals: 10 });
  assert.match(problem('animals', ANIMALS.slice(0, 9)), /exactly 10/);
  assert.equal(problem('animals', ANIMALS.slice(0, 10)), null);
  assert.match(problem('animals', ANIMALS.slice(0, 11)), /exactly 10/);
  assert.match(problem('animals', ['dog', 'dog', ...ANIMALS.slice(2, 10)]), /at most once/);
  assert.equal(canonical('animals', ['dog', 'cat']), 'dog,cat');
});
test('the shuffle is a permutation and moves', () => {
  const a = shuffle(24), b = shuffle(24);
  assert.deepEqual([...a].sort((x, y) => x - y), [...Array(24).keys()]);
  assert.notDeepEqual(a, b);
});
