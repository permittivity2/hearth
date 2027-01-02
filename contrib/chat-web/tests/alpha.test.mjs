// The alpha notice's words are one constant (the phone apps take them verbatim): this pins them.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ALPHA_NOTICE, ALPHA_LINK, ALPHA_PAGE } from '../src/alpha.js';

test('the alpha notice, word for word', () => {
  assert.equal(ALPHA_NOTICE, 'Hearth Chat is alpha software. Use it at your own risk: messages can be lost, and it can change or break without notice.');
  assert.equal(ALPHA_LINK, 'What does alpha mean?');
});
test('the alpha page says what may go wrong and what is already true', () => {
  const risks = ALPHA_PAGE.risks.items.join(' ');
  for (const w of ['lose the chat key this device keeps', 'reset', 'cannot bring them back', 'security review']) assert.ok(risks.includes(w), w);
  const facts = ALPHA_PAGE.facts.items.join(' ');
  for (const w of ['end-to-end encrypted', 'ciphertext']) assert.ok(facts.includes(w), w);
});
