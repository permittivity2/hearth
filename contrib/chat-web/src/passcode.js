// The Hearth passcode on the web (hearth-chat-store's passcode.rs, Rules::web()): the three kinds, the browser's
// minimums, the strength estimate (a port of estimate_bits, for the line under the field; the store enforces the
// minimums itself) and the animal grid's names. Pure functions: no DOM, no storage (tests/passcode.test.mjs).

// The 24 animals in the core's fixed order: the canonical names are part of the key, never rename or reorder.
export const ANIMALS = [
  'dog', 'cat', 'gerbil', 'hamster', 'monkey', 'elephant', 'giraffe', 'penguin', 'badger', 'lion', 'water-buffalo', 'snake',
  'butterfly', 'ant', 'grasshopper', 'scorpion', 'raccoon', 'marmot', 'turkey', 'black-bear', 'camel-spider', 'octopus', 'owl', 'frog',
];

export function animalLabel(name) {
  const s = name.replace(/-/g, ' ');
  return s.charAt(0).toUpperCase() + s.slice(1);
}

// Rules::web(): the browser's device binding is weaker (a non-extractable WebCrypto key), so more animals are asked.
export const WEB_RULES = Object.freeze({ minPin: 6, minPassphrase: 12, minAnimals: 9, maxAnimals: 10 });

export const KINDS = ['pin', 'passphrase', 'animals'];

// What the person must fix, in words, or null when the store will take it.
export function problem(kind, value, rules = WEB_RULES) {
  if (kind === 'pin') {
    if (!/^[0-9]*$/.test(value)) return 'A PIN is digits only.';
    if (value.length < rules.minPin) return `A PIN has at least ${rules.minPin} digits.`;
    return null;
  }
  if (kind === 'passphrase') {
    const n = [...value.normalize('NFC')].length;
    if (n < rules.minPassphrase) return `A passphrase has at least ${rules.minPassphrase} characters.`;
    return null;
  }
  if (kind === 'animals') {
    if (!Array.isArray(value)) return 'Pick animals from the grid.';
    if (new Set(value).size !== value.length) return 'Each animal at most once.';
    if (value.some((a) => !ANIMALS.includes(a))) return 'Pick animals from the grid.';
    if (value.length < rules.minAnimals) return `Pick at least ${rules.minAnimals} animals, in an order you will remember.`;
    if (value.length > rules.maxAnimals) return `Pick at most ${rules.maxAnimals} animals.`;
    return null;
  }
  return 'Choose a kind of passcode.';
}

// The text the store parses (PasscodeKind::parse): a passphrase in NFC, animals as names joined by commas.
export function canonical(kind, value) {
  if (kind === 'animals') return value.join(',');
  if (kind === 'passphrase') return value.normalize('NFC');
  return value.trim();
}

// ---- the strength estimate: estimate_bits of passcode.rs, line for line ---------------------------------------------

function log2Perm(n, k) {
  let b = 0;
  for (let i = 0; i < k; i++) b += Math.log2(n - i);
  return b;
}

function pinBits(d) {
  const b = [...d].map((c) => c.charCodeAt(0));
  const n = b.length;
  if (!n) return 0;
  const digit = Math.log2(10);
  const lenBits = Math.log2(n);
  if (b.every((x) => x === b[0])) return digit + lenBits;
  let up = true, down = true;
  for (let i = 1; i < n; i++) {
    if ((b[i] + 10 - b[i - 1]) % 10 !== 1) up = false;
    if ((b[i - 1] + 10 - b[i]) % 10 !== 1) down = false;
  }
  if (up || down) return 2 * digit + lenBits;
  for (let p = 1; p < n; p++) {
    if (n % p !== 0) continue;
    let rep = true;
    for (let i = p; i < n; i++) if (b[i] !== b[i % p]) { rep = false; break; }
    if (rep) return p * digit + lenBits;
  }
  return n * digit;
}

function charBits(s) {
  let lower = false, upper = false, digit = false, symbol = false, other = false;
  for (const c of s) {
    if (/[a-z]/.test(c)) lower = true;
    else if (/[A-Z]/.test(c)) upper = true;
    else if (/[0-9]/.test(c)) digit = true;
    else if (c.codePointAt(0) < 128) symbol = true;
    else other = true;
  }
  const pool = 26 * lower + 26 * upper + 10 * digit + 33 * symbol + 100 * other;
  if (!pool) return 0;
  const per = Math.log2(pool);
  let bits = 0;
  let prev = null;
  for (const c of s) {
    const cp = c.codePointAt(0);
    bits += prev !== null && (prev === cp || Math.abs(prev - cp) === 1) ? 1 : per;
    prev = cp;
  }
  return bits;
}

function passphraseBits(s) {
  const words = s.split(/\s+/).filter(Boolean);
  if (words.length >= 3) return words.reduce((a, w) => a + Math.min(charBits(w), 12.9), 0);
  return charBits(s);
}

export function estimateBits(kind, value) {
  if (kind === 'animals') return log2Perm(ANIMALS.length, Math.min(Array.isArray(value) ? value.length : 0, ANIMALS.length));
  if (kind === 'pin') return pinBits(value);
  if (kind === 'passphrase') return passphraseBits(value.normalize('NFC'));
  return 0;
}

// The words for the strength line. The passcode is stretched by Argon2id and mixed with this browser's device key,
// so a copy of the store alone cannot be guessed at offline; the number says how hard guessing is on this browser.
export function strength(bits) {
  if (bits < 20) return { level: 'weak', words: 'weak' };
  if (bits < 30) return { level: 'fair', words: 'fair' };
  if (bits < 45) return { level: 'good', words: 'good' };
  return { level: 'strong', words: 'strong' };
}

// A uniformly random permutation of 0..n-1 (Fisher-Yates, rejection sampling: no modulo bias).
export function shuffle(n, random = (buf) => globalThis.crypto.getRandomValues(buf)) {
  const a = Array.from({ length: n }, (_, i) => i);
  const buf = new Uint32Array(1);
  for (let i = n - 1; i > 0; i--) {
    const range = i + 1;
    const limit = Math.floor(0x100000000 / range) * range;
    let r;
    do { random(buf); r = buf[0]; } while (r >= limit);
    const j = r % range;
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}
