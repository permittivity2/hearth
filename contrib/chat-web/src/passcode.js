// The Hearth passcode on the web, STRICT (chat release 1): four words the CORE generates (never made up here), or
// exactly ten animals from the grid as the optional alternative. No PIN, no passphrase. The words are checked, normalised
// and turned into the recovery sheet by the core (worker.js ops); this file keeps only what needs no core: the 24 animals
// in the core's fixed order, the animal rule, the canonical text for the animals, and the grid's shuffle.
// Pure functions: no DOM, no storage (tests/passcode.test.mjs).

// The 24 animals in the core's fixed order: the canonical names are part of the key, never rename or reorder.
export const ANIMALS = [
  'dog', 'cat', 'gerbil', 'hamster', 'monkey', 'elephant', 'giraffe', 'penguin', 'badger', 'lion', 'water-buffalo', 'snake',
  'butterfly', 'ant', 'grasshopper', 'scorpion', 'raccoon', 'marmot', 'turkey', 'black-bear', 'camel-spider', 'octopus', 'owl', 'frog',
];

export function animalLabel(name) {
  const s = name.replace(/-/g, ' ');
  return s.charAt(0).toUpperCase() + s.slice(1);
}

// The strict rule (the core's Rules::strict): exactly ten animals.
export const WEB_RULES = Object.freeze({ animals: 10 });

export const KINDS = ['words', 'animals'];

// What the person must fix about a pick of animals, in words, or null when the store will take it.
export function problem(kind, value) {
  if (kind === 'animals') {
    if (!Array.isArray(value)) return 'Pick animals from the grid.';
    if (new Set(value).size !== value.length) return 'Each animal at most once.';
    if (value.some((a) => !ANIMALS.includes(a))) return 'Pick animals from the grid.';
    if (value.length !== WEB_RULES.animals) return `Pick exactly ${WEB_RULES.animals} animals, in an order you will remember.`;
    return null;
  }
  return null; // words: the core checks the shape (check_passcode_words_shape) where the text is typed
}

// The text the store parses (PasscodeKind::parse): animals as names joined by commas; words as the core normalised them
// (the engine does that, it has the core).
export function canonical(kind, value) {
  if (kind === 'animals') return value.join(',');
  return String(value).trim();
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
