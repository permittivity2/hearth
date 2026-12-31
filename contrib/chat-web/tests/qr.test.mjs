// The QR encoder (src/qr.js) against the standard's vectors, and every symbol read back by an independent reader
// written here (its own placement walk, format read, unmasking, de-interleaving and a Reed-Solomon syndrome check).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encode, reedSolomon, formatBits, versionBits, dataCapacity } from '../src/qr.js';

test('Reed-Solomon: the standard\'s 1-M example (HELLO WORLD)', () => {
  const data = [32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17];
  assert.deepEqual(reedSolomon(data, 10), [196, 35, 39, 119, 235, 215, 231, 226, 93, 23]);
});

test('format and version information: the standard\'s tables', () => {
  assert.equal(formatBits(0).toString(2).padStart(15, '0'), '101010000010010');   // M, mask 0
  assert.equal(formatBits(5).toString(2).padStart(15, '0'), '100000011001110');   // M, mask 5
  assert.equal(versionBits(7).toString(2).padStart(18, '0'), '000111110010010100');
  assert.equal(versionBits(10).toString(2).padStart(18, '0'), '001010010011010011');
});

test('capacities of level M', () => {
  assert.deepEqual([1, 2, 5, 7, 10].map(dataCapacity), [16, 28, 86, 124, 216]);
});

// ---- an independent reader --------------------------------------------------------------------------------------------
const EXP = [], LOG = [];
{ let x = 1; for (let i = 0; i < 255; i++) { EXP[i] = x; LOG[x] = i; x = (x << 1) ^ (x & 0x80 ? 0x11d : 0); x &= 0xff; } }
const gmul = (a, b) => (a && b ? EXP[(LOG[a] + LOG[b]) % 255] : 0);
function syndromesZero(block) {
  for (let i = 0; i < 64; i++) {
    let s = 0;
    for (const c of block) s = gmul(s, EXP[i % 255]) ^ c;
    if (i < 8 && s !== 0) return false;
  }
  return true;
}
const BLOCKS = { 1: [10, [[1, 16]]], 2: [16, [[1, 28]]], 3: [26, [[1, 44]]], 4: [18, [[2, 32]]], 5: [24, [[2, 43]]], 6: [16, [[4, 27]]],
  7: [18, [[4, 31]]], 8: [22, [[2, 38], [2, 39]]], 9: [22, [[3, 36], [2, 37]]], 10: [26, [[4, 43], [1, 44]]] };
function isFunction(x, y, size, version) {
  if ((x < 9 && y < 9) || (x >= size - 8 && y < 9) || (x < 9 && y >= size - 8)) return true;
  if (x === 6 || y === 6) return true;
  if (version >= 7 && ((x >= size - 11 && y < 6) || (y >= size - 11 && x < 6))) return true;
  const al = { 1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50] }[version];
  for (const a of al) for (const b of al) {
    if ((a === 6 && b === 6) || (a === 6 && b === al.at(-1)) || (a === al.at(-1) && b === 6)) continue;
    if (Math.abs(x - a) <= 2 && Math.abs(y - b) <= 2) return true;
  }
  return false;
}
function read(m) {
  const size = m.length, version = (size - 17) / 4;
  // format: the copy along the top-left, bits 14..0
  let f = 0;
  const pos = [[8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8], [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8]];
  pos.forEach(([x, y], i) => { if (m[y][x]) f |= 1 << i; });
  f ^= 0x5412;
  const level = f >> 13, mask = (f >> 10) & 7;
  const masks = [(x, y) => (x + y) % 2 === 0, (x, y) => y % 2 === 0, (x, y) => x % 3 === 0, (x, y) => (x + y) % 3 === 0,
    (x, y) => (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0, (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
    (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0, (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0];
  const bits = [];
  let up = true;
  for (let col = size - 1; col > 0; col -= 2) {
    if (col === 6) col--;
    for (let k = 0; k < size; k++) {
      const y = up ? size - 1 - k : k;
      for (const x of [col, col - 1]) if (!isFunction(x, y, size, version)) bits.push(m[y][x] !== masks[mask](x, y) ? 1 : 0);
    }
    up = !up;
  }
  const bytes = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8).join(''), 2));
  const [ec, groups] = BLOCKS[version];
  const lens = groups.flatMap(([n, k]) => Array(n).fill(k));
  const blocks = lens.map(() => []);
  let at = 0;
  for (let i = 0; i < Math.max(...lens); i++) lens.forEach((l, b) => { if (i < l) blocks[b].push(bytes[at++]); });
  for (let i = 0; i < ec; i++) blocks.forEach((b) => b.push(bytes[at++]));
  const ok = blocks.every(syndromesZero);
  const data = blocks.flatMap((b, i) => b.slice(0, lens[i]));
  const dbits = data.flatMap((b) => [...b.toString(2).padStart(8, '0')].map(Number));
  const take = (n) => parseInt(dbits.splice(0, n).join(''), 2);
  const modeBits = take(4);
  const len = take(version < 10 ? 8 : 16);
  const out = [];
  for (let i = 0; i < len; i++) out.push(take(8));
  return { level, mask, modeBits, ok, text: new TextDecoder().decode(new Uint8Array(out)), version };
}

test('every symbol reads back: the safety number, short and long texts, every mask', () => {
  const sn = 'hcsn1:' + '286313899227364622741462312772824570400841722835555454534536';
  for (const t of ['a', 'HELLO WORLD', sn, 'x'.repeat(100), 'ü'.repeat(60), 'z'.repeat(213)]) {
    for (let mask = -1; mask < 8; mask++) {
      const q = encode(t, mask);
      const r = read(q.modules);
      assert.equal(r.ok, true, `RS syndromes of ${t.length} bytes, mask ${mask}`);
      assert.equal(r.level, 0, 'level M');
      assert.equal(r.modeBits, 4, 'byte mode');
      assert.equal(r.text, t);
      if (mask >= 0) assert.equal(r.mask, mask);
    }
  }
  assert.equal(encode(sn).version, 5);
  assert.throws(() => encode('z'.repeat(214)));
});

test('the finder patterns and timing are where a scanner looks', () => {
  const q = encode('hello');
  const m = q.modules, n = q.size;
  for (const [cx, cy] of [[3, 3], [n - 4, 3], [3, n - 4]]) {
    assert.equal(m[cy][cx], true); assert.equal(m[cy - 2][cx], false); assert.equal(m[cy - 3][cx], true);
  }
  for (let i = 8; i < n - 8; i++) assert.equal(m[6][i], i % 2 === 0);
  assert.equal(m[n - 8][8], true, 'the dark module');
});
