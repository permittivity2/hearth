"""A QR code encoder in the standard library alone (byte mode, error correction M, versions 1 to 10), for the safety
number's QR payload (`hcsn1:` and 60 digits, 66 bytes: version 5) shown in a terminal. ISO/IEC 18004: Reed-Solomon over
GF(256) with the polynomial 0x11d, the eight masks scored by the four penalty rules, the format bits BCH(15,5), the
version bits BCH(18,6) from version 7.

    matrix(text) -> list of rows of booleans (True = dark)
    lines(text)  -> the code as text, two rows per line in half blocks, with a quiet zone
"""

# per version 1..10, error correction M: (error correction codewords per block, [(blocks, data codewords each), ...])
_M = {1: (10, [(1, 16)]), 2: (16, [(1, 28)]), 3: (26, [(1, 44)]), 4: (18, [(2, 32)]), 5: (24, [(2, 43)]),
      6: (16, [(4, 27)]), 7: (18, [(4, 31)]), 8: (22, [(2, 38), (2, 39)]), 9: (22, [(3, 36), (2, 37)]),
      10: (26, [(4, 43), (1, 44)])}
_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42],
          9: [6, 26, 46], 10: [6, 28, 50]}
_EC_M_BITS = 0b00   # error correction level M in the format information

_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11d
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _gmul(a, b):
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _rs_generator(n):
    g = [1]
    for i in range(n):
        g = [a ^ _gmul(b, _EXP[i]) for a, b in zip(g + [0], [0] + g)]
    return g   # highest degree first (g[0] == 1)


def _rs_remainder(data, n):
    g = _rs_generator(n)
    rem = [0] * n
    for d in data:
        factor = d ^ rem[0]
        rem = rem[1:] + [0]
        for i in range(n):
            rem[i] ^= _gmul(g[i + 1], factor)
    return rem


def _capacity(v):
    return sum(b * d for b, d in _M[v][1])


def _codewords(data, v):
    """Data bits -> the final interleaved codewords of version v."""
    count_bits = 8 if v <= 9 else 16
    bits = [0, 1, 0, 0] + [int(c) for c in format(len(data), f"0{count_bits}b")]
    for byte in data:
        bits += [int(c) for c in format(byte, "08b")]
    cap = _capacity(v) * 8
    bits += [0] * min(4, cap - len(bits))
    bits += [0] * (-len(bits) % 8)
    words = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    k = 0
    while len(words) < _capacity(v):
        words.append((0xEC, 0x11)[k % 2])
        k += 1
    ec_len, groups = _M[v]
    blocks, i = [], 0
    for count, size in groups:
        for _ in range(count):
            blocks.append(words[i:i + size])
            i += size
    ecs = [_rs_remainder(b, ec_len) for b in blocks]
    out = []
    for k in range(max(len(b) for b in blocks)):
        out += [b[k] for b in blocks if k < len(b)]
    for k in range(ec_len):
        out += [e[k] for e in ecs]
    return out


def _bch_format(mask):
    data = (_EC_M_BITS << 3) | mask
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    return ((data << 10) | rem) ^ 0x5412


def _bch_version(v):
    rem = v
    for _ in range(12):
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
    return (v << 12) | rem


# the eight masks by row i and column j
_MASKS = [lambda i, j: (i + j) % 2 == 0, lambda i, j: i % 2 == 0, lambda i, j: j % 3 == 0, lambda i, j: (i + j) % 3 == 0,
          lambda i, j: (i // 2 + j // 3) % 2 == 0, lambda i, j: i * j % 2 + i * j % 3 == 0,
          lambda i, j: (i * j % 2 + i * j % 3) % 2 == 0, lambda i, j: ((i + j) % 2 + i * j % 3) % 2 == 0]


class _Grid:
    def __init__(self, v):
        self.v = v
        self.n = 17 + 4 * v
        self.m = [[False] * self.n for _ in range(self.n)]
        self.fn = [[False] * self.n for _ in range(self.n)]   # function modules (not data, not masked)

    def set(self, x, y, dark):
        self.m[y][x] = dark
        self.fn[y][x] = True

    def functions(self):
        n = self.n
        for i in range(n):
            self.set(6, i, i % 2 == 0)
            self.set(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (n - 4, 3), (3, n - 4)):
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < n and 0 <= y < n:
                        d = max(abs(dx), abs(dy))
                        self.set(x, y, d not in (2, 4))
        al = _ALIGN[self.v]
        for i, ax in enumerate(al):
            for j, ay in enumerate(al):
                if (i == 0 and j == 0) or (i == 0 and j == len(al) - 1) or (i == len(al) - 1 and j == 0):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.set(ax + dx, ay + dy, max(abs(dx), abs(dy)) != 1)
        self.format_bits(0)   # reserve
        if self.v >= 7:
            bits = _bch_version(self.v)
            for i in range(18):
                b = (bits >> i) & 1 == 1
                a, c = n - 11 + i % 3, i // 3
                self.set(a, c, b)
                self.set(c, a, b)

    def format_bits(self, mask):
        bits = _bch_format(mask)
        n = self.n
        bit = lambda i: (bits >> i) & 1 == 1   # noqa: E731
        for i in range(0, 6):
            self.set(8, i, bit(i))
        self.set(8, 7, bit(6))
        self.set(8, 8, bit(7))
        self.set(7, 8, bit(8))
        for i in range(9, 15):
            self.set(14 - i, 8, bit(i))
        for i in range(0, 8):
            self.set(n - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self.set(8, n - 15 + i, bit(i))
        self.set(8, n - 8, True)   # the dark module

    def place(self, words):
        bits = [(w >> (7 - k)) & 1 == 1 for w in words for k in range(8)]
        i, n = 0, self.n
        right = n - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(n):
                for j in range(2):
                    x = right - j
                    upward = ((right + 1) & 2) == 0
                    y = n - 1 - vert if upward else vert
                    if not self.fn[y][x] and i < len(bits):
                        self.m[y][x] = bits[i]
                        i += 1
            right -= 2

    def apply_mask(self, mask):
        f = _MASKS[mask]
        for y in range(self.n):
            for x in range(self.n):
                if not self.fn[y][x] and f(y, x):
                    self.m[y][x] = not self.m[y][x]

    def penalty(self):
        m, n, p = self.m, self.n, 0
        for rows in (m, [list(c) for c in zip(*m)]):
            for row in rows:
                run, prev = 0, None
                for c in row:
                    if c == prev:
                        run += 1
                    else:
                        if run >= 5:
                            p += run - 2
                        run, prev = 1, c
                if run >= 5:
                    p += run - 2
                s = "".join("1" if c else "0" for c in row)
                for pat in ("10111010000", "00001011101"):
                    start = s.find(pat)
                    while start != -1:
                        p += 40
                        start = s.find(pat, start + 1)
        for y in range(n - 1):
            for x in range(n - 1):
                if m[y][x] == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                    p += 3
        dark = sum(sum(r) for r in m)
        total = n * n
        p += ((abs(dark * 20 - total * 10) + total - 1) // total - 1) * 10
        return p


def matrix(text, version=None, mask=None):
    data = text.encode("utf-8")
    if version is None:
        version = next((v for v in range(1, 11) if (4 + (8 if v <= 9 else 16) + 8 * len(data) + 7) // 8 <= _capacity(v)), None)
        if version is None:
            raise ValueError("too long for this encoder (versions 1 to 10)")
    words = _codewords(data, version)
    best = None
    for k in ([mask] if mask is not None else range(8)):
        g = _Grid(version)
        g.functions()
        g.place(words)
        g.apply_mask(k)
        g.format_bits(k)
        score = g.penalty()
        if best is None or score < best[0]:
            best = (score, g)
    return best[1].m


def lines(text, border=2):
    """The code in characters for a terminal (dark modules drawn dark on a light background: '█' is light)."""
    m = matrix(text)
    n = len(m) + 2 * border
    full = [[False] * n for _ in range(border)] + [[False] * border + r + [False] * border for r in m] + [[False] * n for _ in range(border + 1)]
    out = []
    for y in range(0, n, 2):
        top, bottom = full[y], full[y + 1]
        out.append("".join("█" if not t and not b else "▀" if not t and b else "▄" if t and not b else " " for t, b in zip(top, bottom)))
    return out
