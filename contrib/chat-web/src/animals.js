// The 24 animals of the passcode grid as inline SVG (64 x 64), drawn from data here: no image files, no innerHTML.
// Each has its own background colour, and the look-alikes carry an object of their own besides their colour:
//   gerbil    sand-coloured, long tufted tail, a sunflower seed       (cream ground)
//   hamster   round and golden, white belly, its wheel behind it       (rose ground)
//   marmot    brown, standing up on a grey rock under a mountain       (taupe ground)
//   raccoon   grey with a black mask and a ringed tail                 (mint ground)
//   badger    black face with one white stripe, a shovel               (slate ground)
//   black bear black, round ears, a honey pot                          (honey ground)
// and every tile also carries the animal's name under it (the label is the accessible name too).

const E = (tag, a) => [tag, a];
const c = (cx, cy, r, fill, extra = {}) => E('circle', { cx, cy, r, fill, ...extra });
const el = (cx, cy, rx, ry, fill, extra = {}) => E('ellipse', { cx, cy, rx, ry, fill, ...extra });
const p = (d, fill, extra = {}) => E('path', { d, fill, ...extra });
const ln = (d, stroke, w = 2) => E('path', { d, fill: 'none', stroke, 'stroke-width': w, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' });
const r = (x, y, w, h, fill, extra = {}) => E('rect', { x, y, width: w, height: h, fill, ...extra });
const eyes = (x1, x2, y, rr = 2.2, fill = '#111') => [c(x1, y, rr, fill), c(x2, y, rr, fill)];

export const ICONS = {
  dog: ['#f9c74f', [
    el(18, 30, 7, 14, '#5c3317', { transform: 'rotate(15 18 30)' }), el(46, 30, 7, 14, '#5c3317', { transform: 'rotate(-15 46 30)' }),
    el(32, 32, 15, 16, '#a0522d'), el(32, 42, 9, 7, '#e8c39e'), ...eyes(26, 38, 28), el(32, 38, 4, 3, '#111'),
    p('M29 45 q3 6 6 0z', '#e75480'), r(22, 49, 20, 4, '#d62828', { rx: 2 }),
  ]],
  cat: ['#9bf6ff', [
    p('M17 22 L21 8 L29 18z', '#6c757d'), p('M47 22 L43 8 L35 18z', '#6c757d'), p('M20 20 L22 12 L27 18z', '#f4a6b7'), p('M44 20 L42 12 L37 18z', '#f4a6b7'),
    el(32, 34, 17, 15, '#6c757d'), el(25, 31, 3.5, 4, '#2dc653'), el(39, 31, 3.5, 4, '#2dc653'), el(25, 31, 1, 3, '#111'), el(39, 31, 1, 3, '#111'),
    p('M30 38 h4 l-2 2.5z', '#f4a6b7'), ln('M12 38 l12 2 M12 44 l12 -1 M52 38 l-12 2 M52 44 l-12 -1', '#222', 1.2),
  ]],
  gerbil: ['#fdf0d5', [
    ln('M14 44 C 6 40, 4 28, 10 20', '#c9a66b', 2.5), el(10, 19, 3, 4, '#3a2a1a'),
    el(30, 42, 14, 10, '#d4a76a'), el(44, 34, 8, 7, '#d4a76a'), el(42, 27, 3, 4, '#e8c8a0'), c(47, 33, 1.8, '#111'), c(52, 36, 1.2, '#e07a8a'),
    el(33, 46, 8, 5, '#f3e3c6'),
    el(52, 52, 4, 6.5, '#222', { transform: 'rotate(30 52 52)' }), ln('M50.5 48 l3 8 M53 47.5 l2 7', '#f5f5f5', 1),
  ]],
  hamster: ['#ffadad', [
    c(32, 32, 24, 'none', { stroke: '#8d99ae', 'stroke-width': 3 }), ln('M32 8 V56 M8 32 H56 M15 15 L49 49 M49 15 L15 49', '#8d99ae', 1.5),
    c(32, 36, 16, '#f4a300'), el(32, 41, 10, 9, '#fff4dc'), c(22, 34, 5, '#ffcf70'), c(42, 34, 5, '#ffcf70'),
    c(23, 22, 4, '#f4a300'), c(41, 22, 4, '#f4a300'), c(23, 22, 2, '#ffb4b4'), c(41, 22, 2, '#ffb4b4'),
    ...eyes(27, 37, 29, 2), c(32, 33, 1.6, '#e07a8a'),
  ]],
  monkey: ['#caffbf', [
    c(14, 28, 7, '#7f4f24'), c(50, 28, 7, '#7f4f24'), c(14, 28, 4, '#f2c6a0'), c(50, 28, 4, '#f2c6a0'),
    c(32, 30, 17, '#7f4f24'), el(32, 34, 12, 11, '#f2c6a0'), ...eyes(27, 37, 29), el(32, 38, 5, 3, '#c08a60'), ln('M27 42 q5 4 10 0', '#5a3318', 1.6),
    p('M40 50 q12 8 18 -6 q-6 9 -18 3z', '#ffd60a', { stroke: '#b08900', 'stroke-width': 1 }),
  ]],
  elephant: ['#bdb2ff', [
    el(15, 30, 11, 15, '#8d99ae'), el(49, 30, 11, 15, '#8d99ae'), el(15, 30, 7, 10, '#ffc8dd'), el(49, 30, 7, 10, '#ffc8dd'),
    c(32, 28, 14, '#adb5bd'), p('M27 36 Q 26 52 34 58 Q 37 59 37 55 Q 33 50 37 37z', '#adb5bd'), ...eyes(26, 38, 26, 1.8),
    p('M24 38 l-3 7 l4 -1z', '#fff'), p('M40 38 l3 7 l-4 -1z', '#fff'),
  ]],
  giraffe: ['#a0c4ff', [
    p('M26 60 L28 26 L38 26 L40 60z', '#f6bd60'), el(36, 18, 11, 7, '#f6bd60', { transform: 'rotate(-15 36 18)' }),
    ln('M30 13 l-2 -7 M36 12 l1 -7', '#8b5e34', 2), c(28, 6, 2, '#8b5e34'), c(37, 5, 2, '#8b5e34'),
    c(37, 16, 1.8, '#111'), el(45, 21, 3, 2, '#d4915a'),
    p('M29 32 h5 v5 h-5z', '#8b5e34'), p('M34 41 h4 v5 h-4z', '#8b5e34'), p('M29 48 h5 v5 h-5z', '#8b5e34'), p('M33 55 h5 v4 h-5z', '#8b5e34'),
  ]],
  penguin: ['#e0fbfc', [
    el(32, 36, 15, 21, '#1b263b'), el(32, 40, 10, 16, '#ffffff'), ...eyes(27, 37, 24, 2.2),
    c(27, 24, 0.8, '#fff'), c(37, 24, 0.8, '#fff'), p('M28 28 L36 28 L32 33z', '#f77f00'),
    el(24, 58, 5, 2.5, '#f77f00'), el(40, 58, 5, 2.5, '#f77f00'), el(16, 40, 3, 10, '#1b263b', { transform: 'rotate(15 16 40)' }), el(48, 40, 3, 10, '#1b263b', { transform: 'rotate(-15 48 40)' }),
  ]],
  badger: ['#577590', [
    p('M8 56 L22 42 L26 46 L12 60z', '#bc6c25'), p('M20 40 l8 -2 l2 8 l-6 4z', '#adb5bd'),
    el(38, 32, 18, 15, '#1d1d1d'), el(38, 37, 12, 9, '#f8f9fa'), p('M35 17 h6 l1 30 h-8z', '#f8f9fa'),
    p('M24 27 q4 -2 7 5 l-4 3z', '#f8f9fa'), p('M52 27 q-4 -2 -7 5 l4 3z', '#f8f9fa'), c(29, 32, 2, '#111'), c(47, 32, 2, '#111'), el(38, 44, 3, 2, '#111'),
  ]],
  lion: ['#f8961e', [
    c(32, 32, 24, '#9c4a00'), c(32, 32, 16, '#ffd166'), c(20, 18, 5, '#ffd166'), c(44, 18, 5, '#ffd166'),
    ...eyes(26, 38, 29), p('M29 36 h6 l-3 3z', '#6b2f00'), ln('M32 39 v3 M28 44 q4 3 8 0', '#6b2f00', 1.6),
  ]],
  'water-buffalo': ['#4d908e', [
    ln('M4 58 q6 -4 12 0 t12 0 t12 0 t12 0 t12 0', '#caf0f8', 2.5),
    p('M30 20 C 18 6, 4 10, 4 24 C 10 16, 20 18, 26 26z', '#e9edc9'), p('M34 20 C 46 6, 60 10, 60 24 C 54 16, 44 18, 38 26z', '#e9edc9'),
    el(32, 34, 13, 17, '#343a40'), el(32, 45, 9, 7, '#6c757d'), c(29, 45, 1.6, '#111'), c(35, 45, 1.6, '#111'), ...eyes(26, 38, 30, 2, '#f8f9fa'),
  ]],
  snake: ['#fdffb6', [
    ln('M50 50 C 60 40, 46 32, 32 36 C 16 40, 6 30, 18 22 C 28 15, 40 20, 44 14', '#2b9348', 7),
    ln('M50 50 C 60 40, 46 32, 32 36 C 16 40, 6 30, 18 22 C 28 15, 40 20, 44 14', '#80b918', 2),
    el(46, 12, 6, 4.5, '#2b9348', { transform: 'rotate(-30 46 12)' }), c(47, 10, 1.3, '#111'), ln('M51 9 l5 -3 m-5 3 l5 0', '#d00000', 1.2),
  ]],
  butterfly: ['#ffd6a5', [
    el(19, 22, 13, 12, '#1d4ed8', { transform: 'rotate(-20 19 22)' }), el(45, 22, 13, 12, '#1d4ed8', { transform: 'rotate(20 45 22)' }),
    el(21, 43, 9, 10, '#60a5fa', { transform: 'rotate(20 21 43)' }), el(43, 43, 9, 10, '#60a5fa', { transform: 'rotate(-20 43 43)' }),
    c(17, 21, 4, '#bfdbfe'), c(47, 21, 4, '#bfdbfe'), el(32, 33, 3, 17, '#111'), ln('M31 17 q-4 -8 -8 -10 M33 17 q4 -8 8 -10', '#111', 1.4),
  ]],
  ant: ['#e5e5e5', [
    ln('M28 34 l-10 -8 l-6 2 M30 36 l-12 0 l-6 6 M32 38 l-10 8 l-4 8 M36 34 l10 -8 l6 2 M34 36 l12 0 l6 6 M32 38 l10 8 l4 8', '#111', 1.8),
    c(16, 34, 6, '#111'), el(30, 35, 6, 5, '#111'), el(47, 35, 10, 7.5, '#111'), ln('M13 30 l-4 -10 M17 29 l1 -11', '#111', 1.5),
    c(14, 33, 1.3, '#e5e5e5'),
  ]],
  grasshopper: ['#ffc6ff', [
    el(30, 38, 18, 7, '#38b000'), el(48, 33, 6, 6, '#38b000'), c(50, 31, 2, '#111'),
    p('M18 36 L34 18 L37 20 L24 40z', '#2d6a4f'), ln('M34 20 L22 54', '#2d6a4f', 3), ln('M26 44 l-6 12 M34 44 l2 12', '#2d6a4f', 2),
    ln('M50 28 q2 -14 10 -20 M47 28 q-2 -14 4 -22', '#2d6a4f', 1.5),
  ]],
  scorpion: ['#f4d58d', [
    ln('M30 42 C 20 46, 10 40, 12 28 C 13 18, 22 14, 26 20', '#6f1d1b', 5), p('M24 22 l6 -4 l-1 7z', '#111'),
    el(38, 42, 10, 7, '#6f1d1b'), ln('M32 46 l-4 8 M36 48 l-2 8 M42 48 l2 8 M46 46 l4 8', '#6f1d1b', 2),
    ln('M46 38 l8 -6 M44 36 l6 -10', '#6f1d1b', 2.5), el(56, 29, 4, 3, '#6f1d1b'), el(51, 23, 3, 4, '#6f1d1b'), c(41, 39, 1, '#f4d58d'), c(44, 39, 1, '#f4d58d'),
  ]],
  raccoon: ['#80ed99', [
    ln('M12 56 Q 4 44, 14 36', '#8d99ae', 7), ln('M7 50 l5 -2 M8 44 l6 -1 M11 39 l5 1', '#212529', 3),
    p('M20 18 L24 6 L31 16z', '#6c757d'), p('M44 18 L40 6 L33 16z', '#6c757d'),
    el(32, 32, 17, 15, '#adb5bd'), p('M15 29 q17 -9 34 0 q-3 8 -10 7 q-7 -3 -14 0 q-7 1 -10 -7z', '#212529'),
    c(25, 30, 2.4, '#f8f9fa'), c(39, 30, 2.4, '#f8f9fa'), c(25, 30, 1.3, '#111'), c(39, 30, 1.3, '#111'),
    el(32, 41, 7, 5, '#f8f9fa'), el(32, 39, 2.5, 1.8, '#111'),
  ]],
  marmot: ['#c8b6a6', [
    p('M0 30 L14 12 L26 28 L36 16 L52 36 L64 30 V64 H0z', '#8e9aaf'), p('M10 17 L14 12 L18 17z', '#fff'), p('M33 20 L36 16 L39 20z', '#fff'),
    el(32, 58, 22, 7, '#6c757d'),
    el(32, 40, 10, 15, '#7f5539'), c(32, 22, 8, '#7f5539'), el(32, 44, 6, 9, '#b08968'), c(26, 16, 2.5, '#7f5539'), c(38, 16, 2.5, '#7f5539'),
    ...eyes(29, 35, 21, 1.6), el(32, 25, 3, 2, '#3e2c1c'), ln('M24 34 l-4 6 M40 34 l4 6', '#7f5539', 3),
  ]],
  turkey: ['#fec5bb', [
    el(32, 26, 24, 18, '#9c6644'), el(32, 26, 18, 13, '#e09f3e'), el(32, 26, 12, 8, '#d00000'),
    el(32, 42, 12, 13, '#7f4f24'), c(32, 26, 6, '#7f4f24'), ...eyes(30, 34, 25, 1.4),
    p('M31 28 l4 1.5 l-4 1.5z', '#ffb703'), p('M30 30 q-2 6 1 7 q2 -3 1 -7z', '#d00000'), ln('M28 54 v6 M36 54 v6', '#ffb703', 2),
  ]],
  'black-bear': ['#ffcb77', [
    c(18, 16, 7, '#111'), c(46, 16, 7, '#111'), c(32, 30, 18, '#111'), el(32, 37, 9, 7, '#c9a227'), el(32, 34, 3.5, 2.5, '#111'),
    c(25, 26, 2, '#f8f9fa'), c(39, 26, 2, '#f8f9fa'),
    p('M44 46 h16 v14 q0 3 -3 3 h-10 q-3 0 -3 -3z', '#e85d04'), r(43, 44, 18, 4, '#9c4a00', { rx: 1.5 }), p('M47 50 h10 v4 h-10z', '#ffd60a'),
  ]],
  'camel-spider': ['#e6ccb2', [
    ln('M28 30 l-14 -12 M27 33 l-17 -4 M27 37 l-17 6 M28 40 l-12 14 M36 30 l14 -12 M37 33 l17 -4 M37 37 l17 6 M36 40 l12 14', '#9c6644', 2.4),
    el(32, 42, 7, 10, '#b08968'), el(32, 29, 8, 7, '#b08968'), p('M26 22 l3 -10 l3 9z', '#7f5539'), p('M38 22 l-3 -10 l-3 9z', '#7f5539'),
    c(30, 26, 1.2, '#111'), c(34, 26, 1.2, '#111'), ln('M28 50 v4 M32 52 v4 M36 50 v4', '#9c6644', 1),
  ]],
  octopus: ['#bde0fe', [
    ln('M20 38 q-8 10 -4 20 M24 40 q-4 12 2 18 M28 41 q-1 10 -2 18 M32 41 v18 M36 41 q1 10 2 18 M40 40 q4 12 -2 18 M44 38 q8 10 4 20 M18 36 q-10 4 -12 14', '#b5179e', 4),
    el(32, 26, 15, 16, '#b5179e'), c(26, 28, 3.2, '#fff'), c(38, 28, 3.2, '#fff'), c(26, 28, 1.6, '#111'), c(38, 28, 1.6, '#111'),
    c(26, 16, 2, '#f72585'), c(36, 14, 1.6, '#f72585'),
  ]],
  owl: ['#22223b', [
    c(52, 12, 7, '#fefae0'), c(55, 10, 6, '#22223b'),
    el(32, 38, 16, 20, '#8b5e34'), p('M18 22 L20 10 L27 19z', '#8b5e34'), p('M46 22 L44 10 L37 19z', '#8b5e34'), el(32, 44, 10, 12, '#ddb892'),
    c(25, 28, 6, '#ffd60a'), c(39, 28, 6, '#ffd60a'), c(25, 28, 2.8, '#111'), c(39, 28, 2.8, '#111'), p('M30 33 h4 l-2 5z', '#f77f00'),
    ln('M27 44 l2 2 l2 -2 M33 44 l2 2 l2 -2 M30 50 l2 2 l2 -2', '#8b5e34', 1.2),
  ]],
  frog: ['#ffe066', [
    el(32, 42, 22, 14, '#2a9d8f'), c(20, 26, 8, '#2a9d8f'), c(44, 26, 8, '#2a9d8f'), c(20, 25, 5, '#fff'), c(44, 25, 5, '#fff'),
    c(20, 25, 2.5, '#111'), c(44, 25, 2.5, '#111'), ln('M20 44 q12 8 24 0', '#1b4332', 2), c(26, 36, 1.2, '#1b4332'), c(38, 36, 1.2, '#1b4332'),
    el(14, 56, 7, 3, '#2a9d8f'), el(50, 56, 7, 3, '#2a9d8f'),
  ]],
};

// The icon as an <svg> element of `doc` (role img; the tile's own label names it, so the drawing is aria-hidden).
export function animalSvg(doc, name, size = 56) {
  const NS = 'http://www.w3.org/2000/svg';
  const [bg, parts] = ICONS[name];
  const svg = doc.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', '0 0 64 64');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  const ground = doc.createElementNS(NS, 'rect');
  for (const [k, v] of Object.entries({ x: 0, y: 0, width: 64, height: 64, rx: 6, fill: bg })) ground.setAttribute(k, String(v));
  svg.appendChild(ground);
  for (const [tag, attrs] of parts) {
    const e = doc.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
    svg.appendChild(e);
  }
  return svg;
}
