// DOM helpers: elements from data, text always as text (never HTML), no inline style, no event attributes.
// The chat site's Content-Security-Policy refuses inline script and style; Trusted Types (where the browser has
// them) refuse every HTML sink, and nothing here uses one.

export function h(tag, attrs, ...children) {
  const e = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') e.className = Array.isArray(v) ? v.filter(Boolean).join(' ') : v;
      else if (k.startsWith('on') && typeof v === 'function') e.addEventListener(k.slice(2), v);
      else if (k === 'dataset') Object.assign(e.dataset, v);
      else if (k === 'value' && 'value' in e) e.value = v;
      else if (k === 'checked' || k === 'disabled' || k === 'hidden' || k === 'selected') { e[k] = !!v; if (v === true && k !== 'checked' && k !== 'selected') e.setAttribute(k, ''); }
      else e.setAttribute(k, v === true ? '' : String(v));
    }
  }
  append(e, children);
  return e;
}

export function append(e, ...children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    e.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
  }
  return e;
}

export function clear(e) {
  while (e.firstChild) e.removeChild(e.firstChild);
  return e;
}

export function svgEl(tag, attrs, ...children) {
  const e = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, String(v));
  for (const c of children.flat()) if (c) e.appendChild(c);
  return e;
}

// A small icon set for the chat's own buttons (24 x 24 strokes).
const ICONS = {
  back: 'M15 5 L8 12 L15 19',
  send: 'M4 12 L20 4 L14 20 L11 13z',
  plus: 'M12 5 V19 M5 12 H19',
  group: 'M8 11 a3 3 0 1 0 0.01 0 M16 11 a3 3 0 1 0 0.01 0 M3 19 q5 -6 10 0 M11 19 q5 -6 10 0',
  lock: 'M7 11 V8 a5 5 0 0 1 10 0 V11 M5 11 h14 v9 h-14z',
  shield: 'M12 3 L20 6 V12 C20 17 16 20 12 21 C8 20 4 17 4 12 V6z M8.5 12 l2.5 2.5 l4.5 -5',
  gear: 'M12 9 a3 3 0 1 0 0.01 0 M12 2 v3 M12 19 v3 M2 12 h3 M19 12 h3 M5 5 l2 2 M17 17 l2 2 M19 5 l-2 2 M7 17 l-2 2',
  reply: 'M10 7 L4 12 L10 17 M4 12 H14 a6 6 0 0 1 6 6',
  smile: 'M12 3 a9 9 0 1 0 0.01 0 M8.5 14 q3.5 3.5 7 0 M9 9.5 h0.01 M15 9.5 h0.01',
  info: 'M12 3 a9 9 0 1 0 0.01 0 M12 11 v6 M12 7.5 h0.01',
  search: 'M10.5 4 a6.5 6.5 0 1 0 0.01 0 M15.5 15.5 L20 20',
  x: 'M6 6 L18 18 M18 6 L6 18',
  inbox: 'M4 13 L7 5 H17 L20 13 V19 H4z M4 13 H9 a3 3 0 0 0 6 0 H20',
  check: 'M5 12 l4 4 l10 -10',
  warn: 'M12 3 L22 20 H2z M12 9 v5 M12 17 h0.01',
};
export function icon(name, size = 20) {
  return svgEl('svg', { viewBox: '0 0 24 24', width: size, height: size, 'aria-hidden': 'true', focusable: 'false', class: 'hc-ico' },
    svgEl('path', { d: ICONS[name], fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));
}

// Times in the person's own words and zone.
export function timeShort(ts, now = Date.now()) {
  const d = new Date(ts), n = new Date(now);
  if (d.toDateString() === n.toDateString()) return d.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  const y = new Date(now - 86400000);
  if (d.toDateString() === y.toDateString()) return 'Yesterday';
  if (now - ts < 6 * 86400000) return d.toLocaleDateString([], { weekday: 'short' });
  return d.toLocaleDateString([], { month: 'short', day: 'numeric', ...(d.getFullYear() !== n.getFullYear() ? { year: 'numeric' } : {}) });
}
export function dayLabel(ts, now = Date.now()) {
  const d = new Date(ts), n = new Date(now);
  if (d.toDateString() === n.toDateString()) return 'Today';
  if (d.toDateString() === new Date(now - 86400000).toDateString()) return 'Yesterday';
  return d.toLocaleDateString([], { weekday: 'long', month: 'long', day: 'numeric', ...(d.getFullYear() !== n.getFullYear() ? { year: 'numeric' } : {}) });
}
export function clock(ts) {
  return new Date(ts).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
}
export function duration(ms) {
  const s = Math.ceil(ms / 1000);
  if (s < 60) return `${s} second${s === 1 ? '' : 's'}`;
  const m = Math.ceil(s / 60);
  if (m < 60) return `${m} minute${m === 1 ? '' : 's'}`;
  const hrs = Math.ceil(m / 60);
  return `${hrs} hour${hrs === 1 ? '' : 's'}`;
}
