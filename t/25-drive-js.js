/* A small fake DOM for the drive page's scripts, run by t/25-drive.t:  gjs t/25-drive-js.js <lib/Hearth/Drive/App.pm> [mode]
   (no mode: the quick view of one page's rows; coarse: a touch screen; list, trunc, listhash, listfail: the quick view stepping through the
   whole folder's list from /api/list; select, selectsmall: the head box's three states, the one share popup and the one row menu).
   The quick view's script: selection (click, shift, ctrl, boxes), double click, the overlay, arrows, swipes, hash, backdrop, Escape. */
var MODE = ARGV[1] || 'default';
if (MODE === 'coarse') ARGV[1] = 'coarse'; else ARGV[1] = '';
var timers = []; if (typeof setTimeout === 'undefined') globalThis.setTimeout = function (f) { timers.push(f); };
function SyncP(v, rejected) { this.v = v; this.rej = !!rejected; }   /* a promise that is already settled: no event loop in this script */
SyncP.prototype.then = function (ok, bad) { try { if (this.rej) return bad ? new SyncP(bad(this.v)) : this; var r = ok ? ok(this.v) : this.v; return r instanceof SyncP ? r : new SyncP(r); } catch (e) { return new SyncP(e, true); } };
SyncP.prototype.catch = function (bad) { return this.rej ? new SyncP(bad(this.v)) : this; };
var fails = 0, n = 0;
function ok(c, m) { n++; if (!c) { fails++; print('NOT OK: ' + m); } }
function eq(a, b, m) { ok(JSON.stringify(a) === JSON.stringify(b), m + ' (got ' + JSON.stringify(a) + ', want ' + JSON.stringify(b) + ')'); }
var docHandlers = {}, winHandlers = {};
function Evt(type, o) { o = o || {}; this.type = type; this.bubbles = !!o.bubbles; for (var k in o) this[k] = o[k]; this.defaultPrevented = false; this.preventDefault = function () { this.defaultPrevented = true; }; this.stopImmediatePropagation = function () { this.stopped = true; }; }
globalThis.Event = Evt;
function parseSel(s) { return s.split(',').map(function (x) { return x.trim().split(/\s+/).map(function (c) { var m = /^([a-z0-9]*)((?:[.#][\w-]+)*)((?:\[[^\]]+\])*)((?::[\w-]+)*)$/.exec(c); if (!m) throw new Error('sel ' + c); return { tag: m[1].toUpperCase(), parts: (m[2].match(/[.#][\w-]+/g) || []), attrs: (m[3].match(/\[[^\]]+\]/g) || []) }; }); }); }
function El(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.parentNode = null; this.attrs = {}; this.dataset = {}; this.handlers = {}; this.className = ''; this._text = ''; this.style = {}; this.hidden = false; this.disabled = false; var self = this;
  this.classList = { contains: function (c) { return self.className.split(/\s+/).indexOf(c) >= 0; }, add: function (c) { if (!this.contains(c)) self.className = (self.className + ' ' + c).trim(); }, remove: function (c) { self.className = self.className.split(/\s+/).filter(function (x) { return x && x !== c; }).join(' '); }, toggle: function (c, on) { if (on === undefined) on = !this.contains(c); if (on) this.add(c); else this.remove(c); return on; } }; }
El.prototype = {
  appendChild: function (c) { c.parentNode = this; this.children.push(c); return c; },
  get textContent() { return this._text + this.children.map(function (c) { return c.textContent; }).join(''); },
  set textContent(t) { this.children = []; this._text = t; },
  setAttribute: function (k, v) { this.attrs[k] = String(v); if (k === 'class') this.className = v; }, getAttribute: function (k) { return k === 'class' ? this.className : (k in this.attrs ? this.attrs[k] : null); },
  get href() { return this.attrs.href; }, set href(v) { this.attrs.href = v; }, get title() { return this.attrs.title; }, set title(v) { this.attrs.title = v; },
  get id() { return this.attrs.id; }, get name() { return this.attrs.name; }, set name(v) { this.attrs.name = v; },
  addEventListener: function (t, f) { (this.handlers[t] = this.handlers[t] || []).push(f); },
  dispatchEvent: function (e) { var t = this; e.target = e.target || this; while (t) { (t.handlers[e.type] || []).forEach(function (f) { e.currentTarget = t; f(e); }); if (!e.bubbles) break; t = t.parentNode || (t === document.root ? null : null); } if (e.bubbles && !t) (docHandlers[e.type] || []).forEach(function (f) { f(e); }); return true; },
  focus: function () { document.activeElement = this; }, click: function () { this.dispatchEvent(new Evt('click', { bubbles: true, detail: 1, target: this })); },
  insertBefore: function (c, ref) { if (c.parentNode) c.parentNode.children.splice(c.parentNode.children.indexOf(c), 1); c.parentNode = this; var i = ref ? this.children.indexOf(ref) : -1; if (i < 0) this.children.push(c); else this.children.splice(i, 0, c); return c; },
  scrollIntoView: function () {}, contains: function (o) { while (o) { if (o === this) return true; o = o.parentNode; } return false; },
  matches: function (sel) { var self = this; return parseSel(sel).some(function (chain) { return self._m(chain[chain.length - 1]) ; }); },
  _m: function (c) { var self = this; if (c.tag && c.tag !== this.tagName) return false; return c.parts.every(function (p) { return p[0] === '.' ? self.classList.contains(p.slice(1)) : self.attrs.id === p.slice(1); }) && c.attrs.every(function (a) { var m = /^\[([\w-]+)(?:="([^"]*)")?\]$/.exec(a); if (m[1] === 'hidden') return self.hidden; if (m[1].indexOf('data-') === 0) { var k = m[1].slice(5).replace(/-(\w)/g, function (x, y) { return y.toUpperCase(); }); return k in self.dataset && (m[2] === undefined || self.dataset[k] === m[2]); } return m[2] === undefined ? m[1] in self.attrs : self.attrs[m[1]] === m[2]; }); },
  closest: function (sel) { var e = this; while (e) { if (e.matches && e.matches(sel)) return e; e = e.parentNode; } return null; },
  querySelectorAll: function (sel) { var out = [], chains = parseSel(sel), root = this; (function walk(e, anc) { e.children.forEach(function (c) { chains.forEach(function (ch) { if (c._m(ch[ch.length - 1])) { var i = ch.length - 2, a = c.parentNode; while (i >= 0 && a && a !== root.parentNode) { if (a._m(ch[i])) i--; a = a.parentNode; } if (i < 0 && out.indexOf(c) < 0) out.push(c); } }); walk(c); }); })(this); return out; },
  querySelector: function (sel) { return this.querySelectorAll(sel)[0] || null; }
};
var document = { activeElement: null, createElement: function (t) { return new El(t); }, addEventListener: function (t, f) { (docHandlers[t] = docHandlers[t] || []).push(f); }, documentElement: new El('html'),
  querySelector: function (s) { return this.root.querySelector(s); }, querySelectorAll: function (s) { return this.root.querySelectorAll(s); },
  getElementById: function (id) { var out = null; (function walk(e) { e.children.forEach(function (c) { if (c.attrs.id === id && !out) out = c; walk(c); }); })(this.root); return out; } };
globalThis.document = document;
function mk(tag, cls, parent, attrs) { var e = new El(tag); if (cls) e.className = cls; if (parent) parent.appendChild(e); for (var k in (attrs || {})) { e.attrs[k] = attrs[k]; } return e; }
function scriptOf(name) { var fs = imports.gi.GLib.file_get_contents(ARGV[0])[1]; var t = (new TextDecoder()).decode(fs); var m = new RegExp('@@ ' + name + '\\.html\\.ep[\\s\\S]*?<script>([\\s\\S]*?)<\\/script>').exec(t); return m[1]; }
if (MODE === 'select' || MODE === 'selectsmall') runSelect();
/* the page: root > table.files[data-quick] > tbody > rows; and the overlay */
var root = mk('body'); document.root = root; root.parentNode = null;
var table = mk('table', 'files', root); table.dataset.quick = ''; table.attrs['data-quick'] = ''; var tbody = mk('tbody', '', table);
var files = [['Trip', null, 'folder'], ['a.png', 'image', 'file'], ['b.zip', null, 'file'], ['c.mp4', 'video', 'file'], ['d.pdf', 'pdf', 'file'], ['e.txt', 'text', 'file'], ['f.jpg', 'image', 'file']];
/* a row is known by its id (data-id, the box's value) and its name (data-name): the page's addresses are /f/<id> and /d/<id>, never a name */
var ID = {}; files.forEach(function (f, i) { ID[f[0]] = String(101 + i); });
var rowsEl = files.map(function (f) { var tr = mk('tr', f[2] === 'folder' ? 'is-folder' : 'is-file', tbody); tr.dataset.id = ID[f[0]]; tr.dataset.name = f[0]; if (f[1]) tr.dataset.view = f[1];
  var c = mk('td', 'c', tr); var box = mk('input', 'sel', c); box.checked = false; box.attrs.name = 'id'; box.value = ID[f[0]];
  var nn = mk('td', 'n', tr); var a = mk('a', 'name', nn); a.attrs.href = (f[2] === 'folder' ? '/f/' : '/d/') + ID[f[0]]; a._text = f[0]; var svg = mk('svg', 'icon', a);
  var s = mk('td', 's', tr); s._text = f[2] === 'folder' ? '-' : '2 KB'; var d = mk('details', 'pop', mk('td', 'a', tr)); mk('summary', '', d); mk('a', 'menu-item', d);
  return tr; });
var LISTMODE = /^(list|trunc)/.test(MODE);
if (LISTMODE) { table.dataset.list = '/api/list?id=100&viewable=1'; table.dataset.dl = '/d/'; table.dataset.folder = 'Trip'; }
var pager = mk('nav', 'pager', root); var pnext = mk('a', 'btn pager__next', pager); pnext.attrs.href = '/f/Trip?from=200'; pnext._text = 'Next';
var LID = { 'x1.png': 201, 'x2.jpg': 202, 'z1.png': 208, 'z2.png': 209 };   /* the list's items carry ids: the page's rows keep theirs, the others their own */
function li(nm, kind, size) { return { id: ID[nm] ? parseInt(ID[nm], 10) : LID[nm], name: nm, rel: 'Trip/' + nm, kind: kind, size: size }; }
var LIST = { total: 9, truncated: MODE === 'trunc', items: [ li('x1.png', 'image', 500), li('x2.jpg', 'image', 2048), li('a.png', 'image', 2048), li('c.mp4', 'video', 3 * 1048576), li('d.pdf', 'pdf', 2048), li('e.txt', 'text', 100), li('f.jpg', 'image', 2048), li('z1.png', 'image', 2048), li('z2.png', 'image', 2048) ] };
var ov = mk('div', 'qv', root); ov.attrs.id = 'qv'; ov.hidden = true;
var bar = mk('div', 'qv__bar', ov); mk('span', 'qv__name', bar); mk('span', 'qv__size', bar); var factsEl = mk('span', 'qv__facts', bar); var infoBtn = mk('button', 'btn qv__info', bar); infoBtn.hidden = true; mk('span', 'qv__gap', bar); mk('span', 'qv__pos', bar); var dl = mk('a', 'btn qv__dl', bar); var closeB = mk('button', 'btn qv__close', bar);
var pane = mk('aside', 'info', root, { id: 'info' }); pane.hidden = true; var ptitle = mk('span', 'info__title', mk('div', 'info__head', pane)); var pclose = mk('button', 'btn info__close', pane.children[0]); var pbody = mk('div', 'info__body', pane);
var rpop = mk('details', 'pop rowmenu', root, { id: 'rowpop' }); var rpinfo = mk('a', 'menu-item rp-info', rpop); var rpin = mk('input', '', rpop); rpin.attrs.name = 'id'; rpin.value = ID['b.zip']; var rpname = mk('input', '', rpop); rpname.attrs.name = 'name'; rpname.value = 'b.zip';
if (MODE === 'info') table.dataset.info = '/api/item';
var stage = mk('div', 'qv__stage', ov); var prev = mk('button', 'qv__nav qv__prev', ov), next = mk('button', 'qv__nav qv__next', ov);
window.matchMedia = function () { return { matches: ARGV[1] === 'coarse' }; }; window.addEventListener = function (t, f) { (winHandlers[t] = winHandlers[t] || []).push(f); };
globalThis.location = { pathname: '/f/Trip', search: '', hash: '', href: '' };
globalThis.history = { replaceState: function (a, b, url) { var m = /#.*$/.exec(url); location.hash = m ? m[0] : ''; } };
globalThis.Image = function () {}; var fetched = [];
globalThis.fetch = function (u, o) {
  fetched.push([u, o]);
  if (u.indexOf('/api/item') === 0) { var id = u.split('id=')[1], rel = Object.keys(ID).filter(function (k) { return ID[k] === id; })[0] || ''; return new SyncP({ ok: true, status: 200, json: function () { return new SyncP({ id: parseInt(id, 10), path: rel, name: rel.replace(/.*\//, ''), size: 2048, mtime: 1785000000, mime: 'image/jpeg', indexed: rel !== 'e.txt', bar: rel === 'a.png' ? 'taken 2026-08-03 \u00b7 Test Cam X1' : '',
      rows: [ { label: 'Camera', text: 'Test Cam X1', sensitive: 0 }, { label: 'Place', text: '40.5, -111.25', sensitive: 1 } ], people: ['Ada'], tags: ['Places|Test|Lake'] }); } }); }
  if (u.indexOf('/api/list') === 0) return MODE === 'listfail' ? new SyncP(new Error('500'), true) : new SyncP({ ok: true, status: 200, json: function () { return new SyncP(LIST); } });
  return Promise.resolve({ ok: true, status: 206, headers: { get: function () { return 'bytes 0-5/9999999'; } }, text: function () { return Promise.resolve('hello\n'); } }); };
var changes = 0; document.addEventListener('change', function (e) { if (e.target.classList.contains('sel')) changes++; });
document.documentElement.attrs = {};
var js = require_script();
function require_script() { return scriptOf('_view'); }
function click(el, o) { o = o || {}; var e = new Evt('click', { bubbles: true, detail: o.detail === undefined ? 1 : o.detail, shiftKey: !!o.shift, ctrlKey: !!o.ctrl, metaKey: !!o.meta, target: el }); el.dispatchEvent(e); return e; }
function dbl(el) { var e = new Evt('dblclick', { bubbles: true, target: el }); el.dispatchEvent(e); }
function key(k, o) { var e = new Evt('keydown', { key: k, target: (o && o.target) || root, shiftKey: !!(o && o.shift) }); (docHandlers.keydown || []).forEach(function (f) { if (!e.stopped) f(e); }); return e; }
function sel() { return rowsEl.map(function (r, i) { return r.querySelector('input.sel').checked ? i : -1; }).filter(function (i) { return i >= 0; }); }
function linkOf(i) { return rowsEl[i].querySelector('a.name'); }
function touch(el, x0, y0, x1, y1) { el.dispatchEvent(new Evt('touchstart', { bubbles: true, target: el, changedTouches: [{ clientX: x0, clientY: y0 }], touches: [1] })); el.dispatchEvent(new Evt('touchend', { bubbles: true, target: el, changedTouches: [{ clientX: x1, clientY: y1 }] })); }
function name() { return ov.querySelector('.qv__name').textContent; }
if (ARGV[1] === 'coarse') { (new Function(js))(); var tp = click(linkOf(1)); ok(!ov.hidden && tp.defaultPrevented, 'a tap on a viewable name opens it'); key('Escape'); click(rowsEl[2].querySelector('td.s')); eq(sel(), [], 'a tap on the row selects nothing'); tp = click(linkOf(0)); ok(!tp.defaultPrevented, 'a tap on a folder follows the link'); tp = click(linkOf(2)); ok(!tp.defaultPrevented && ov.hidden, 'a tap on a zip downloads'); var bx = rowsEl[3].querySelector('input.sel'); bx.checked = true; click(bx); eq(sel(), [3], 'the boxes select'); print(n + ' coarse checks, ' + fails + ' failed'); if (fails) imports.system.exit(1); imports.system.exit(0); }
function listFetches() { return fetched.filter(function (f) { return f[0].indexOf('/api/list') === 0; }).length; }
function pos() { return ov.querySelector('.qv__pos').textContent; }
if (MODE === 'info') {
  (new Function(js))();
  ok(!infoBtn.hidden, 'the Details button shows where the table has an info address'); ok(pane.hidden, 'the pane starts closed');
  dbl(linkOf(1)); eq(name(), 'a.png', 'a.png is open'); eq(factsEl.textContent, 'taken 2026-08-03 \u00b7 Test Cam X1', 'the bar says when it was taken and with what');
  eq(fetched.filter(function (f) { return f[0].indexOf('/api/item') === 0; })[0][0], '/api/item?id=' + ID['a.png'], 'the facts are asked of /api/item by id');
  click(infoBtn); ok(!pane.hidden, 'the button opens the pane'); eq(ptitle.textContent, 'a.png', 'its title is the file');
  var dts = pbody.querySelectorAll('dt').map(function (x) { return x.textContent; }); ok(dts.indexOf('Camera') >= 0 && dts.indexOf('Place') >= 0 && dts.indexOf('Size') >= 0, 'the rows: ' + dts.join(','));
  ok(pbody.textContent.indexOf('only you see this') >= 0, 'the place says it is the owner\'s alone'); ok(pbody.textContent.indexOf('Ada') >= 0, 'people'); ok(pbody.textContent.indexOf('Places / Test / Lake') >= 0, 'tags, as a path');
  key('ArrowRight'); eq(name(), 'c.mp4', 'the next file'); ok(!pane.hidden, 'the pane stays open'); eq(ptitle.textContent, 'c.mp4', 'and follows it'); eq(factsEl.textContent, '', 'no facts on the bar for a file without them');
  key('Escape'); ok(pane.hidden, 'Escape closes the pane first'); ok(!ov.hidden, 'and leaves the quick view'); key('Escape'); ok(ov.hidden, 'the next Escape closes the quick view');
  key('i'); ok(pane.hidden, 'i without the overlay does nothing'); dbl(linkOf(1)); key('i'); ok(!pane.hidden, 'i opens the pane in the quick view'); key('i'); ok(pane.hidden, 'and closes it'); key('Escape');
  click(rpinfo); ok(!pane.hidden, 'the row menu\'s Details opens it'); eq(ptitle.textContent, 'b.zip', 'for that row'); click(pclose); ok(pane.hidden, 'the close button');
  print(n + ' checks, ' + fails + ' failed'); if (fails) imports.system.exit(1); imports.system.exit(0);
}
if (LISTMODE) {
  /* the quick view steps through the whole folder, fetched once when the overlay first opens; the rows on the page follow only for files on it */
  if (MODE === 'listhash') { location.hash = '#view=z1.png'; (new Function(js))(); ok(!ov.hidden, 'a file on another page: the hash opens it from the list'); eq(name(), 'z1.png', 'its name'); eq(pos(), '8 of 9', 'its place in the folder'); eq(stage.children[0].src, '/d/208?inline=1', 'the bytes, by id'); eq(sel(), [], 'no row of this page is selected'); eq(listFetches(), 1, 'one list'); key('ArrowRight'); eq(name(), 'z2.png', 'on to the next'); ok(next.disabled, 'the end'); }
  else if (MODE === 'listfail') {
    (new Function(js))(); dbl(linkOf(1)); eq(name(), 'a.png', 'a list that fails: the page\'s rows still open'); eq(pos(), '1 of 5', 'and step among themselves'); key('ArrowRight'); eq(name(), 'c.mp4', 'the next row'); eq(listFetches(), 1, 'asked once, not on every step');
    key('ArrowRight'); key('ArrowRight'); key('ArrowRight'); eq(name(), 'f.jpg', 'to the last of the page'); ok(next.disabled, 'and no further');
  } else {
    (new Function(js))(); eq(listFetches(), 0, 'nothing is fetched before the overlay opens');
    dbl(linkOf(1)); eq(listFetches(), 1, 'the list is asked of /api/list the first time it opens'); eq(fetched[0][0], '/api/list?id=100&viewable=1', 'for this folder (by id), the viewable files only');
    eq(name(), 'a.png', 'the file asked for'); eq(pos(), '3 of 9' + (MODE === 'trunc' ? '+' : ''), 'its place among the whole folder\'s files, not the page\'s'); ok(!prev.disabled && !next.disabled, 'room both ways'); eq(sel(), [1], 'the row follows');
    key('ArrowLeft'); eq(name(), 'x2.jpg', 'back: a file that is not on this page'); eq(stage.children[0].src, '/d/202?inline=1', 'its bytes, by id'); eq(sel(), [], 'no row to follow'); eq(pos(), '2 of 9' + (MODE === 'trunc' ? '+' : ''), 'its place'); eq(ov.querySelector('.qv__size').textContent, '2 KB', 'its size'); eq(dl.href, '/d/202', 'its download, by id');
    key('ArrowLeft'); eq(name(), 'x1.png', 'the first'); ok(prev.disabled, 'no further back'); eq(ov.querySelector('.qv__size').textContent, '500 B', 'a small size');
    for (var k = 0; k < 8; k++) key('ArrowRight'); eq(name(), 'z2.png', 'to the last'); eq(pos(), '9 of 9' + (MODE === 'trunc' ? '+' : ''), 'the end'); ok(next.disabled, 'no further on');
    key('ArrowLeft'); key('ArrowLeft'); eq(name(), 'f.jpg', 'back onto a file of this page'); eq(sel(), [6], 'its row follows again');
    key('ArrowLeft'); key('ArrowLeft'); key('ArrowLeft'); eq(name(), 'c.mp4', 'a video from the list'); eq(stage.children[0].tagName, 'VIDEO', 'is a video'); eq(ov.querySelector('.qv__size').textContent, '3 MB', 'in MB');
    key('Escape'); dbl(linkOf(5)); eq(name(), 'e.txt', 'opened again'); eq(pos(), '6 of 9' + (MODE === 'trunc' ? '+' : ''), 'its place'); eq(listFetches(), 1, 'the list is cached for the page');
  }
  print(n + ' checks, ' + fails + ' failed'); if (fails) imports.system.exit(1); imports.system.exit(0);
}
location.hash = '#view=e.txt';
(new Function(js))();
ok(!ov.hidden, 'the hash reopens the viewer'); eq(name(), 'e.txt', 'the hash names the file'); eq(sel(), [5], 'the viewed row is the selection'); eq(stage.children[0].tagName, 'PRE', 'text goes in a pre');
eq(ov.querySelector('.qv__pos').textContent, '4 of 5', 'position among the viewable files'); ok(fetched[0][0] === '/d/' + ID['e.txt'] + '?inline=1', 'text is fetched inline, by id'); ok(fetched[0][1].headers.Range, 'with a range');
ok(document.documentElement.classList.contains('qv-open'), 'the page is locked');
key('Escape'); ok(ov.hidden, 'Escape closes'); eq(location.hash, '', 'the hash is gone'); eq(stage.children.length, 0, 'the stage is emptied');
/* selection */
click(linkOf(1)); eq(sel(), [1], 'a click selects one'); ok(rowsEl[1].classList.contains('is-selected'), 'the row is marked');
click(linkOf(2)); eq(sel(), [2], 'a second click replaces');
click(linkOf(5), { shift: true }); eq(sel(), [2, 3, 4, 5], 'shift: the range from the last click');
click(linkOf(6), { ctrl: true }); eq(sel(), [2, 3, 4, 5, 6], 'ctrl adds one'); click(linkOf(3), { meta: true }); eq(sel(), [2, 4, 5, 6], 'cmd toggles off');
click(linkOf(0)); eq(sel(), [0], 'a plain click collapses to one');
click(rowsEl[2].querySelector('td.s')); eq(sel(), [2], 'a click on the row (not the name) selects too');
var box = rowsEl[4].querySelector('input.sel'); box.checked = true; click(box); eq(sel(), [2, 4], 'a box is its own toggle (the row stays in the selection)'); ok(changes > 0, 'the bar hears the changes (change events)');
box = rowsEl[6].querySelector('input.sel'); box.checked = true; click(box, { shift: true }); eq(sel(), [2, 4, 5, 6], 'shift on a box extends from the last box');
click(rowsEl[3].querySelector('summary')); eq(sel(), [2, 4, 5, 6], 'a click in the share/actions menu is left alone');
var e = click(linkOf(1)); ok(e.defaultPrevented, 'a mouse click on a name does not follow it');
/* the pager is outside the table: the row handler never sees it */
var sb = sel(); var pe = click(pnext); ok(!pe.defaultPrevented, 'a pager link is followed, not swallowed'); eq(sel(), sb, 'and selects nothing'); ok(ov.hidden, 'nor opens anything'); pe = click(pnext, { detail: 2 }); ok(!pe.defaultPrevented, 'not on a double click either');
/* open */
location.href = ''; dbl(linkOf(0)); eq(location.href, '/f/' + ID['Trip'], 'double click on a folder goes there (by id)');
location.href = ''; dbl(linkOf(2)); eq(location.href, '/d/' + ID['b.zip'], 'a zip downloads (by id)');
dbl(linkOf(1)); ok(!ov.hidden, 'double click on an image opens the viewer'); eq(name(), 'a.png', 'the name'); eq(stage.children[0].tagName, 'IMG', 'an image'); eq(stage.children[0].src, '/d/' + ID['a.png'] + '?inline=1', 'inline bytes, by id'); eq(ov.querySelector('.qv__pos').textContent, '1 of 5', 'first of five');
ok(prev.disabled && !next.disabled, 'no previous on the first'); eq(dl.href, '/d/' + ID['a.png'], 'download is the attachment link, by id'); eq(ov.querySelector('.qv__size').textContent, '2 KB', 'the size'); eq(location.hash, '#view=a.png', 'the url carries the name');
key('ArrowRight'); eq(name(), 'c.mp4', 'right: the next viewable (the zip skipped)'); eq(stage.children[0].tagName, 'VIDEO', 'a video'); ok(stage.children[0].controls, 'with controls'); eq(sel(), [3], 'the list follows');
key('ArrowRight'); eq(name(), 'd.pdf', 'pdf'); eq(stage.children[0].tagName, 'IFRAME', 'in an iframe'); key('ArrowRight'); eq(name(), 'e.txt', 'text'); key('ArrowRight'); eq(name(), 'f.jpg', 'last'); ok(next.disabled, 'no next on the last'); key('ArrowRight'); eq(name(), 'f.jpg', 'the end holds');
key('ArrowLeft'); eq(name(), 'e.txt', 'left goes back'); click(prev); eq(name(), 'd.pdf', 'the chevron'); click(next); eq(name(), 'e.txt', 'the other chevron');
key('ArrowRight', { target: new El('video') }); eq(name(), 'e.txt', 'arrows over a video are the video\'s');
touch(stage, 200, 100, 100, 110); eq(name(), 'f.jpg', 'swipe left: next'); touch(stage, 100, 100, 220, 90); eq(name(), 'e.txt', 'swipe right: previous'); touch(stage, 100, 100, 110, 160); eq(name(), 'e.txt', 'a short vertical move does nothing'); touch(stage, 100, 100, 110, 400); ok(ov.hidden, 'a long swipe down closes');
dbl(linkOf(1)); click(stage.children[0]); ok(!ov.hidden, 'a click on the picture keeps it open'); click(stage); ok(ov.hidden, 'a click on the dimmed stage closes'); dbl(linkOf(1)); click(ov); ok(ov.hidden, 'a click on the backdrop closes');
dbl(linkOf(1)); click(bar.children[0]); ok(!ov.hidden, 'the bar is not the backdrop'); click(closeB); ok(ov.hidden, 'the close button closes');
/* keyboard Enter on the link (detail 0) opens a viewable file, leaves a folder to the link */
var ke = click(linkOf(3), { detail: 0 }); ok(!ov.hidden && ke.defaultPrevented, 'Enter on a viewable name opens it'); key('Escape'); ke = click(linkOf(0), { detail: 0 }); ok(!ke.defaultPrevented && ov.hidden, 'Enter on a folder follows the link');
/* a failing image shows the download */
dbl(linkOf(1)); stage.children[0].onerror(); eq(stage.children[0].className, 'qv__fail', 'a picture the browser cannot show: the message'); key('Escape');
/* touch screen: a tap opens, the boxes select */
print(n + ' checks, ' + fails + ' failed'); if (fails) imports.system.exit(1);

/* ---- the drive page's own script (_js): the head box's three states, the page's one share popup and one row menu ---- */
function runSelect() {
  var small = MODE === 'selectsmall', N = 4, TOTAL = small ? 4 : 10;
  var root = mk('body'); document.root = root; root.parentNode = null;
  var main = mk('main', 'drive-main', root); main.dataset.dir = 'Big'; main.dataset.maxMb = '1';
  var form = mk('form', 'selbar', root, { id: 'sel' });
  var allIn = mk('input', '', form, { name: 'all' }); allIn.value = '1'; allIn.disabled = true;
  var cnt = mk('span', 'selbar__count', form);
  var table = mk('table', 'files', root); table.dataset.total = String(TOTAL);
  var head = mk('input', 'sel-all', mk('th', '', mk('tr', '', mk('thead', '', table))));
  var tbody = mk('tbody', '', table), rows = [], boxes = [];
  for (var i = 1; i <= N; i++) {
    var tr = mk('tr', i === 4 ? 'is-folder' : 'is-file', tbody); if (i === 1) tr.dataset.view = 'image'; tr.dataset.id = String(300 + i); tr.dataset.name = 'r' + i;
    var b = mk('input', 'sel', mk('td', 'c', tr), { name: 'id' }); b.value = String(300 + i); b.checked = false; boxes.push(b);
    var sh = mk('a', 'share__sum' + (i === 2 ? ' is-shared' : ''), mk('td', 'sh', tr), { href: '/share?id=' + (300 + i) }); sh._text = i === 2 ? '1 link' : 'no';
    mk('a', 'btn rowact', mk('td', 'a', tr), { href: '/share?id=' + (300 + i) + '#item' });
    rows.push(tr);
  }
  var sp = mk('details', 'pop share', root, { id: 'sharepop' }); sp.hidden = true; var sps = mk('summary', 'share__sum', sp); var spp = mk('div', 'pop__panel', sp);
  mk('div', 'share__people', spp); var fm = mk('form', 'share__grant', spp); mk('input', '', fm, { name: 'id' }); mk('input', '', fm, { name: 'back' }); mk('div', 'share__links', spp);
  var ifd = mk('span', 'if-dir', spp), iff = mk('span', 'if-file', spp);
  var rp = mk('details', 'pop rowmenu', root, { id: 'rowpop' }); rp.hidden = true; var rpp = mk('div', 'pop__panel', rp);
  var ro = mk('a', 'menu-item rp-open', rpp), rd = mk('a', 'menu-item rp-dl', rpp), rt = mk('a', 'menu-item rp-tab', rpp);
  var rf = mk('form', '', rpp); mk('input', '', rf, { name: 'id' }); var rn = mk('input', '', rf, { name: 'name' });
  var fetched = [], reply = { ok: true, status: 200, json: function () { return new SyncP({ summary: 'bob@x.test, 1 link', ok: true, people: [ { grant_id: 7, address: 'bob@x.test', since: '2026-01-01 00:00' } ], links: [ { token: 't', url: 'http://x/s/t', expires: 'never expires', downloads: 0 } ] }); } };
  globalThis.fetch = function (u, o) { fetched.push(u); return new SyncP(reply); };
  globalThis.location = { pathname: '/f/Big', search: '', hash: '', href: '' };
  (new Function(scriptOf('_js')))();
  var changes = [];
  function checked() { return boxes.map(function (x, k) { return x.checked ? k : -1; }).filter(function (k) { return k >= 0; }); }
  function tick(k, on) { boxes[k].checked = on; boxes[k].dispatchEvent(new Evt('change', { bubbles: true, target: boxes[k] })); }
  function state() { return [head.checked, head.indeterminate]; }
  eq(cnt.textContent, '0 selected', 'the bar counts nothing at the start'); eq(state(), [false, false], 'an empty head box');
  eq(head.title, small ? 'Select everything here' : 'Select the 4 on this page', 'the first state says what a click does'); eq(head.getAttribute('aria-label'), head.title, 'the label is the title');
  click(head); eq(checked(), [0, 1, 2, 3], 'one click: every row of the page');
  if (small) {
    eq(state(), [true, false], 'a folder that fits: the check mark'); eq(head.title, 'Everything here is selected -- click to clear', 'and its title'); eq(cnt.textContent, '4 selected', 'the bar counts them'); ok(allIn.disabled, 'no all=1: the page is the folder');
    click(head); eq(checked(), [], 'a second click clears'); eq(state(), [false, false], 'empty again'); eq(head.title, 'Select everything here', 'back to the first title');
    tick(1, true); eq(state(), [false, true], 'one box: the line'); eq(head.title, '1 selected -- click to select everything here', 'its title'); click(head); eq(checked(), [0, 1, 2, 3], 'a click on the line selects all');
    print(n + ' checks, ' + fails + ' failed'); if (fails) imports.system.exit(1); imports.system.exit(0);
  }
  eq(state(), [false, true], 'the page: the line through the box'); eq(head.title, 'Selected: the 4 on this page -- click for all 10 in this folder', 'the title says what the next click does'); eq(head.getAttribute('aria-label'), head.title, 'the label too');
  eq(cnt.textContent, '4 on this page selected', 'the bar says it in words'); ok(allIn.disabled, 'no all=1 yet');
  click(head); eq(state(), [true, false], 'the second click: the check mark'); eq(head.title, 'Selected: all 10 in this folder -- click to clear', 'its title'); eq(cnt.textContent, 'All 10 in this folder selected', 'the bar says all of them'); ok(!allIn.disabled, 'the form now carries all=1'); eq(checked(), [0, 1, 2, 3], 'the page stays ticked');
  tick(2, false); ok(allIn.disabled, 'clearing one box drops the folder-wide state'); eq(cnt.textContent, '3 selected', 'to the page\'s own count'); eq(state(), [false, true], 'the line'); eq(head.title, '3 selected -- click to select the 4 on this page', 'a partial selection says so');
  click(head); eq(checked(), [0, 1, 2, 3], 'a click on a partial selection: the page'); eq(cnt.textContent, '4 on this page selected'); ok(allIn.disabled);
  click(head); ok(!allIn.disabled, 'and the next: the folder'); tick(0, true); ok(!allIn.disabled, 'ticking a box that is ticked changes nothing');
  click(head); eq(checked(), [], 'the third click: nothing'); eq(state(), [false, false], 'an empty box'); eq(head.title, 'Select the 4 on this page', 'the first title again'); ok(allIn.disabled, 'no all=1'); eq(cnt.textContent, '0 selected');
  tick(1, true); tick(1, false); eq(state(), [false, false], 'one box on and off: empty'); ok(allIn.disabled);
  /* the share popup: one, moved into the row that asked */
  var l1 = rows[0].querySelector('td.sh a.share__sum'), l2 = rows[1].querySelector('td.sh a.share__sum'), l4 = rows[3].querySelector('td.sh a.share__sum');
  var e = click(l2); ok(e.defaultPrevented, 'the Shared link opens the popup, not the page'); ok(sp.parentNode === l2.parentNode, 'the popup sits in that row\'s cell'); ok(l2.hidden && !sp.hidden && sp.open, 'the link is hidden under it, the popup is open');
  eq(fetched[fetched.length - 1], '/share?id=302', 'it asks for that item\'s panel, by id'); eq(fm.querySelector('input[name="id"]').value, '302', 'the forms carry the item\'s id'); eq(fm.querySelector('input[name="back"]').value, 'Big', 'and the folder to come back to');
  eq(sps.textContent, 'bob@x.test, 1 link', 'the summary is the answer\'s'); eq(l2.textContent, 'bob@x.test, 1 link', 'the row\'s own link follows'); eq(spp.querySelector('.share__people').children.length, 1, 'a person'); eq(spp.querySelector('.share__links').children.length, 2, 'a link, with its line');
  ok(ifd.hidden === true && iff.hidden === false, 'a file says download'); click(l4); ok(sp.parentNode === l4.parentNode && !l2.hidden, 'another row: the popup moves, the first link comes back'); ok(ifd.hidden === false && iff.hidden === true, 'a folder says see and download'); eq(fm.querySelector('input[name="id"]').value, '304');
  var mod = new Evt('click', { bubbles: true, ctrlKey: true, target: l1 }); l1.dispatchEvent(mod); ok(!mod.defaultPrevented && !l1.hidden, 'a ctrl-click is the browser\'s: the page opens elsewhere');
  /* the row menu: one, filled for its row */
  var a1 = rows[0].querySelector('td.a a.rowact'), a4 = rows[3].querySelector('td.a a.rowact');
  e = click(a1); ok(e.defaultPrevented && rp.parentNode === a1.parentNode && a1.hidden && rp.open, 'the actions link opens the one menu in its row'); eq(rpp.querySelector('input[name="id"]').value, '301', 'its forms carry the item\'s id'); eq(rn.value, 'r1', 'the rename box has the name (from data-name)');
  ok(ro.hidden && !rd.hidden && !rt.hidden, 'a picture: Download and Open in a new tab'); eq(rd.href, '/d/301', 'download, by id'); eq(rt.href, '/d/301?inline=1', 'the tab');
  click(a4); ok(!ro.hidden && rd.hidden && rt.hidden, 'a folder: Open only'); eq(ro.href, '/f/304', 'it opens the folder, by id'); ok(!a1.hidden && a4.hidden, 'the first link is back');
  print(n + ' checks, ' + fails + ' failed'); if (fails) imports.system.exit(1); imports.system.exit(0);
}
