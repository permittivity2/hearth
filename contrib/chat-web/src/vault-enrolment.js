// The Vault's words and pictures (V2b, NOT in the chat flow any more). Chat itself needs no words: its store is locked by
// a device key (engine.js). These are the parts the Vault enrolment reuses, kept here and tested so they are not dead
// by accident: the four words the CORE makes (the page never invents any), "Save to password manager", "Print recovery
// sheet", typing the words once to prove they were saved, and the animal grid (ten animals in order). Strict setup copy
// (words.js keys strict.*, sheet.*) is the deck's section 9, "now the Vault enrolment, later".
//
// `vaultEnrolment(ctx)` returns the pieces; ctx is the page's own state and helpers (app.js passes them in), so this file
// has no state of its own. The page shows them only on the preview route `#/vault-preview` when the host page asked for
// it (`data-vault-preview="1"` on #chat-app, which the test harness sets and the realm's chat site never does).
import { h, append, clear, svgEl } from './ui.js';
import { ANIMALS, animalLabel, WEB_RULES, problem, shuffle } from './passcode.js';
import { t, sheetDate } from './words.js';
import { animalSvg } from './animals.js';
import * as QR from './qr.js';

export function vaultEnrolment({ S, call, cfg, render, toast, nid, onCleanup }) {
function animalPicker({ legend, onChange }) {
    const picks = [];
    const lid = nid('hc-animals');
    const wrap = h('div', { class: 'hc-animals', role: 'group', 'aria-labelledby': lid });
    const say = h('p', { class: 'sr-only', 'aria-live': 'polite' });
    const chips = h('ol', { class: 'hc-picks', 'aria-label': 'Your picks, in order' });
    const grid = h('div', { class: 'hc-grid' });
    const veil = h('div', { class: 'hc-veil', 'aria-hidden': 'true' }, 'Hidden while this page is in the background');
    const undo = h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => { picks.pop(); draw(); say.textContent = 'Removed the last pick'; } }, 'Undo last');
    const clr = h('button', { type: 'button', class: 'btn btn-sm btn-ghost', onclick: () => { picks.length = 0; draw(); say.textContent = 'Cleared'; } }, 'Clear');
    // the picked animals are masked by default, as a PIN is: the chips show their count and positions only, a picked
    // button on the grid says "picked" without the name, the live region says "3 of 10"; "Show my picks" shows the names
    const showId = nid('hc-show-picks');
    let shown = false;
    const showPicks = h('label', { class: 'check hc-picks-show', for: showId }, h('input', { id: showId, type: 'checkbox', onchange: (e) => { shown = e.target.checked; draw(); } }), ' Show my picks');
    let order = shuffle(ANIMALS.length);
    function drawGrid() {
      clear(grid);
      for (const i of order) {
        const name = ANIMALS[i];
        const taken = picks.includes(name);
        grid.appendChild(h('button', {
          type: 'button', class: ['hc-animal', taken && 'is-picked'], dataset: { animal: name }, disabled: taken || picks.length >= WEB_RULES.animals,
          'aria-label': taken ? (shown ? `${animalLabel(name)}, picked` : 'picked') : animalLabel(name),
          onclick: () => {
            if (picks.includes(name) || picks.length >= WEB_RULES.animals) return;
            picks.push(name);
            const at = [...grid.children].findIndex((b) => b.dataset.animal === name);
            draw();
            say.textContent = `${shown ? `${animalLabel(name)}, ` : ''}${picks.length} of ${WEB_RULES.animals}`;
            const next = [...grid.children].slice(at).find((b) => !b.disabled) || [...grid.children].find((b) => !b.disabled);
            (next || undo).focus();
          },
        }, animalSvg(document, name, 52), h('span', { class: 'hc-animal__name', 'aria-hidden': 'true' }, animalLabel(name))));
      }
    }
    function drawChips() {
      clear(chips);
      picks.forEach((a, i) => chips.appendChild(h('li', { class: ['hc-chip', !shown && 'hc-chip--masked'] }, h('span', { class: 'hc-chip__n', 'aria-hidden': 'true' }, String(i + 1)),
        shown ? animalLabel(a) : h('span', { class: 'hc-chip__dot', 'aria-label': `pick ${i + 1}` }, '●'))));
      if (!picks.length) chips.appendChild(h('li', { class: 'hc-chip hc-chip--empty' }, 'Nothing picked yet'));
      undo.disabled = !picks.length; clr.disabled = !picks.length;
    }
    function draw() { drawChips(); drawGrid(); onChange && onChange(picks.slice()); }
    grid.addEventListener('keydown', (e) => {
      const keys = { ArrowRight: 1, ArrowLeft: -1, ArrowDown: 'down', ArrowUp: 'up' };
      if (!(e.key in keys)) return;
      const btns = [...grid.children];
      const at = btns.indexOf(document.activeElement);
      if (at < 0) return;
      const cols = Math.max(1, Math.round(grid.clientWidth / (btns[0].offsetWidth || 1)));
      const step = keys[e.key] === 'down' ? cols : keys[e.key] === 'up' ? -cols : keys[e.key];
      for (let j = at + step; j >= 0 && j < btns.length; j += step) { if (!btns[j].disabled) { btns[j].focus(); e.preventDefault(); return; } }
    });
    // hidden while the page is not looked at (a screenshot of the background tab, a screen share of another window);
    // shuffled again when it comes back
    const hide = () => wrap.classList.add('hc-veiled');
    const show = () => { if (!wrap.classList.contains('hc-veiled')) return; wrap.classList.remove('hc-veiled'); order = shuffle(ANIMALS.length); drawGrid(); };
    const vis = () => (document.hidden ? hide() : show());
    document.addEventListener('visibilitychange', vis);
    window.addEventListener('blur', hide);
    window.addEventListener('focus', show);
    onCleanup(() => { document.removeEventListener('visibilitychange', vis); window.removeEventListener('blur', hide); window.removeEventListener('focus', show); });
    append(wrap, h('p', { id: lid, class: 'hc-animals__legend' }, legend),
      h('div', { class: 'hc-picks-row' }, chips, h('div', { class: 'hc-picks-actions' }, undo, clr, showPicks)), say, h('div', { class: 'hc-grid-wrap' }, grid, veil));
    draw();
    return { el: wrap, value: () => picks.slice(), reset() { picks.length = 0; order = shuffle(ANIMALS.length); draw(); } };
  }

  // The animals entry: exactly ten, then the same ten again. { el, value(), confirmed(), matches(), focus(), reset() }
  function animalsEntry({ confirm = false, onChange = () => {} } = {}) {
    if (!confirm) {
      const p = animalPicker({ legend: t('unlock.animals'), onChange });
      return { el: p.el, value: () => p.value(), focus: () => p.el.querySelector('.hc-animal:not([disabled])')?.focus(), reset: () => p.reset() };
    }
    const first = animalPicker({ legend: `Pick exactly ${WEB_RULES.animals} animals, in an order you will remember. The grid is shuffled every time.`, onChange: () => onChange() });
    let second = null;
    const box = h('div', { class: 'hc-stack' }, first.el);
    const msg = h('span', { class: 'form-error', 'aria-live': 'polite' });
    const again = h('button', { type: 'button', class: 'btn', onclick: () => {
      const why = problem('animals', first.value());
      if (why) { msg.textContent = why; return; }
      msg.textContent = '';
      second = animalPicker({ legend: 'Now pick the same animals again, in the same order (the grid is shuffled).', onChange: () => onChange() });
      clear(box); box.appendChild(second.el);
      second.el.querySelector('.hc-animal')?.focus();
      onChange();
    } }, 'Next: confirm them');
    const nextRow = h('div', { class: 'form-actions' }, again, msg);
    box.appendChild(nextRow);
    return {
      el: box,
      value: () => (second ? second.value() : first.value()),
      confirmed: () => !!second,
      matches: () => !!second && first.value().join(',') === second.value().join(','),
      first: () => first.value(),
      focus: () => first.el.querySelector('.hc-animal')?.focus(),
      reset: () => { second = null; first.reset(); msg.textContent = ''; clear(box); append(box, first.el, nextRow); },
    };
  }

  // The four words typed once (the lock, the confirmation, the new-passcode check): the field, a show/hide box, and a
  // hidden username so a password manager that saved the words fills them in.
  function wordsEntry({ label = t('unlock.label'), autocomplete = 'current-password', withUser = true } = {}) {
    const id = nid('hc-words');
    const input = h('input', { id, class: 'form-input hc-words-input', type: 'password', autocomplete, spellcheck: 'false', autocapitalize: 'off', autocorrect: 'off', name: 'hearth-chat-words' });
    const showId = nid('hc-show');
    const show = h('label', { class: 'check', for: showId }, h('input', { id: showId, type: 'checkbox', onchange: (e) => { input.type = e.target.checked ? 'text' : 'password'; } }), ' Show what I type');
    const user = withUser ? h('input', { type: 'text', class: 'sr-only', tabindex: '-1', autocomplete: 'username', value: cfg.address, readonly: true, 'aria-hidden': 'true', 'aria-label': 'Account address', name: 'username' }) : null;
    return {
      el: h('div', { class: 'hc-stack' }, user, h('div', { class: 'form-row' }, h('label', { class: 'form-label', for: id }, label), input), show),
      value: () => input.value,
      focus: () => input.focus(),
      reset: () => { input.value = ''; },
    };
  }

  
  // S.ceremony = { words, step: 1 | 2, shown } is the four words this page got from the core, held here only until they are
  // confirmed (or the person leaves); nothing keeps them on disk, and nothing is sent to the realm.
  async function ensureCeremony() {
    if (S.ceremony || S.ceremonyLoading) return S.ceremony;
    S.ceremonyLoading = true;
    try { S.ceremony = { words: await call('generateWords'), step: 1, shown: true, saved: false }; } finally { S.ceremonyLoading = false; }
    render();
    return S.ceremony;
  }
  const dropCeremony = () => { S.ceremony = null; };

  // "Save to password manager": a real form (username = the account's address, password = the four words) submitted
  // without leaving the page, which is what a browser's password manager offers to save; where the page has the Credential
  // Management API (Chromium), the credential is also stored directly. Hearth keeps the words NOWHERE.
  async function saveToPasswordManager(words) {
    const text = words.join(' ');
    const form = document.getElementById('hc-save-form');
    try {
      if ('PasswordCredential' in globalThis && navigator.credentials?.store) {
        await navigator.credentials.store(new globalThis.PasswordCredential({ id: cfg.address, password: text, name: `Hearth chat (${cfg.realm})` }));
      }
    } catch { /* the form below is the other way */ }
    if (form) {
      form.querySelector('input[type=password]').value = text;
      if (form.requestSubmit) form.requestSubmit(); else form.dispatchEvent(new Event('submit', { cancelable: true }));
    }
    S.ceremony.saved = true;
    render();
  }

  // Print recovery sheet: the core's sheet content (title, the words, the QR payload, the warning, "Made on <date> for
  // <address>") laid out in a print-only element; the print stylesheet hides the rest of the page. Removed again after printing.
  async function printSheet(words) {
    const sheet = await call('recoverySheet', { words, address: cfg.address, date: sheetDate() });
    document.querySelector('.hc-sheet-print')?.remove();
    const q = QR.encode(sheet.qr_payload);
    const n = q.size + 8;
    const qr = svgEl('svg', { viewBox: `0 0 ${n} ${n}`, width: 220, height: 220, role: 'img', 'aria-label': 'QR code of your four words', class: 'hc-qr', 'shape-rendering': 'crispEdges' },
      svgEl('rect', { x: 0, y: 0, width: n, height: n, fill: '#ffffff' }), svgEl('path', { d: QR.svgPath(q), fill: '#000000' }));
    const el = h('div', { class: 'hc-sheet-print', 'data-qr': sheet.qr_payload.slice(0, 16) },
      h('h1', null, sheet.title),
      h('p', { class: 'hc-sheet-print__made' }, sheet.made_on),
      h('p', { class: 'hc-sheet-print__words' }, sheet.words_line),
      qr,
      h('p', { class: 'hc-sheet-print__warn' }, sheet.warning));
    document.body.appendChild(el);
    const remove = () => { el.remove(); window.removeEventListener('afterprint', remove); };
    window.addEventListener('afterprint', remove);
    setTimeout(remove, 120000);
    window.print();
    return el;
  }

  // The words, the three buttons, and (as a second step) typing them once. `onDone(words)` is called with the confirmed
  // words; it may throw to show a message.
  function wordsCeremonyEl({ onDone, doneLabel = t('strict.2.next'), extra = null, busyLabel = null }) {
    const c = S.ceremony;
    if (!c) { ensureCeremony().catch((e) => { S.error = e.message; }); return h('div', { class: 'hc-center' }, h('div', { class: 'spinner', role: 'status', 'aria-label': 'Preparing your words' })); }
    if (c.step === 1) {
      const shownWords = c.shown ? c.words.join(' ') : '•••• •••• •••• ••••';
      const wordsEl = h('p', { class: ['hc-words', !c.shown && 'hc-words--hidden'], 'data-testid': 'words', 'aria-live': 'polite' }, shownWords);
      const toggle = h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'aria-pressed': String(!c.shown), onclick: () => { c.shown = !c.shown; render(); } }, c.shown ? t('strict.1.hide') : t('strict.1.show'));
      const saveForm = h('form', { id: 'hc-save-form', class: 'sr-only', 'aria-hidden': 'true', autocomplete: 'on', onsubmit: (e) => e.preventDefault() },
        h('input', { type: 'text', name: 'username', autocomplete: 'username', value: cfg.address, readonly: true, tabindex: '-1', 'aria-label': 'Account address' }),
        h('input', { type: 'password', name: 'password', autocomplete: 'new-password', tabindex: '-1', 'aria-label': 'Your four words' }),
        h('button', { type: 'submit', tabindex: '-1' }, 'save'));
      return h('div', { class: 'hc-stack hc-ceremony', 'data-step': '1' },
        h('h1', { id: 'hc-setup-title' }, t('strict.1.title')),
        h('p', null, t('strict.1.body')),
        h('div', { class: 'hc-words-row' }, wordsEl, toggle),
        h('div', { class: 'form-actions hc-save-row' },
          h('button', { type: 'button', class: 'btn', 'data-testid': 'save', onclick: () => saveToPasswordManager(c.words) }, t('strict.1.save')),
          h('button', { type: 'button', class: 'btn', 'data-testid': 'print', onclick: () => printSheet(c.words).catch((e) => toast(e.message)) }, t('strict.1.print'))),
        c.saved ? h('p', { class: 'form-hint', role: 'status' }, t('strict.1.saved')) : null,
        saveForm,
        extra,
        h('div', { class: 'form-actions' }, h('button', { type: 'button', class: 'btn btn-primary', 'data-testid': 'saved', onclick: () => { c.step = 2; render(); } }, t('strict.1.next'))));
    }
    const entry = wordsEntry({ label: t('strict.2.label'), autocomplete: 'off', withUser: false });
    const err = h('p', { class: 'form-error', role: 'alert' });
    const btn = h('button', { class: 'btn btn-primary', type: 'submit' }, doneLabel);
    const form = h('form', { class: 'hc-stack hc-ceremony', 'data-step': '2', novalidate: true, onsubmit: async (e) => {
      e.preventDefault();
      err.textContent = '';
      const typed = await call('normalizeWords', { text: entry.value() });
      const want = await call('normalizeWords', { text: c.words.join(' ') });
      if (!typed.ok) { err.textContent = t('words.bad'); return; }
      if (typed.text !== want.text) { err.textContent = t('strict.2.err'); entry.reset(); entry.focus(); return; }
      btn.disabled = true; btn.classList.add('is-loading');
      if (busyLabel) btn.textContent = busyLabel;
      try { await onDone(c.words); } catch (x) { err.textContent = x.message; btn.disabled = false; btn.classList.remove('is-loading'); btn.textContent = doneLabel; }
    } },
    h('h1', { id: 'hc-setup-title' }, t('strict.2.title')),
    h('p', null, t('strict.2.body')),
    entry.el,
    err,
    extra,
    h('div', { class: 'form-actions' }, btn, h('button', { type: 'button', class: 'btn btn-ghost', onclick: () => { c.step = 1; render(); } }, t('strict.2.back'))));
    queueMicrotask(() => entry.focus());
    return form;
  }

  // lock timing (every open / daily / weekly) and the wipe after wrong passcodes: the same two settings as before, unchanged
  function lockOptions(lock = { window: 'every-open', wipeAfter: 0 }) {
    const win = h('fieldset', { class: 'hc-kinds' }, h('legend', { class: 'form-label' }, 'Ask for my four words'),
      ...[['every-open', 'Every time I open chat'], ['daily', 'Once a day'], ['weekly', 'Once a week']].map(([v, words]) => {
        const id = nid('hc-win');
        return h('label', { class: 'check', for: id }, h('input', { id, type: 'radio', name: 'hc-window', value: v, checked: lock.window === v }), ` ${words}`);
      }),
      h('p', { class: 'form-hint' }, 'Always after the browser was closed and opened again, whatever you choose here.'));
    const wipeId = nid('hc-wipe');
    const wipe = h('select', { id: wipeId, class: 'form-select', name: 'hc-wipe' }, ...[[0, 'Never (wrong guesses only wait longer and longer)'], [5, 'After 5 wrong tries in a row'], [10, 'After 10'], [20, 'After 20']]
      .map(([v, t2]) => h('option', { value: String(v), selected: lock.wipeAfter === v }, t2)));
    const el = h('div', { class: 'hc-stack' }, win, h('div', { class: 'form-row' }, h('label', { class: 'form-label', for: wipeId }, 'Erase chat on this browser after wrong tries'), wipe));
    return { el, read: () => ({ window: el.querySelector('input[name="hc-window"]:checked')?.value || 'every-open', wipeAfter: Number(wipe.value || 0) }) };
  }

  // "Save to password manager": a real form (username = the account's address, password = the four words) submitted
  // without leaving the page, which is what a browser's password manager offers to save; where the page has the Credential
  // Management API (Chromium), the credential is also stored directly. Hearth keeps the words NOWHERE.
  async function saveToPasswordManager(words) {
    const text = words.join(' ');
    const form = document.getElementById('hc-save-form');
    try {
      if ('PasswordCredential' in globalThis && navigator.credentials?.store) {
        await navigator.credentials.store(new globalThis.PasswordCredential({ id: cfg.address, password: text, name: `Hearth chat (${cfg.realm})` }));
      }
    } catch { /* the form below is the other way */ }
    if (form) {
      form.querySelector('input[type=password]').value = text;
      if (form.requestSubmit) form.requestSubmit(); else form.dispatchEvent(new Event('submit', { cancelable: true }));
    }
    S.ceremony.saved = true;
    render();
  }

  // Print recovery sheet: the core's sheet content (title, the words, the QR payload, the warning, "Made on <date> for
  // <address>") laid out in a print-only element; the print stylesheet hides the rest of the page. Removed again after printing.
  async function printSheet(words) {
    const sheet = await call('recoverySheet', { words, address: cfg.address, date: sheetDate() });
    document.querySelector('.hc-sheet-print')?.remove();
    const q = QR.encode(sheet.qr_payload);
    const n = q.size + 8;
    const qr = svgEl('svg', { viewBox: `0 0 ${n} ${n}`, width: 220, height: 220, role: 'img', 'aria-label': 'QR code of your four words', class: 'hc-qr', 'shape-rendering': 'crispEdges' },
      svgEl('rect', { x: 0, y: 0, width: n, height: n, fill: '#ffffff' }), svgEl('path', { d: QR.svgPath(q), fill: '#000000' }));
    const el = h('div', { class: 'hc-sheet-print', 'data-qr': sheet.qr_payload.slice(0, 16) },
      h('h1', null, sheet.title),
      h('p', { class: 'hc-sheet-print__made' }, sheet.made_on),
      h('p', { class: 'hc-sheet-print__words' }, sheet.words_line),
      qr,
      h('p', { class: 'hc-sheet-print__warn' }, sheet.warning));
    document.body.appendChild(el);
    const remove = () => { el.remove(); window.removeEventListener('afterprint', remove); };
    window.addEventListener('afterprint', remove);
    setTimeout(remove, 120000);
    window.print();
    return el;
  }

  // The words, the three buttons, and (as a second step) typing them once. `onDone(words)` is called with the confirmed
  // words; it may throw to show a message.
  function wordsCeremonyEl({ onDone, doneLabel = t('strict.2.next'), extra = null, busyLabel = null }) {
    const c = S.ceremony;
    if (!c) { ensureCeremony().catch((e) => { S.error = e.message; }); return h('div', { class: 'hc-center' }, h('div', { class: 'spinner', role: 'status', 'aria-label': 'Preparing your words' })); }
    if (c.step === 1) {
      const shownWords = c.shown ? c.words.join(' ') : '•••• •••• •••• ••••';
      const wordsEl = h('p', { class: ['hc-words', !c.shown && 'hc-words--hidden'], 'data-testid': 'words', 'aria-live': 'polite' }, shownWords);
      const toggle = h('button', { type: 'button', class: 'btn btn-sm btn-ghost', 'aria-pressed': String(!c.shown), onclick: () => { c.shown = !c.shown; render(); } }, c.shown ? t('strict.1.hide') : t('strict.1.show'));
      const saveForm = h('form', { id: 'hc-save-form', class: 'sr-only', 'aria-hidden': 'true', autocomplete: 'on', onsubmit: (e) => e.preventDefault() },
        h('input', { type: 'text', name: 'username', autocomplete: 'username', value: cfg.address, readonly: true, tabindex: '-1', 'aria-label': 'Account address' }),
        h('input', { type: 'password', name: 'password', autocomplete: 'new-password', tabindex: '-1', 'aria-label': 'Your four words' }),
        h('button', { type: 'submit', tabindex: '-1' }, 'save'));
      return h('div', { class: 'hc-stack hc-ceremony', 'data-step': '1' },
        h('h1', { id: 'hc-setup-title' }, t('strict.1.title')),
        h('p', null, t('strict.1.body')),
        h('div', { class: 'hc-words-row' }, wordsEl, toggle),
        h('div', { class: 'form-actions hc-save-row' },
          h('button', { type: 'button', class: 'btn', 'data-testid': 'save', onclick: () => saveToPasswordManager(c.words) }, t('strict.1.save')),
          h('button', { type: 'button', class: 'btn', 'data-testid': 'print', onclick: () => printSheet(c.words).catch((e) => toast(e.message)) }, t('strict.1.print'))),
        c.saved ? h('p', { class: 'form-hint', role: 'status' }, t('strict.1.saved')) : null,
        saveForm,
        extra,
        h('div', { class: 'form-actions' }, h('button', { type: 'button', class: 'btn btn-primary', 'data-testid': 'saved', onclick: () => { c.step = 2; render(); } }, t('strict.1.next'))));
    }
    const entry = wordsEntry({ label: t('strict.2.label'), autocomplete: 'off', withUser: false });
    const err = h('p', { class: 'form-error', role: 'alert' });
    const btn = h('button', { class: 'btn btn-primary', type: 'submit' }, doneLabel);
    const form = h('form', { class: 'hc-stack hc-ceremony', 'data-step': '2', novalidate: true, onsubmit: async (e) => {
      e.preventDefault();
      err.textContent = '';
      const typed = await call('normalizeWords', { text: entry.value() });
      const want = await call('normalizeWords', { text: c.words.join(' ') });
      if (!typed.ok) { err.textContent = t('words.bad'); return; }
      if (typed.text !== want.text) { err.textContent = t('strict.2.err'); entry.reset(); entry.focus(); return; }
      btn.disabled = true; btn.classList.add('is-loading');
      if (busyLabel) btn.textContent = busyLabel;
      try { await onDone(c.words); } catch (x) { err.textContent = x.message; btn.disabled = false; btn.classList.remove('is-loading'); btn.textContent = doneLabel; }
    } },
    h('h1', { id: 'hc-setup-title' }, t('strict.2.title')),
    h('p', null, t('strict.2.body')),
    entry.el,
    err,
    extra,
    h('div', { class: 'form-actions' }, btn, h('button', { type: 'button', class: 'btn btn-ghost', onclick: () => { c.step = 1; render(); } }, t('strict.2.back'))));
    queueMicrotask(() => entry.focus());
    return form;
  }

  
  return { animalPicker, animalsEntry, wordsEntry, ensureCeremony, dropCeremony, saveToPasswordManager, printSheet, wordsCeremonyEl };
}
