/* ===========================================================================
   Hearth's app shell behaviour (served at /_theme/shell.js on every site).
   ---------------------------------------------------------------------------
   Deliberately NOT a port of the marketing site's main.js. That file:
     * hijacks any #contact-form submit and fires a demo alert() -- which would
       break real forms in an app;
     * hijacks anchor clicks for smooth scrolling, fighting hash-based tab
       routing (which both apps use), and only binds anchors present at load;
     * drives .fade-in, which sets opacity:0 and leaves content permanently
       invisible if the script does not run or the element arrives later.
   This is a small, self-contained replacement for the shell only.

   Everything is delegated from document, so markup injected later still works.
   =========================================================================== */
(function () {
  'use strict';

  /* --- dropdown menus ---------------------------------------------------
     Trigger:  <button class="profile-btn" data-menu="account-menu" aria-expanded="false">
     Panel:    <div class="menu" id="account-menu">
     Markup: header.html.ep, which uses
     .profile-btn + .menu and toggles an `open` class. */
  function closeAll(except) {
    document.querySelectorAll('.menu.open').forEach(function (m) {
      if (m === except) return;
      m.classList.remove('open');
      var t = document.querySelector('[data-menu="' + m.id + '"]');
      if (t) t.setAttribute('aria-expanded', 'false');
    });
  }

  function panelFor(trigger) {
    var id = trigger.getAttribute('data-menu');
    if (id) return document.getElementById(id);
    // fallback: the .menu inside the same .profile wrapper (existing markup)
    var wrap = trigger.closest('.profile');
    return wrap ? wrap.querySelector('.menu') : null;
  }

  document.addEventListener('click', function (e) {
    // A modified click (Ctrl, Cmd, Shift, Alt) or a non-primary button means "open this in a new tab
    // or window": that is the browser's business, so the shell never touches it. (A middle click fires
    // auxclick, not click, in today's browsers; the button check is for the ones that still send click.)
    if (e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
    var trigger = e.target.closest('[data-menu], .profile-btn');
    if (trigger) {
      var panel = panelFor(trigger);
      if (panel) {
        e.preventDefault();
        var willOpen = !panel.classList.contains('open');
        closeAll(panel);
        panel.classList.toggle('open', willOpen);
        trigger.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
        if (willOpen) {
          var first = panel.querySelector('.menu-item, a, button');
          if (first && first.focus) first.focus();
        }
        return;
      }
    }
    // a click inside an open menu should not close it (let the item act first)
    if (e.target.closest('.menu')) return;
    closeAll(null);
  });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') {
      var open = document.querySelector('.menu.open');
      if (open) {
        var t = document.querySelector('[data-menu="' + open.id + '"]');
        closeAll(null);
        if (t && t.focus) t.focus();   // return focus to the trigger
      }
      var modal = document.querySelector('.modal.open');
      if (modal) window.HearthShell.closeModal(modal.id);
    }
  });

  /* --- modal / drawer ---------------------------------------------------- */
  function backdrop() {
    var b = document.querySelector('.backdrop');
    if (!b) { b = document.createElement('div'); b.className = 'backdrop'; document.body.appendChild(b); }
    return b;
  }
  var lastFocus = null;

  function openModal(id) {
    var m = document.getElementById(id); if (!m) return;
    lastFocus = document.activeElement;
    backdrop().classList.add('open');
    m.classList.add('open');
    var f = m.querySelector('input, button, select, textarea, [tabindex]');
    if (f && f.focus) f.focus();
  }
  function closeModal(id) {
    var m = id ? document.getElementById(id) : document.querySelector('.modal.open');
    if (m) m.classList.remove('open');
    backdrop().classList.remove('open');
    if (lastFocus && lastFocus.focus) lastFocus.focus();
  }
  document.addEventListener('click', function (e) {
    var o = e.target.closest('[data-modal-open]');
    if (o) { e.preventDefault(); openModal(o.getAttribute('data-modal-open')); return; }
    if (e.target.closest('[data-modal-close]') || e.target.classList.contains('backdrop')) closeModal();
  });

  /* --- focus trap while a modal is open ---------------------------------- */
  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Tab') return;
    var m = document.querySelector('.modal.open'); if (!m) return;
    var f = m.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), select, textarea, [tabindex]:not([tabindex="-1"])');
    if (!f.length) return;
    var first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  });

  /* --- toasts ------------------------------------------------------------ */
  function toast(message, kind, ms) {
    var host = document.querySelector('.toasts');
    if (!host) { host = document.createElement('div'); host.className = 'toasts'; document.body.appendChild(host); }
    var el = document.createElement('div');
    el.className = 'toast' + (kind ? ' toast--' + kind : '');
    el.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    var span = document.createElement('span'); span.textContent = message; el.appendChild(span);
    var x = document.createElement('button');
    x.className = 'toast__close'; x.type = 'button';
    x.setAttribute('aria-label', 'Dismiss'); x.textContent = '×';
    x.addEventListener('click', function () { el.remove(); });
    el.appendChild(x);
    host.appendChild(el);
    // errors stay until dismissed; anything else self-clears
    if (kind !== 'error') setTimeout(function () { el.remove(); }, ms || 4000);
    return el;
  }

  /* --- popovers (details.pop, theme.css) ----------------------------------
     The <details> opens and closes by itself; this adds what it cannot: one
     open at a time, focus into the panel, Escape, and the .pop__close button. */
  document.addEventListener('toggle', function (e) {
    var d = e.target;
    if (!(d instanceof HTMLDetailsElement) || !d.open || !d.classList.contains('pop')) return;
    document.querySelectorAll('details.pop[open]').forEach(function (o) { if (o !== d) o.open = false; });
    var first = d.querySelector('.pop__panel input:not([type=hidden]), .pop__panel a, .pop__panel button');
    if (first && first.focus) first.focus();
  }, true);
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') document.querySelectorAll('details.pop[open]').forEach(function (o) { o.open = false; }); });
  document.addEventListener('click', function (e) { var b = e.target.closest('.pop__close'); if (b) { var d = b.closest('details'); if (d) d.open = false; } });

  /* --- the invite box (docs/invites.md) -------------------------------------
     form[data-invite] posts to the login (another site of the suite: the cookie is the suite's, the login answers
     this origin); the answer comes back as a toast and the placeholder counts down. Without a script, or when the
     request cannot be made, the form posts the plain way and the login answers a page with a link back. */
  document.addEventListener('submit', function (e) {
    var f = e.target;
    if (!f || !f.hasAttribute || !f.hasAttribute('data-invite') || !window.fetch || !window.URLSearchParams) return;
    e.preventDefault();
    var input = f.querySelector('input[name="address"]'), btn = f.querySelector('button');
    if (!input || !input.value.trim()) { if (input) input.focus(); return; }
    if (btn) btn.disabled = true;
    var body = new URLSearchParams(new FormData(f));
    fetch(f.action, { method: 'POST', credentials: 'include', headers: { 'Accept': 'application/json' }, body: body })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
      .then(function (x) {
        var j = x.j || {};
        toast(x.ok ? (j.said || 'Invite sent.') : (j.error || 'The invite could not be sent.'), x.ok ? 'ok' : 'error', 6000);
        if (x.ok) input.value = '';
        if (j.words) { input.placeholder = j.words; input.setAttribute('aria-label', j.words + ': invite someone by email'); }
        var open = j.open !== false;
        input.disabled = !open; if (btn) btn.disabled = !open;
        f.classList.toggle('is-closed', !open);
      })
      .catch(function () { if (btn) btn.disabled = false; f.removeAttribute('data-invite'); f.submit(); });
  });

  window.HearthShell = { toast: toast, openModal: openModal, closeModal: closeModal, closeMenus: function () { closeAll(null); } };
})();
