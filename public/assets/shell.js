/*
 * What every page shares on the client: the ⌘K search, G-chords between
 * sections, click-to-copy, and the account button in the header.
 *
 * Plain script, no modules and no build, so a server-rendered page can load
 * it with a defer attribute and the dashboard can load it beside app.js.
 */
(function () {
  'use strict';

  var esc = function (value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (ch) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch];
    });
  };

  var CVE_ID = /^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|EUVD-\d{4}-\d+)$/i;

  /* ---------- account ---------- */

  /** The session token's own claims, read without a request. */
  function sessionClaims() {
    try {
      var raw = localStorage.getItem('cvefeed.sb.token') || sessionStorage.getItem('cvefeed.sb.token');
      var s = JSON.parse(raw || 'null');
      var part = s && s.token && String(s.token).split('.')[1];
      if (!part) return null;
      var json = atob(part.replace(/-/g, '+').replace(/_/g, '/'));
      return JSON.parse(decodeURIComponent(escape(json))) || null;
    } catch (e) { return null; }
  }

  /** The signed-in user's email, from the session token. */
  function sessionEmail() {
    var c = sessionClaims();
    return c ? String(c.email || (c.user_metadata && c.user_metadata.email) || '') : '';
  }

  /**
   * One letter for the avatar: the first letter of the name the sign-in
   * provider gave, else of the email. Empty when neither is known, and the
   * person glyph in the markup stays.
   */
  function sessionInitial() {
    var c = sessionClaims();
    if (!c) return '';
    var m = c.user_metadata || {};
    var source = String(m.full_name || m.name || m.user_name || c.email || m.email || '');
    var letter = source.match(/[\p{L}\p{N}]/u);
    return letter ? letter[0].toUpperCase() : '';
  }

  /** Put the initial and email into the account corner; safe to call again. */
  function paintAccount(slot) {
    var initial = sessionInitial();
    if (initial) slot.querySelectorAll('[data-account-initial]').forEach(function (n) { n.textContent = initial; });
    var email = sessionEmail();
    var line = slot.querySelector('[data-account-email]');
    if (line && email) { line.textContent = email; line.title = email; }
  }

  /**
   * The account menu: what is yours (scans, keys, usage), connecting an
   * agent, and signing out, from any page. A menu button: Enter, Space or a
   * click opens it, arrows move, Escape and a click elsewhere close it.
   */
  function menu(slot) {
    var button = slot.querySelector('.account-chip');
    var pop = slot.querySelector('.account-pop');
    if (!button || !pop) return;

    paintAccount(slot);
    // A session can arrive after this ran: claimed from the URL, or signed in
    // in another tab. Both flip <html data-auth>, so repaint when it does.
    if (window.MutationObserver) {
      new MutationObserver(function () { paintAccount(slot); })
        .observe(document.documentElement, { attributes: true, attributeFilter: ['data-auth'] });
    }
    if (/^\/account(\/|$)/.test(location.pathname)) button.setAttribute('aria-current', 'page');
    pop.querySelectorAll('a[role="menuitem"]').forEach(function (a) {
      if (a.getAttribute('href') === location.pathname) a.setAttribute('aria-current', 'page');
    });

    var items = function () { return Array.prototype.slice.call(pop.querySelectorAll('[role="menuitem"]')); };
    function open(focusFirst) {
      pop.hidden = false;
      button.setAttribute('aria-expanded', 'true');
      if (focusFirst) items()[0].focus();
    }
    function close(refocus) {
      if (pop.hidden) return;
      pop.hidden = true;
      button.setAttribute('aria-expanded', 'false');
      if (refocus) button.focus();
    }
    button.addEventListener('click', function () { if (pop.hidden) open(false); else close(false); });
    button.addEventListener('keydown', function (event) {
      if (event.key === 'ArrowDown') { event.preventDefault(); open(true); }
    });
    pop.addEventListener('keydown', function (event) {
      var list = items();
      var at = list.indexOf(document.activeElement);
      if (event.key === 'ArrowDown') { event.preventDefault(); list[(at + 1) % list.length].focus(); }
      else if (event.key === 'ArrowUp') { event.preventDefault(); list[(at - 1 + list.length) % list.length].focus(); }
      else if (event.key === 'Escape') { event.preventDefault(); close(true); }
      else if (event.key === 'Tab') close(false);
    });
    document.addEventListener('click', function (event) {
      if (!slot.contains(event.target)) close(false);
    });

    var out = pop.querySelector('[data-signout]');
    if (out) out.addEventListener('click', function () {
      try { localStorage.removeItem('cvefeed.sb.token'); localStorage.removeItem('cvefeed.sb.checked'); sessionStorage.removeItem('cvefeed.sb.token'); } catch (e) { /* ignore */ }
      document.documentElement.setAttribute('data-auth', 'out');
      close(false);
      // A private page has nothing left to show; elsewhere, stay put.
      if (/^\/(scans|account)(\/|$)/.test(location.pathname)) location.assign('/');
      else toast('Signed out');
    });
  }

  // Both states of the account corner are in the markup, and the auth hint in
  // <head> already chose one before the first paint. What is left: mark the
  // scans link when on /scans, bring a sign-in back to this page, and follow
  // another tab that signs in or out.
  (function account() {
    var slot = document.querySelector('[data-account]');
    if (!slot) return;
    menu(slot);
    var signin = slot.querySelector('[data-signin]');
    // Which provider this session came from, when session.js recorded it.
    var via = slot.querySelector('[data-account-provider]');
    if (via) {
      var provider = null;
      try {
        var stored = JSON.parse(localStorage.getItem('cvefeed.sb.token') || 'null');
        provider = stored && ({ github: 'GitHub', google: 'Google' })[stored.provider];
      } catch (e) { /* storage refused */ }
      via.textContent = provider ? 'with ' + provider : '';
    }
    var here = location.pathname + location.search;
    if (signin && location.pathname !== '/signin') {
      signin.setAttribute('href', '/signin?next=' + encodeURIComponent(here));
    }
    window.addEventListener('storage', function (event) {
      if (event.key !== 'cvefeed.sb.token' && event.key !== null) return;
      var live = false;
      try {
        var s = JSON.parse(localStorage.getItem('cvefeed.sb.token') || 'null');
        live = Boolean(s && s.token && (!s.expiresAt || Date.now() < s.expiresAt - 60000));
      } catch (e) { /* storage refused: leave the page as it is */ return; }
      document.documentElement.setAttribute('data-auth', live ? 'in' : 'out');
    });

    // The header trusts the stored token, which the server may no longer
    // honour (signed out elsewhere, revoked). Pages that make no account call
    // would show "Account" for a dead session, so ask once every few minutes.
    // Only a 401 ends it: an outage (503) or no network leaves things alone.
    if (document.documentElement.getAttribute('data-auth') !== 'in' || !window.fetch) return;
    var CHECKED = 'cvefeed.sb.checked';
    var session;
    try { session = JSON.parse(localStorage.getItem('cvefeed.sb.token') || 'null'); } catch (e) { return; }
    if (!session || !session.token) return;
    var tag = String(session.token).slice(-16);
    try {
      var last = JSON.parse(localStorage.getItem(CHECKED) || 'null');
      if (last && last.tag === tag && Date.now() - last.at < 5 * 60000) return;
    } catch (e) { /* check anyway */ }
    fetch('/account/api/session', { headers: { Authorization: 'Bearer ' + session.token }, cache: 'no-store' })
      .then(function (r) {
        if (r.status === 401) {
          try { localStorage.removeItem('cvefeed.sb.token'); localStorage.removeItem(CHECKED); } catch (e) { /* ignore */ }
          document.documentElement.setAttribute('data-auth', 'out');
          toast('Your session has ended. Sign in again.', { notice: true });
        } else if (r.ok) {
          try { localStorage.setItem(CHECKED, JSON.stringify({ tag: tag, at: Date.now() })); } catch (e) { /* ignore */ }
        }
      }, function () { /* offline: say nothing */ });
  })();

  /* ---------- copy ---------- */

  var toastTimer = null;
  function toast(text, opts) {
    var notice = opts && opts.notice; // news, not a confirmation: no tick, longer

    var el = document.getElementById('shell-toast');
    if (!el) {
      el = document.createElement('div');
      el.id = 'shell-toast';
      el.className = 'toast';
      el.setAttribute('role', 'status');
      document.body.appendChild(el);
    }
    el.innerHTML = (notice ? '' : '<svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><path d="M3 8.5l3 3 7-7" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>') +
      esc(text) + '<span class="kbd">esc</span>';
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.hidden = true; }, notice ? 5000 : 1800);
  }

  /** navigator.clipboard needs a secure context; plain HTTP falls back. */
  function copyText(value) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(value).then(function () { return true; }, function () { return legacyCopy(value); });
    }
    return Promise.resolve(legacyCopy(value));
  }
  function legacyCopy(value) {
    try {
      var scratch = document.createElement('textarea');
      scratch.value = value;
      scratch.setAttribute('readonly', '');
      scratch.style.cssText = 'position:fixed;top:-1000px;opacity:0';
      document.body.appendChild(scratch);
      scratch.select();
      var ok = document.execCommand('copy');
      scratch.remove();
      return ok;
    } catch (e) { return false; }
  }

  window.CvefeedShell = { copyText: copyText, toast: toast, escapeHtml: esc };

  document.addEventListener('click', function (event) {
    var button = event.target.closest('[data-copy]');
    if (!button) return;
    event.preventDefault();
    var value = button.getAttribute('data-copy');
    if (value === '@href') value = window.location.href.split('#')[0];
    copyText(value).then(function (ok) {
      button.dataset.copied = ok ? 'yes' : 'failed';
      if (ok) toast(button.getAttribute('data-copy-toast') || 'Copied to clipboard');
      clearTimeout(button._copyTimer);
      button._copyTimer = setTimeout(function () { delete button.dataset.copied; }, 1400);
    });
  });

  /* ---------- ⌘K ---------- */

  var GOTO = [
    { href: '/feed', title: 'Feed', note: 'What to patch first', keys: 'G F' },
    { href: '/exploited', title: 'Exploited in the wild', note: 'CISA KEV, by federal deadline', keys: 'G E' },
    { href: '/ai-stack', title: 'AI stack', note: 'Inference, agents, MCP, vector stores, MLOps', keys: 'G A' },
    { href: '/vendor', title: 'Vendors', note: 'Vendors, products and packages', keys: 'G V' },
    { href: '/dependencies', title: 'Dependencies', note: 'Paste a lockfile and get a worklist', keys: 'G D' },
    { href: '/mcp', title: 'API & MCP', note: 'Connect your agent', keys: 'G M' },
    { href: '/earn', title: 'Get paid for research', note: 'Which programs pay for what you find', keys: 'G R' },
  ];

  var palette = null;
  var items = [];
  var active = 0;
  var inflight = null;
  var timer = null;
  var lastFocus = null;

  function sevClass(item) {
    return 's-' + (item.severity || 'none');
  }

  function exploitPill(item) {
    var x = item.exploitation || {};
    if (item.exploited) return '<span class="pill pill-crit"><span class="dot dot-crit"></span>In the wild</span>';
    if (x.weaponized) return '<span class="pill pill-high"><span class="dot dot-high"></span>Metasploit</span>';
    if (x.publicExploit) return '<span class="pill pill-high">Public exploit</span>';
    if (x.publicPoc) return '<span class="pill pill-med">Proof of concept</span>';
    if (x.scannable) return '<span class="pill">Nuclei template</span>';
    return '';
  }

  function build() {
    var backdrop = document.createElement('div');
    backdrop.className = 'palette-backdrop';
    backdrop.hidden = true;
    var box = document.createElement('div');
    box.className = 'palette';
    box.setAttribute('role', 'dialog');
    box.setAttribute('aria-modal', 'true');
    box.setAttribute('aria-label', 'Search');
    box.hidden = true;
    box.innerHTML =
      '<div class="palette-input-row">' +
      '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><circle cx="7" cy="7" r="5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M11 11l3.5 3.5" stroke="currentColor" stroke-width="1.5"/></svg>' +
      '<input class="palette-input" type="text" placeholder="Search a CVE, package, vendor or keyword" autocomplete="off" spellcheck="false" ' +
      'role="combobox" aria-expanded="true" aria-controls="palette-list" aria-autocomplete="list">' +
      '<span class="kbd">esc</span></div>' +
      '<div class="palette-body" id="palette-list" role="listbox"></div>' +
      '<div class="palette-foot"><span class="row"><span class="kbd">↑</span><span class="kbd">↓</span>move</span>' +
      '<span class="row"><span class="kbd">↵</span>open</span><span style="flex:1"></span><span>Type a CVE ID to jump straight to it</span></div>';
    document.body.appendChild(backdrop);
    document.body.appendChild(box);

    backdrop.addEventListener('click', close);
    var input = box.querySelector('input');
    input.addEventListener('input', function () { schedule(input.value); });
    input.addEventListener('keydown', function (event) {
      if (event.key === 'ArrowDown') { event.preventDefault(); move(1); }
      else if (event.key === 'ArrowUp') { event.preventDefault(); move(-1); }
      else if (event.key === 'Enter') { event.preventDefault(); choose(items[active]); }
      else if (event.key === 'Escape') { event.preventDefault(); close(); }
      else if (event.key === 'Tab') { event.preventDefault(); close(); }
    });
    box.querySelector('.palette-body').addEventListener('mousemove', function (event) {
      var option = event.target.closest('[data-index]');
      if (option && Number(option.dataset.index) !== active) { active = Number(option.dataset.index); paintActive(); }
    });
    box.querySelector('.palette-body').addEventListener('click', function (event) {
      var option = event.target.closest('[data-index]');
      if (!option) return;
      event.preventDefault();
      choose(items[Number(option.dataset.index)]);
    });

    palette = { backdrop: backdrop, box: box, input: input, list: box.querySelector('.palette-body') };
  }

  function open(initial) {
    if (!palette) build();
    lastFocus = document.activeElement;
    palette.backdrop.hidden = false;
    palette.box.hidden = false;
    palette.input.value = initial || '';
    shown = { s: null, v: null };
    render(palette.input.value, null, null);
    if (palette.input.value) schedule(palette.input.value);
    palette.input.focus();
  }

  function close() {
    if (!palette) return;
    palette.backdrop.hidden = true;
    palette.box.hidden = true;
    if (inflight) inflight.abort();
    if (lastFocus && lastFocus.focus) lastFocus.focus();
  }

  function isOpen() { return palette && !palette.box.hidden; }

  // The last answer stays on screen while the next one is fetched, so the
  // list does not empty and refill on every keystroke.
  var shown = { s: null, v: null };
  function schedule(term) {
    clearTimeout(timer);
    if (term.trim().length < 2) shown = { s: null, v: null };
    render(term, shown.s, shown.v, true);
    timer = setTimeout(function () { search(term.trim()); }, 140);
  }

  function search(term) {
    if (inflight) inflight.abort();
    if (term.length < 2) { shown = { s: null, v: null }; render(term, [], []); return; }
    var controller = new AbortController();
    inflight = controller;
    var opts = { signal: controller.signal };
    var suggest = fetch('/api/suggest?q=' + encodeURIComponent(term), opts)
      .then(function (r) { return r.ok ? r.json() : { suggestions: [] }; })
      .then(function (d) { return d.suggestions || []; }, function () { return []; });
    var feed = fetch('/api/feed?limit=5&q=' + encodeURIComponent(term), opts)
      .then(function (r) { return r.ok ? r.json() : { items: [] }; })
      .then(function (d) { return d.items || []; }, function () { return []; });
    Promise.all([suggest, feed]).then(function (results) {
      if (controller.signal.aborted || !isOpen() || palette.input.value.trim() !== term) return;
      shown = { s: results[0], v: results[1] };
      render(term, results[0], results[1]);
    });
  }

  var KIND = { package: 'Package', vendor: 'Vendor', product: 'Product', subject: 'Project' };
  var HUB = { package: '/package/', vendor: '/vendor/', product: '/product/' };

  function render(term, suggestions, vulns, pending) {
    var t = (term || '').trim();
    items = [];
    var html = '';

    if (CVE_ID.test(t)) {
      items.push({ href: '/cve/' + encodeURIComponent(t.toUpperCase()) });
      html += '<div class="lbl palette-group">Go straight to</div>' + option(items.length - 1,
        '<span class="palette-glyph">ID</span>', esc(t.toUpperCase()), 'Open the merged record', '<span class="kbd">↵</span>');
    }

    if (suggestions && suggestions.length) {
      html += '<div class="lbl palette-group">Names</div>';
      suggestions.slice(0, 5).forEach(function (s) {
        var label = s.label || s.value;
        var base = HUB[s.kind];
        var href = base ? base + encodeURIComponent(String(s.value).trim().toLowerCase()) : '/feed?q=' + encodeURIComponent(s.value);
        var glyph = s.ecosystem ? esc(String(s.ecosystem).slice(0, 4)) : esc((KIND[s.kind] || 'Name').charAt(0));
        items.push({ href: href });
        html += option(items.length - 1, '<span class="palette-glyph" style="color:var(--text)">' + glyph + '</span>',
          esc(label) + (s.ecosystem ? ' <span class="mono faint" style="font-size:11px">' + esc(s.ecosystem) + '</span>' : ''),
          [KIND[s.kind] || s.kind, s.count ? s.count + ' on record' : null].filter(Boolean).join(' · '), '');
      });
    }

    if (vulns && vulns.length) {
      html += '<div class="lbl palette-group">Vulnerabilities</div>';
      vulns.forEach(function (v) {
        var id = v.cveId || v.ghsaId || v.advisoryId || v.id;
        items.push({ href: '/cve/' + encodeURIComponent(id) });
        var score = v.score != null ? Number(v.score).toFixed(1) : '—';
        html += option(items.length - 1,
          '<span class="score sm ' + sevClass(v) + '" style="min-width:28px">' + esc(score) + '</span>',
          esc(id) + ' · ' + esc(v.title || ''),
          esc([v.vendor, v.product].filter(Boolean).join(' · ') || v.description || ''), exploitPill(v));
      });
    }

    // While the names and records are on their way, say so where they will
    // appear; once they are in and there are none, say that instead.
    if (t.length >= 2 && pending) {
      html += '<div class="palette-empty palette-searching" role="status"><span class="spinner"></span>Searching…</div>';
    } else if (t.length >= 2 && suggestions && vulns && !suggestions.length && !vulns.length && !CVE_ID.test(t)) {
      html += '<div class="palette-empty">No names or records match “' + esc(t) + '”.</div>';
    }

    if (t.length >= 2) {
      items.push({ href: '/feed?q=' + encodeURIComponent(t) });
      html += '<div class="lbl palette-group">Search</div>' + option(items.length - 1,
        '<span class="palette-glyph">→</span>', 'Every record that mentions “' + esc(t) + '”', 'Ranked in the feed', '');
    }

    var gotos = GOTO.filter(function (g) {
      return !t || (g.title + ' ' + g.note).toLowerCase().indexOf(t.toLowerCase()) !== -1;
    });
    if (gotos.length) {
      html += '<div class="lbl palette-group">Go to</div>';
      gotos.forEach(function (g) {
        items.push({ href: g.href });
        html += option(items.length - 1, '<span class="palette-glyph">→</span>', esc(g.title), esc(g.note), '<span class="kbd">' + g.keys + '</span>');
      });
    }

    if (!html) html = '<div class="palette-empty">Nothing matches. Try a CVE ID, a package name or a vendor.</div>';

    palette.list.innerHTML = html;
    active = 0;
    paintActive();
  }

  function option(index, lead, title, note, tail) {
    return '<a class="palette-item" role="option" id="palette-opt-' + index + '" data-index="' + index + '" href="#">' +
      lead + '<div class="grow"><div>' + title + '</div>' + (note ? '<div>' + note + '</div>' : '') + '</div>' + (tail || '') + '</a>';
  }

  function paintActive() {
    var options = palette.list.querySelectorAll('[data-index]');
    options.forEach(function (o) { o.setAttribute('aria-selected', String(Number(o.dataset.index) === active)); });
    var current = palette.list.querySelector('[data-index="' + active + '"]');
    if (current) {
      palette.input.setAttribute('aria-activedescendant', current.id);
      current.scrollIntoView({ block: 'nearest' });
    }
  }

  function move(delta) {
    if (!items.length) return;
    active = (active + delta + items.length) % items.length;
    paintActive();
  }

  function choose(item) {
    if (!item) return;
    window.location.assign(item.href);
  }

  document.addEventListener('click', function (event) {
    var trigger = event.target.closest('[data-palette-open]');
    if (!trigger) return;
    event.preventDefault();
    open(trigger.getAttribute('data-palette-query') || '');
  });

  /* ---------- keyboard ---------- */

  var chord = null;
  var CHORDS = { f: '/feed', t: '/feed', h: '/', e: '/exploited', a: '/ai-stack', d: '/dependencies', v: '/vendor', m: '/mcp', r: '/earn' };

  function typing(target) {
    return target && (target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(target.tagName));
  }

  /* ---------- table labels for small screens ---------- */

  // On a phone a CVE table turns each row into a card, and the column
  // heading has to travel with its value. Copy each heading onto its cells
  // as data-label; the stylesheet shows it only when the header is hidden.
  function labelTables() {
    var tables = document.querySelectorAll('table.t');
    for (var i = 0; i < tables.length; i++) {
      var table = tables[i];
      if (!table.tHead || !table.tHead.rows.length) continue;
      var labels = [];
      var heads = table.tHead.rows[0].cells;
      for (var h = 0; h < heads.length; h++) {
        for (var span = 0; span < heads[h].colSpan; span++) labels.push(heads[h].textContent.trim());
      }
      for (var b = 0; b < table.tBodies.length; b++) {
        var rows = table.tBodies[b].rows;
        for (var r = 0; r < rows.length; r++) {
          var col = 0;
          var cells = rows[r].cells;
          for (var c = 0; c < cells.length; c++) {
            if (!cells[c].hasAttribute('data-label')) cells[c].setAttribute('data-label', cells[c].colSpan > 1 ? '' : (labels[col] || ''));
            col += cells[c].colSpan;
          }
        }
      }
    }
  }

  var labelQueued = false;
  function queueLabels() {
    if (labelQueued) return;
    labelQueued = true;
    requestAnimationFrame(function () { labelQueued = false; labelTables(); });
  }
  labelTables();
  if (window.MutationObserver) new MutationObserver(queueLabels).observe(document.body, { childList: true, subtree: true });

  document.addEventListener('keydown', function (event) {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      if (isOpen()) close(); else open('');
      return;
    }
    if (isOpen() || typing(event.target) || event.metaKey || event.ctrlKey || event.altKey) return;

    if (event.key === '/') {
      event.preventDefault();
      // A page with its own search field (the feed) takes "/" there.
      var own = document.querySelector('[data-page-search]');
      if (own) { own.focus(); own.select(); } else open('');
      return;
    }
    if (event.key === 'Escape') {
      var t = document.getElementById('shell-toast');
      if (t) t.hidden = true;
      return;
    }

    var key = event.key.toLowerCase();
    if (chord && CHORDS[key]) {
      clearTimeout(chord);
      chord = null;
      window.location.assign(CHORDS[key]);
      return;
    }
    if (key === 'g') {
      clearTimeout(chord);
      chord = setTimeout(function () { chord = null; }, 900);
    }
  });

  /* ---------- the Developers menu ---------- */

  document.querySelectorAll('[data-nav-menu]').forEach(function (wrap) {
    var button = wrap.querySelector('.nav-menu-btn');
    var pop = wrap.querySelector('.nav-menu-pop');
    if (!button || !pop) return;
    var items = function () { return Array.prototype.slice.call(pop.querySelectorAll('[role="menuitem"]')); };
    function open(focusFirst) {
      pop.hidden = false;
      button.setAttribute('aria-expanded', 'true');
      if (focusFirst) items()[0].focus();
    }
    function close(refocus) {
      if (pop.hidden) return;
      pop.hidden = true;
      button.setAttribute('aria-expanded', 'false');
      if (refocus) button.focus();
    }
    button.addEventListener('click', function () { if (pop.hidden) open(false); else close(false); });
    button.addEventListener('keydown', function (event) {
      if (event.key === 'ArrowDown') { event.preventDefault(); open(true); }
    });
    pop.addEventListener('keydown', function (event) {
      var list = items();
      var at = list.indexOf(document.activeElement);
      if (event.key === 'ArrowDown') { event.preventDefault(); list[(at + 1) % list.length].focus(); }
      else if (event.key === 'ArrowUp') { event.preventDefault(); list[(at - 1 + list.length) % list.length].focus(); }
      else if (event.key === 'Escape') { event.preventDefault(); close(true); }
      else if (event.key === 'Tab') close(false);
    });
    document.addEventListener('click', function (event) { if (!wrap.contains(event.target)) close(false); });
  });

  /* ---------- the menu on narrow screens ---------- */

  (function () {
    var toggle = document.querySelector('.nav-toggle');
    var header = document.querySelector('.shell-header');
    var nav = document.getElementById('site-nav');
    if (!toggle || !header || !nav) return;
    function set(open) {
      header.classList.toggle('nav-open', open);
      toggle.setAttribute('aria-expanded', String(open));
      toggle.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
    }
    toggle.addEventListener('click', function () {
      var open = toggle.getAttribute('aria-expanded') !== 'true';
      set(open);
      if (open) { var first = nav.querySelector('a'); if (first) first.focus(); }
    });
    nav.addEventListener('click', function (event) { if (event.target.closest('a')) set(false); });
    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape' && header.classList.contains('nav-open')) { set(false); toggle.focus(); }
    });
    document.addEventListener('click', function (event) {
      if (header.classList.contains('nav-open') && !header.contains(event.target)) set(false);
    });
    window.matchMedia('(min-width: 901px)').addEventListener('change', function (m) { if (m.matches) set(false); });
  })();
})();
