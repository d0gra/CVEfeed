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

  (function account() {
    var slot = document.querySelector('[data-account]');
    if (!slot) return;
    try {
      var raw = localStorage.getItem('cvefeed.sb.token');
      if (!raw) return;
      var session = JSON.parse(raw);
      if (!session || !session.token || (session.expiresAt && Date.now() > session.expiresAt - 60000)) return;
      // Signed in: your scans sit beside the account, where a product keeps
      // the things that are yours.
      slot.innerHTML = '<a class="shell-link account-scans" href="/scans"' +
        (location.pathname.indexOf('/scans') === 0 ? ' aria-current="page"' : '') + '>Scans</a>' +
        '<a class="account-chip" href="/mcp" title="Your account, API keys and allowance">' +
        '<span class="avatar">You</span><span>Account</span></a>';
    } catch (e) { /* storage refused: stay signed out in the header */ }
  })();

  /* ---------- copy ---------- */

  var toastTimer = null;
  function toast(text) {
    var el = document.getElementById('shell-toast');
    if (!el) {
      el = document.createElement('div');
      el.id = 'shell-toast';
      el.className = 'toast';
      el.setAttribute('role', 'status');
      document.body.appendChild(el);
    }
    el.innerHTML = '<svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><path d="M3 8.5l3 3 7-7" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>' +
      esc(text) + '<span class="kbd">esc</span>';
    el.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { el.hidden = true; }, 1800);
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

  function schedule(term) {
    clearTimeout(timer);
    render(term, null, null, true);
    timer = setTimeout(function () { search(term.trim()); }, 140);
  }

  function search(term) {
    if (inflight) inflight.abort();
    if (term.length < 2) { render(term, [], []); return; }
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

    if (pending && t.length >= 2 && !html) html = '<div class="palette-empty">Searching…</div>';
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

    if (event.key === '/') { event.preventDefault(); open(''); return; }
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
})();
