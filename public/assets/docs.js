/*
 * /docs: copy buttons, language tabs that stay in step across the page,
 * the "On this page" highlight, the page filter and the phone menu.
 * Everything here is an enhancement; the pages read fine without it.
 */
(function () {
  var root = document.querySelector('[data-docs]');
  if (!root) return;

  /* ---------- copy ---------- */

  function copyText(text) {
    var shell = window.CvefeedShell;
    if (shell && shell.copyText) return shell.copyText(text);
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text).then(function () { return true; }, function () { return false; });
    var area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    area.remove();
    return Promise.resolve(ok);
  }

  root.addEventListener('click', function (event) {
    var button = event.target.closest('[data-doc-copy]');
    if (!button) return;
    var target = document.getElementById(button.getAttribute('data-doc-copy'));
    if (!target) return;
    Promise.resolve(copyText(target.innerText)).then(function (ok) {
      var label = button.querySelector('span');
      if (label) label.textContent = ok ? 'Copied' : 'Press ⌘C';
      button.classList.toggle('is-done', Boolean(ok));
      setTimeout(function () {
        if (label) label.textContent = 'Copy';
        button.classList.remove('is-done');
      }, 1600);
    });
  });

  /* ---------- language tabs ---------- */

  var LANG_KEY = 'cvefeed.docs.lang';

  function showLang(block, label) {
    var tabs = block.querySelectorAll('[data-lang-tab]');
    var match = Array.prototype.some.call(tabs, function (t) { return t.getAttribute('data-lang-tab') === label; });
    if (!match) return false;
    tabs.forEach(function (t) { t.setAttribute('aria-selected', String(t.getAttribute('data-lang-tab') === label)); });
    block.querySelectorAll('[data-lang-pane]').forEach(function (pane) {
      var on = pane.getAttribute('data-lang-pane') === label;
      pane.hidden = !on;
      if (on) {
        var copy = block.querySelector('[data-doc-copy-active]');
        var pre = pane.querySelector('pre');
        if (copy && pre) copy.setAttribute('data-doc-copy', pre.id);
      }
    });
    return true;
  }

  // Only languages that come in more than one block are "a language": the
  // CI providers' tabs and the agent clients stay where they are put.
  root.addEventListener('click', function (event) {
    var tab = event.target.closest('[data-lang-tab]');
    if (!tab) return;
    var label = tab.getAttribute('data-lang-tab');
    var shared = ['curl', 'JavaScript', 'Python'].indexOf(label) !== -1;
    if (shared) {
      root.querySelectorAll('[data-tabs]').forEach(function (block) { showLang(block, label); });
      try { localStorage.setItem(LANG_KEY, label); } catch (e) { /* private mode */ }
    } else {
      showLang(tab.closest('[data-tabs]'), label);
    }
  });

  root.addEventListener('keydown', function (event) {
    var tab = event.target.closest('[data-lang-tab]');
    if (!tab || (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft')) return;
    var all = Array.prototype.slice.call(tab.parentNode.querySelectorAll('[data-lang-tab]'));
    var next = all[(all.indexOf(tab) + (event.key === 'ArrowRight' ? 1 : all.length - 1)) % all.length];
    next.focus();
    next.click();
  });

  try {
    var saved = localStorage.getItem(LANG_KEY);
    if (saved) root.querySelectorAll('[data-tabs]').forEach(function (block) { showLang(block, saved); });
  } catch (e) { /* private mode */ }

  /* ---------- on this page ---------- */

  var links = Array.prototype.slice.call(root.querySelectorAll('[data-toc]'));
  var headings = links.map(function (a) { return document.getElementById(a.getAttribute('data-toc')); }).filter(Boolean);
  function markCurrent() {
    var current = headings[0];
    for (var i = 0; i < headings.length; i++) {
      if (headings[i].getBoundingClientRect().top < 120) current = headings[i];
    }
    if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4) current = headings[headings.length - 1];
    links.forEach(function (a) { a.classList.toggle('is-current', current && a.getAttribute('data-toc') === current.id); });
  }
  if (headings.length) {
    var ticking = false;
    window.addEventListener('scroll', function () {
      if (ticking) return;
      ticking = true;
      requestAnimationFrame(function () { markCurrent(); ticking = false; });
    }, { passive: true });
    markCurrent();
  }

  /* ---------- filter ---------- */

  var filter = document.getElementById('docs-filter');
  var empty = document.getElementById('docs-nav-empty');
  if (filter) {
    filter.addEventListener('input', function () {
      var q = filter.value.trim().toLowerCase();
      var shown = 0;
      root.querySelectorAll('.docs-group').forEach(function (group) {
        var any = false;
        group.querySelectorAll('a[data-keywords]').forEach(function (a) {
          var hit = !q || a.getAttribute('data-keywords').indexOf(q) !== -1;
          a.hidden = !hit;
          if (hit) { any = true; shown++; }
        });
        group.hidden = !any;
      });
      if (empty) empty.hidden = shown > 0;
    });
    filter.addEventListener('keydown', function (event) {
      if (event.key === 'Enter') {
        var first = root.querySelector('.docs-nav a[data-keywords]:not([hidden])');
        if (first) location.href = first.href;
      }
      if (event.key === 'Escape') { filter.value = ''; filter.dispatchEvent(new Event('input')); filter.blur(); }
    });
    document.addEventListener('keydown', function (event) {
      var typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement && document.activeElement.tagName);
      if (event.key === '/' && !typing && !event.metaKey && !event.ctrlKey) {
        event.preventDefault();
        if (side) side.classList.add('is-open');
        filter.focus();
      }
    });
  }

  /* ---------- phone menu ---------- */

  var menu = document.getElementById('docs-menu');
  var side = document.getElementById('docs-side');
  if (menu && side) {
    menu.addEventListener('click', function () {
      var open = side.classList.toggle('is-open');
      menu.setAttribute('aria-expanded', String(open));
    });
  }

  // The current page in view inside a long sidebar.
  var here = side && side.querySelector('[aria-current="page"]');
  if (here && here.scrollIntoView && side.scrollHeight > side.clientHeight) {
    var top = here.offsetTop - side.clientHeight / 3;
    side.scrollTop = Math.max(top, 0);
  }
})();
