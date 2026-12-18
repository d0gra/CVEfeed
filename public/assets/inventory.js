/*
 * /scans/inventory: every dependency in use across your projects. A classic
 * script, deferred; reads the session from window.CvefeedSession.
 *
 * One request builds the page: whether the inventory is on, every package
 * with the versions in use and the projects using each, and the projects that
 * have no list yet. Filtering and paging happen here, on that one answer.
 */
(function () {
  'use strict';

  var session = window.CvefeedSession;
  var root = document.querySelector('.inv');
  if (!root || !session) return;

  var $ = function (id) { return document.getElementById(id); };
  var PAGE = 100;
  var state = { data: null, status: 'all', eco: '', project: '', rel: '', q: '', shown: PAGE };

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text != null) node.textContent = text;
    return node;
  }

  function api(path, init) {
    init = init || {};
    init.headers = Object.assign({ Authorization: 'Bearer ' + session.getToken() }, init.headers || {});
    if (init.body) init.headers['Content-Type'] = 'application/json';
    return fetch('/account/api' + path, init).then(function (response) {
      return response.json().catch(function () { return {}; }).then(function (payload) {
        return { ok: response.ok, status: response.status, payload: payload };
      });
    }, function () {
      return { ok: false, status: 0, payload: { error: 'The server could not be reached. Check your connection and reload.' } };
    });
  }

  function signedOut() {
    session.signOut();
    var note = $('inv-gate-note');
    if (note) { note.textContent = 'Your session has ended. Sign in again to see your dependencies.'; note.hidden = false; }
  }

  var signin = $('inv-signin');
  if (signin) signin.addEventListener('click', function () { session.signIn('/scans/inventory', signin); });

  function showError(message) {
    $('inv-loading').hidden = true;
    var box = $('inv-error');
    box.textContent = message;
    box.hidden = false;
  }

  var plural = function (n, one, many) { return n.toLocaleString() + ' ' + (n === 1 ? one : (many || one + 's')); };
  var when = function (iso) {
    var d = new Date(iso);
    return isNaN(d) ? '' : d.toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
  };

  /* ---------- loading ---------- */

  function load() {
    if (!session.getToken()) return;
    api('/inventory').then(function (r) {
      if (r.status === 401) return signedOut();
      if (!r.ok) return showError(r.payload.error || 'Your dependency inventory could not be read. Reload to try again.');
      $('inv-error').hidden = true;
      $('inv-loading').hidden = true;
      state.data = r.payload;
      render();
    });
  }

  function render() {
    var data = state.data;
    $('inv-off').hidden = data.keepInventory;
    $('inv-on').hidden = !data.keepInventory;
    var has = data.keepInventory && data.packages.length > 0;
    $('inv-export').hidden = !has;
    if (!data.keepInventory) return;

    $('inv-empty').hidden = has;
    $('inv-kpis').hidden = !has;
    $('inv-table-wrap').hidden = !has;
    kpis(data);
    filters(data);
    rows();
    footer(data);
  }

  /* ---------- summary ---------- */

  function kpis(data) {
    var t = data.totals;
    var box = $('inv-kpis');
    box.textContent = '';
    [
      ['Packages', t.packages, 'all', ''],
      ['Vulnerable', t.vulnerable, 'vulnerable', t.vulnerable ? 't-high' : 'num0'],
      ['Exploitable', t.exploitable, 'exploitable', t.exploitable ? 't-crit' : 'num0'],
      ['Several versions', t.drift, 'drift', ''],
      ['Projects', data.projects.length, null, ''],
    ].forEach(function (k) {
      var tile = el(k[2] ? 'button' : 'div', 'stat');
      if (k[2]) {
        tile.type = 'button';
        tile.setAttribute('aria-label', 'Show ' + k[0].toLowerCase() + ': ' + k[1]);
        tile.addEventListener('click', function () { setStatus(k[2]); $('inv-q').focus(); });
      }
      tile.appendChild(el('div', 'stat-label', k[0]));
      tile.appendChild(el('div', 'stat-value ' + k[3], k[1].toLocaleString()));
      box.appendChild(tile);
    });
    $('inv-n-all').textContent = t.packages.toLocaleString();
    $('inv-n-vulnerable').textContent = t.vulnerable.toLocaleString();
    $('inv-n-exploitable').textContent = t.exploitable.toLocaleString();
    $('inv-n-drift').textContent = t.drift.toLocaleString();
  }

  function fillSelect(select, values, keep) {
    var first = select.options[0];
    select.textContent = '';
    select.appendChild(first);
    values.forEach(function (v) {
      var o = el('option', null, v[1]);
      o.value = v[0];
      select.appendChild(o);
    });
    select.value = values.some(function (v) { return v[0] === keep; }) ? keep : '';
    return select.value;
  }

  function filters(data) {
    var ecos = {};
    data.packages.forEach(function (p) { ecos[p.ecosystem] = (ecos[p.ecosystem] || 0) + 1; });
    state.eco = fillSelect($('inv-eco'), Object.keys(ecos).sort().map(function (e) { return [e, e + ' (' + ecos[e] + ')']; }), state.eco);
    state.project = fillSelect($('inv-project'), data.projects.map(function (p, i) { return [String(i), p.name]; }), state.project);
  }

  /* ---------- the table ---------- */

  function matches(p) {
    if (state.status === 'vulnerable' && p.status === 'clean') return false;
    if (state.status === 'exploitable' && p.status !== 'exploitable') return false;
    if (state.status === 'drift' && p.versions.length < 2) return false;
    if (state.eco && p.ecosystem !== state.eco) return false;
    if (state.rel && p.rel !== state.rel && !p.versions.some(function (v) { return v.paths.some(function (x) { return x.rel === state.rel; }); })) return false;
    if (state.project !== '') {
      var i = Number(state.project);
      if (!p.versions.some(function (v) { return v.projects.indexOf(i) !== -1; })) return false;
    }
    if (state.q && p.name.toLowerCase().indexOf(state.q) === -1) return false;
    return true;
  }

  var STATUS = {
    exploitable: ['Exploitable', 'pill pill-crit sm'],
    vulnerable: ['Vulnerable', 'pill pill-high sm'],
    clean: ['No known issues', 'pill pill-quiet sm'],
  };
  var SEV = { critical: 'pill-crit', high: 'pill-high', medium: 'pill-med', low: 'pill-low' };

  function versionChip(v, projects) {
    var chip = el('span', 'inv-ver is-' + v.status);
    chip.appendChild(el('span', 'inv-ver-v', v.version));
    if (v.projects.length > 1) chip.appendChild(el('span', 'inv-ver-n', '×' + v.projects.length));
    if (v.upgradeTo) chip.appendChild(el('span', 'inv-ver-up', '→ ' + v.upgradeTo));
    var title = 'Used by ' + v.projects.map(function (i) { return projects[i].name; }).join(', ');
    if (v.status !== 'clean') title += '\n' + (v.status === 'exploitable' ? 'Has a known exploit' : 'Vulnerable') + (v.advisories ? ' · ' + plural(v.advisories, 'advisory', 'advisories') : '') + (v.upgradeTo ? ' · fixed in ' + v.upgradeTo : '');
    if (v.approximate) title += '\nRead from a version range, not a pinned version';
    chip.title = title;
    return chip;
  }

  // How a project gets this package: "Direct", or "via a › b".
  function relTag(path) {
    if (!path || !path.rel) return null;
    if (path.rel === 'direct') return el('span', 'inv-rel is-direct', 'Direct');
    var via = path.via || [];
    var tag = el('span', 'inv-rel is-transitive', via.length ? 'via ' + via.join(' \u203a ') : 'Transitive');
    tag.title = via.length ? 'Transitive: pulled in by ' + via.join(' \u203a ') : 'Transitive';
    return tag;
  }

  function usedBy(p, projects) {
    var seen = [];
    var how = {};
    p.versions.forEach(function (v) {
      v.projects.forEach(function (i, k) {
        if (seen.indexOf(i) === -1) seen.push(i);
        if (!how[i] || (v.paths[k] && v.paths[k].rel === 'direct')) how[i] = v.paths[k];
      });
    });
    var cell = el('div', 'inv-used');
    seen.slice(0, 2).forEach(function (i) {
      var line = el('div', 'inv-use');
      var a = el('a', 'inv-proj', projects[i].name);
      a.href = '/scans/' + encodeURIComponent(projects[i].scanId);
      a.title = projects[i].name + ' · checked ' + when(projects[i].at);
      line.appendChild(a);
      var tag = relTag(how[i]);
      if (tag) line.appendChild(tag);
      cell.appendChild(line);
    });
    if (seen.length > 2) {
      var more = el('span', 'inv-proj-more', '+' + (seen.length - 2) + ' more');
      more.title = seen.slice(2).map(function (i) { return projects[i].name; }).join('\n');
      cell.appendChild(more);
    }
    return cell;
  }

  function rows() {
    var data = state.data;
    var list = data.packages.filter(matches);
    var body = $('inv-rows');
    body.textContent = '';
    list.slice(0, state.shown).forEach(function (p) {
      var tr = el('tr');
      var name = el('td', 'inv-name');
      name.appendChild(el('span', 'mono', p.name));
      tr.appendChild(name);
      tr.appendChild(el('td', 'c-eco faint', p.ecosystem));
      var vers = el('td');
      var chips = el('div', 'inv-vers');
      p.versions.forEach(function (v) { chips.appendChild(versionChip(v, data.projects)); });
      vers.appendChild(chips);
      tr.appendChild(vers);
      var used = el('td');
      used.appendChild(usedBy(p, data.projects));
      tr.appendChild(used);
      var status = el('td');
      var worst = p.versions[0];
      var s = STATUS[p.status];
      var pill = el('span', s[0] && p.status === 'vulnerable' && SEV[worst.severity] ? 'pill sm ' + SEV[worst.severity] : s[1], s[0]);
      status.appendChild(pill);
      tr.appendChild(status);
      body.appendChild(tr);
    });
    $('inv-none').hidden = list.length > 0;
    var more = $('inv-more');
    more.hidden = list.length <= state.shown;
    more.textContent = 'Show ' + Math.min(PAGE, list.length - state.shown).toLocaleString() + ' more';
    $('inv-rel-note').hidden = !(data.totals.unknownRelation && data.totals.unknownRelation === data.totals.packages);
    $('inv-showing').textContent = list.length === data.packages.length
      ? plural(list.length, 'package')
      : list.length.toLocaleString() + ' of ' + plural(data.packages.length, 'package');
  }

  function footer(data) {
    var newest = data.projects.reduce(function (m, p) { return p.at > m ? p.at : m; }, '');
    $('inv-sources').textContent = data.projects.length
      ? 'From the newest check of ' + plural(data.projects.length, 'project') + ', the latest on ' + when(newest) + '. Only you can see this list.'
      : 'Only you can see this list.';
    var missing = $('inv-missing');
    var names = data.missing || [];
    missing.hidden = !names.length;
    if (names.length) {
      var shown = names.slice(0, 3).join(', ') + (names.length > 3 ? ' and ' + (names.length - 3) + ' more' : '');
      missing.textContent = 'No list yet for ' + shown + '. ' + (names.length === 1 ? 'Its' : 'Their') + ' next check adds one.';
    }
  }

  /* ---------- filters ---------- */

  function setStatus(status) {
    state.status = status;
    state.shown = PAGE;
    Array.prototype.forEach.call($('inv-status').querySelectorAll('button'), function (b) {
      b.setAttribute('aria-pressed', String(b.getAttribute('data-status') === status));
    });
    if (state.data) rows();
  }
  $('inv-status').addEventListener('click', function (event) {
    var b = event.target.closest('button[data-status]');
    if (b) setStatus(b.getAttribute('data-status'));
  });
  $('inv-eco').addEventListener('change', function () { state.eco = this.value; state.shown = PAGE; rows(); });
  $('inv-project').addEventListener('change', function () { state.project = this.value; state.shown = PAGE; rows(); });
  $('inv-rel').addEventListener('change', function () { state.rel = this.value; state.shown = PAGE; rows(); });
  var typing;
  $('inv-q').addEventListener('input', function () {
    var input = this;
    clearTimeout(typing);
    typing = setTimeout(function () { state.q = input.value.trim().toLowerCase(); state.shown = PAGE; rows(); }, 120);
  });
  $('inv-reset').addEventListener('click', function () {
    state.eco = ''; state.project = ''; state.rel = ''; state.q = '';
    $('inv-eco').value = ''; $('inv-project').value = ''; $('inv-rel').value = ''; $('inv-q').value = '';
    setStatus('all');
  });
  $('inv-more').addEventListener('click', function () { state.shown += PAGE; rows(); });

  /* ---------- the switch ---------- */

  $('inv-enable').addEventListener('click', function () {
    var button = this;
    button.disabled = true;
    $('inv-enable-msg').textContent = 'Turning it on…';
    api('/inventory/settings', { method: 'PUT', body: JSON.stringify({ keepInventory: true }) }).then(function (r) {
      button.disabled = false;
      if (r.status === 401) return signedOut();
      if (!r.ok) { $('inv-enable-msg').textContent = r.payload.error || 'It could not be turned on. Try again.'; return; }
      $('inv-enable-msg').textContent = '';
      load();
    });
  });

  $('inv-disable').addEventListener('click', function () {
    var n = state.data ? state.data.projects.length : 0;
    var ask = 'Stop keeping package lists, and delete the ' + (n ? plural(n, 'project') + '\u2019 lists' : 'lists') +
      ' kept so far? Findings and scans stay. This cannot be undone.';
    if (!window.confirm(ask)) return;
    var button = this;
    button.disabled = true;
    api('/inventory/settings', { method: 'PUT', body: JSON.stringify({ keepInventory: false }) }).then(function (r) {
      button.disabled = false;
      if (r.status === 401) return signedOut();
      if (!r.ok) return showError(r.payload.error || 'It could not be turned off. Try again.');
      var toast = window.CvefeedShell && window.CvefeedShell.toast;
      if (toast) toast('Inventory off. ' + plural(r.payload.forgotten || 0, 'package list') + ' deleted.');
      load();
    });
  });

  /* ---------- export ---------- */

  // A cell a spreadsheet would run as a formula is made text first. A scoped
  // npm name ("@scope/name") starts with @ too, but can hold nothing that
  // runs, and is kept as it is so the file still names the right package.
  var SCOPED = /^@[A-Za-z0-9._~-]+\/[A-Za-z0-9._~-]+$/;
  function csvCell(value) {
    var s = String(value == null ? '' : value);
    if (/^[=+\-@\t\r]/.test(s) && !SCOPED.test(s)) s = '\'' + s;
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }

  $('inv-export').addEventListener('click', function () {
    var data = state.data;
    if (!data) return;
    var lines = [['ecosystem', 'package', 'version', 'status', 'advisories', 'fixed_in', 'projects', 'how'].join(',')];
    data.packages.filter(matches).forEach(function (p) {
      p.versions.forEach(function (v) {
        lines.push([
          p.ecosystem, p.name, v.version, v.status, v.advisories || 0, v.upgradeTo || '',
          v.projects.map(function (i) { return data.projects[i].name; }).join('; '),
          v.paths.map(function (x) { return !x.rel ? 'unknown' : x.rel === 'direct' ? 'direct' : 'via ' + (x.via || []).join(' > '); }).join('; '),
        ].map(csvCell).join(','));
      });
    });
    var blob = new Blob([lines.join('\r\n') + '\r\n'], { type: 'text/csv;charset=utf-8' });
    var link = el('a');
    link.href = URL.createObjectURL(blob);
    link.download = 'cvefeed-dependencies-' + new Date().toISOString().slice(0, 10) + '.csv';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(function () { URL.revokeObjectURL(link.href); }, 1000);
  });

  load();
})();
