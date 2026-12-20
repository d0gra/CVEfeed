/*
 * /scans/new: add a project. A classic script, deferred; reads the session
 * from window.CvefeedSession and copies with window.CvefeedShell.
 *
 * - the three ways in are tabs, kept in the URL hash (#github, #ci, #upload)
 * - a key is created here, shown once, and offered in both CI paths
 * - the repository field turns into links: its secrets page, and a new
 *   workflow file on GitHub with the contents already filled in
 * - once a CI path is open, the page checks for a new run every 20 seconds
 *   (only while visible, for at most 20 minutes) and links it when it lands
 */
(function () {
  'use strict';

  var session = window.CvefeedSession;
  var root = document.querySelector('.ob');
  if (!root || !session) return;

  var $ = function (id) { return document.getElementById(id); };
  var all = function (sel, from) { return Array.prototype.slice.call((from || document).querySelectorAll(sel)); };
  var SESSION_ENDED = 'Your session has ended. Sign in again to pick up where you left off.';

  function api(path, init) {
    init = init || {};
    init.headers = Object.assign({ Authorization: 'Bearer ' + session.getToken() }, init.headers || {});
    if (init.body) init.headers['Content-Type'] = 'application/json';
    return fetch('/account/api' + path, init).then(function (response) {
      return response.json().catch(function () { return {}; }).then(function (payload) {
        return { ok: response.ok, status: response.status, payload: payload };
      });
    });
  }

  function signedOut(message) {
    session.signOut();
    var note = $('ob-gate-note');
    if (message && note) { note.textContent = message; note.hidden = false; }
    stopWatching();
  }

  var signin = $('ob-signin');
  if (signin) signin.addEventListener('click', function () { session.signIn('/scans/new' + location.hash, signin); });

  /* ---------- the three ways in ---------- */

  var methods = all('.ob-method');
  function choose(method, focus) {
    if (!$('ob-' + method)) method = methods[0] ? methods[0].getAttribute('data-method') : 'github';
    methods.forEach(function (tab) {
      var on = tab.getAttribute('data-method') === method;
      tab.setAttribute('aria-selected', String(on));
      tab.tabIndex = on ? 0 : -1;
      $(tab.getAttribute('aria-controls')).hidden = !on;
      if (on && focus) tab.focus();
    });
    if (location.hash !== '#' + method) history.replaceState(null, '', '#' + method);
    if (method !== 'upload') startWatching();
  }
  methods.forEach(function (tab, i) {
    tab.addEventListener('click', function () { choose(tab.getAttribute('data-method')); });
    tab.addEventListener('keydown', function (event) {
      var step = event.key === 'ArrowRight' ? 1 : event.key === 'ArrowLeft' ? -1 : 0;
      if (!step) return;
      event.preventDefault();
      choose(methods[(i + step + methods.length) % methods.length].getAttribute('data-method'), true);
    });
  });
  window.addEventListener('hashchange', function () { choose(location.hash.slice(1)); });

  /* ---------- copying ---------- */

  // Looked up on each click: this script runs before shell.js, which defines it.
  function copyText(text) {
    var shell = window.CvefeedShell;
    if (shell && shell.copyText) return shell.copyText(text);
    if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text).then(function () { return true; }, function () { return false; });
    return Promise.resolve(false);
  }
  var sources = {
    key: function () { return createdKey || ''; },
    'secret-name': function () { return 'CVEFEED_API_KEY'; },
    workflow: function () { return $('ob-workflow').textContent; },
  };
  all('[data-ob-copy]').forEach(function (button) {
    button.addEventListener('click', function () {
      var what = button.getAttribute('data-ob-copy');
      var text = sources[what] ? sources[what]() : ($('ob-' + what) || {}).textContent;
      if (!text) return;
      copyText(text).then(function (ok) {
        var before = button.textContent;
        button.textContent = ok ? 'Copied' : 'Copy failed';
        setTimeout(function () { button.textContent = before; }, 1600);
      });
    });
  });

  /* ---------- the key ---------- */

  var createdKey = null;

  function keyMessage(form, text, bad) {
    var msg = form.parentNode.querySelector('[data-key-msg]');
    msg.textContent = text || '';
    msg.hidden = !text;
    msg.classList.toggle('is-bad', Boolean(bad));
  }

  function showKey(created) {
    createdKey = created.key;
    // One key serves both CI paths: show it in each, and stop offering another.
    all('[data-key-reveal]').forEach(function (box) {
      box.querySelector('[data-key-value]').textContent = created.key;
      box.hidden = false;
    });
    all('[data-key-form]').forEach(function (form) {
      form.hidden = true;
      keyMessage(form, 'Created “' + (created.label || 'key') + '”. Next, save it as a secret.');
    });
  }

  all('[data-key-form]').forEach(function (form) {
    var input = form.querySelector('[data-key-label]');
    var button = form.querySelector('[data-key-create]');
    form.addEventListener('submit', function (event) {
      event.preventDefault();
      var base = input.value.replace(/\s+/g, ' ').trim();
      if (!base) {
        input.setAttribute('aria-invalid', 'true');
        keyMessage(form, 'Give the key a name, so you can tell it apart later.', true);
        input.focus();
        return;
      }
      input.removeAttribute('aria-invalid');
      button.disabled = true;
      button.classList.add('is-busy');
      button.textContent = 'Creating…';
      keyMessage(form, '');
      var done = function () {
        button.disabled = false;
        button.classList.remove('is-busy');
        button.textContent = 'Create key';
      };
      // A name already in use gets a number, rather than an error to fix by hand.
      var attempt = function (n) {
        var label = n > 1 ? base + '-' + n : base;
        return api('/keys', { method: 'POST', body: JSON.stringify({ label: label }) }).then(function (r) {
          if (r.ok) return r;
          if (r.payload && r.payload.code === 'duplicate_label' && n < 5) return attempt(n + 1);
          return r;
        });
      };
      attempt(1).then(function (r) {
        done();
        if (r.status === 401) return signedOut(SESSION_ENDED);
        if (!r.ok) {
          var full = r.payload && r.payload.code === 'key_limit';
          keyMessage(form, (r.payload && r.payload.error) || 'The key could not be created.', true);
          if (full) {
            var link = document.createElement('a');
            link.href = '/account/keys';
            link.textContent = ' Manage your keys →';
            form.parentNode.querySelector('[data-key-msg]').append(link);
          }
          return;
        }
        showKey(r.payload);
      }, function () {
        done();
        keyMessage(form, 'Could not reach your account. Check your connection and try again.', true);
      });
    });
  });

  /* ---------- the repository ---------- */

  var repoInput = $('ob-repo');
  var branchInput = $('ob-branch');
  var workflow = $('ob-workflow');
  var template = workflow ? workflow.textContent : '';
  var REPO_KEY = 'cvefeed.onboard.repo';

  /** "acme/web", or a pasted github.com address of it. */
  function readRepo() {
    var v = (repoInput.value || '').trim()
      .replace(/^(https?:\/\/)?(www\.)?github\.com\//i, '')
      .replace(/\.git$/i, '')
      .replace(/\/+$/, '');
    var m = /^([\w.-]+)\/([\w.-]+)/.exec(v);
    return m ? m[1] + '/' + m[2] : '';
  }
  function readBranch() {
    var b = (branchInput.value || '').trim();
    return /^[\w./-]+$/.test(b) ? b : 'main';
  }

  function setLink(a, href) {
    if (href) { a.href = href; a.removeAttribute('aria-disabled'); a.removeAttribute('tabindex'); }
    else { a.href = 'https://github.com'; a.setAttribute('aria-disabled', 'true'); a.tabIndex = -1; }
  }

  function syncRepo() {
    var repo = readRepo();
    var branch = readBranch();
    var text = template.replace(/branches: \[[^\]]*\]/, 'branches: [' + branch + ']');
    workflow.textContent = text;
    setLink($('ob-secret-link'), repo ? 'https://github.com/' + repo + '/settings/secrets/actions/new' : '');
    setLink(
      $('ob-create-file'),
      repo
        ? 'https://github.com/' + repo + '/new/' + encodeURIComponent(branch) +
            '?filename=' + encodeURIComponent('.github/workflows/cvefeed.yml') + '&value=' + encodeURIComponent(text)
        : '',
    );
    $('ob-create-hint').textContent = repo
      ? 'Opens ' + repo + ' on ' + branch + ' with the file filled in; review it and commit.'
      : 'Enter the repository above to open it pre-filled.';
    repoInput.classList.toggle('is-bad', Boolean(repoInput.value.trim()) && !repo);
    try { if (repo) localStorage.setItem(REPO_KEY, JSON.stringify({ repo: repo, branch: branch })); } catch (e) { /* nothing kept */ }
  }

  if (repoInput && workflow) {
    try {
      var kept = JSON.parse(localStorage.getItem(REPO_KEY) || 'null');
      if (kept && kept.repo) { repoInput.value = kept.repo; branchInput.value = kept.branch || 'main'; }
    } catch (e) { /* nothing kept */ }
    repoInput.addEventListener('input', syncRepo);
    branchInput.addEventListener('input', syncRepo);
    all('#ob-secret-link, #ob-create-file').forEach(function (a) {
      a.addEventListener('click', function (event) {
        if (a.getAttribute('aria-disabled') === 'true') { event.preventDefault(); repoInput.focus(); }
      });
    });
    syncRepo();
  }

  /* ---------- other CI ---------- */

  var ciTabs = all('[data-ci]');
  ciTabs.forEach(function (tab) {
    tab.addEventListener('click', function () {
      var id = tab.getAttribute('data-ci');
      ciTabs.forEach(function (t) { t.setAttribute('aria-selected', String(t === tab)); });
      all('[data-ci-pane]').forEach(function (pane) { pane.hidden = pane.getAttribute('data-ci-pane') !== id; });
    });
  });

  /* ---------- upload ---------- */

  var upload = $('ob-upload-form');
  if (upload) {
    upload.addEventListener('submit', function (event) {
      var name = $('ob-project').value.replace(/\s+/g, ' ').trim();
      if (!name) { event.preventDefault(); $('ob-project').focus(); return; }
      try { localStorage.setItem('cvefeed.deps.project', name); } catch (e) { /* the field is still prefilled */ }
    });
  }

  /* ---------- waiting for the first run ---------- */

  var since = null;
  var timer = null;
  var startedAt = 0;
  var POLL_MS = 20000;
  var GIVE_UP_MS = 20 * 60 * 1000;

  function waitText(html) { all('[data-wait]').forEach(function (w) { w.querySelector('[data-wait-text]').innerHTML = html; }); }
  function esc(s) { return String(s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }

  function stopWatching() { clearTimeout(timer); timer = null; }

  function poll() {
    timer = null;
    if (document.hidden) return;
    if (Date.now() - startedAt > GIVE_UP_MS) {
      all('[data-wait]').forEach(function (w) { w.classList.add('is-idle'); });
      waitText('Still nothing. When the run finishes, it appears under <a href="/scans?view=projects">Projects</a>.');
      return;
    }
    api('/scans?limit=5').then(function (r) {
      if (r.status === 401) return signedOut(SESSION_ENDED);
      if (!r.ok) { timer = setTimeout(poll, POLL_MS * 2); return; }
      var scans = (r.payload && r.payload.scans) || [];
      var newest = scans[0];
      if (since === null) {
        // The first answer only sets the line: anything before it is not new.
        since = newest ? newest.created_at : '';
      } else {
        var fresh = scans.filter(function (s) { return s.created_at > since && s.source !== 'web'; })[0];
        if (fresh) {
          all('[data-wait]').forEach(function (w) { w.classList.add('is-done'); });
          waitText('<strong>' + esc(fresh.label || 'A new project') + '</strong> arrived. <a href="/scans/' + encodeURIComponent(fresh.id) + '">Open the scan →</a>');
          return;
        }
      }
      timer = setTimeout(poll, POLL_MS);
    }, function () { timer = setTimeout(poll, POLL_MS * 2); });
  }

  function startWatching() {
    if (timer || document.documentElement.getAttribute('data-auth') !== 'in') return;
    if (all('[data-wait].is-done').length) return;
    if (!startedAt) startedAt = Date.now();
    poll();
  }
  document.addEventListener('visibilitychange', function () {
    if (document.hidden) stopWatching();
    else if (!all('[data-wait].is-done, [data-wait].is-idle').length) startWatching();
  });

  /* ---------- the GitHub App ---------- */

  var ghList = document.querySelector('[data-gh-list]');
  var ghMsg = document.querySelector('[data-gh-msg]');
  var ghTimer = null;

  function ghSay(text, bad) {
    if (!ghMsg) return;
    ghMsg.textContent = text;
    ghMsg.classList.toggle('is-bad', Boolean(bad));
    ghMsg.hidden = !text;
  }

  all('[data-gh-connect]').forEach(function (button) {
    button.addEventListener('click', function () {
      var installation = button.getAttribute('data-installation');
      button.disabled = true;
      ghSay('');
      api('/github/connect', { method: 'POST', body: JSON.stringify(installation ? { installationId: installation } : {}) }).then(function (r) {
        if (r.status === 401) return signedOut(SESSION_ENDED);
        if (!r.ok || !r.payload.url) {
          button.disabled = false;
          ghSay((r.payload && r.payload.error) || 'Could not reach GitHub. Try again.', true);
          return;
        }
        location.href = r.payload.url;
      }, function () {
        button.disabled = false;
        ghSay('Could not reach the server. Try again.', true);
      });
    });
  });

  function ago(iso) {
    var s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
    if (s < 60) return 'just now';
    if (s < 3600) return Math.round(s / 60) + ' min ago';
    if (s < 86400) return Math.round(s / 3600) + ' h ago';
    return Math.round(s / 86400) + ' d ago';
  }
  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many); }

  var ghData = null;
  var ghFilter = '';
  var ghBusy = {};
  var ghNote = {};
  var ghPending = {}; // repository id -> when a scan was asked for
  var PENDING_MS = 5 * 60 * 1000;

  // Where a repository stands, worked out from what the server knows: never
  // "scanned" unless a scan of it is still in the history.
  function repoState(r) {
    if (ghBusy[r.id]) return { cls: 'is-run', text: ghBusy[r.id] };
    if (!r.enabled) return { cls: 'is-off', text: 'Not scanned' };
    var asked = ghPending[r.id];
    if (asked && (Date.parse(r.lastScanAt || '') || 0) < asked - 5000 && Date.now() - asked < PENDING_MS) {
      return { cls: 'is-run', text: 'Scanning…', waiting: true };
    }
    var projects = r.projects || [];
    if (!r.lastScanAt && !r.lastError) return { cls: 'is-run', text: 'Scanning…', waiting: true };
    if (r.lastError) return { cls: 'is-bad', text: r.lastError, rescan: true };
    if (!projects.length) return { cls: 'is-off', text: 'Scanned ' + ago(r.lastScanAt) + ', but those results were removed from your history.', rescan: true };
    var vuln = projects.reduce(function (n, p) { return n + (p.vulnerable || 0); }, 0);
    var exploit = projects.reduce(function (n, p) { return n + (p.withExploit || 0); }, 0);
    return {
      cls: vuln ? (exploit ? 'is-bad' : 'is-warn') : 'is-ok',
      text: (vuln ? plural(vuln, 'vulnerable package', 'vulnerable packages') + (exploit ? ', ' + exploit + ' with a public exploit' : '') : 'No known vulnerabilities') +
        ' · ' + plural(projects.length, 'lockfile', 'lockfiles') + ' · ' + ago(r.lastScanAt),
      rescan: true,
      projects: projects,
    };
  }

  function repoRow(r, room) {
    var st = repoState(r);
    var blocked = !r.enabled && room <= 0;
    var sw = '<button type="button" class="gh-switch" role="switch" aria-checked="' + (r.enabled ? 'true' : 'false') + '" data-gh-toggle="' + r.id + '"' +
      (ghBusy[r.id] ? ' disabled' : '') + ' aria-label="Scan ' + esc(r.name) + '"' + (blocked ? ' data-blocked="1"' : '') + '><span></span></button>';
    var links = '';
    if (st.projects && st.projects.length) {
      links += st.projects.map(function (p) {
        return '<a href="/scans/' + encodeURIComponent(p.scanId) + '">' + esc(p.path) + (p.vulnerable ? ' <b>' + p.vulnerable + '</b>' : '') + '</a>';
      }).join('');
    }
    if (st.rescan && !ghBusy[r.id]) links += '<button type="button" class="gh-link" data-gh-scan="' + r.id + '">Scan again</button>';
    var note = ghNote[r.id] ? '<p class="gh-note' + (ghNote[r.id].bad ? ' is-bad' : '') + '">' + ghNote[r.id].html + '</p>' : '';
    return '<li class="gh-repo' + (r.enabled ? ' is-on' : '') + '">' + sw +
      '<div class="gh-repo-main"><span class="gh-repo-name">' + esc(r.name) + (r.private ? ' <span class="gh-tag">private</span>' : '') + '</span>' +
      '<span class="gh-state ' + st.cls + '">' + (st.cls === 'is-run' ? '<i class="ob-pulse" aria-hidden="true"></i>' : '') + esc(st.text) + '</span>' +
      (links ? '<span class="gh-links">' + links + '</span>' : '') + note + '</div></li>';
  }

  function renderGithub(data) {
    ghData = data;
    var installs = (data && data.installations) || [];
    if (!installs.length) { ghList.innerHTML = '<p class="ob-hint">Nothing connected yet.</p>'; ghResults([]); return false; }
    var limit = data.limit == null ? Infinity : data.limit;
    var enabled = data.enabled || 0;
    var room = limit - enabled;
    var total = installs.reduce(function (n, i) { return n + i.repos.length; }, 0);
    var waiting = false;
    var head = '<div class="gh-bar"><span class="gh-count">Scanning <strong>' + enabled + '</strong> ' +
      (limit === Infinity ? 'of ' + plural(total, 'repository', 'repositories') : 'of the ' + limit + ' your plan allows') + '</span>' +
      (limit !== Infinity && room <= 0 && total > enabled ? '<span class="ob-hint">Switch one off to scan another, or <a href="/pricing">scan all of them on Enterprise</a>.</span>' : '') +
      (total > 8 ? '<input type="search" class="gh-filter" data-gh-filter placeholder="Filter ' + total + ' repositories" aria-label="Filter repositories" value="' + esc(ghFilter) + '">' : '') + '</div>';
    var pick = !enabled && total ? '<p class="gh-pick">Choose ' + (limit === Infinity ? 'the repositories' : limit === 1 ? 'the repository' : 'up to ' + limit + ' repositories') + ' to scan: switch ' + (limit === 1 ? 'it' : 'them') + ' on below.</p>' : '';
    var q = ghFilter.trim().toLowerCase();
    var all = [];
    ghList.innerHTML = head + pick + installs.map(function (i) {
      var repos = i.repos.slice().sort(function (a, b) { return (b.enabled - a.enabled) || a.name.localeCompare(b.name); });
      all = all.concat(repos);
      var shown = repos.filter(function (r) { return r.enabled || !q || r.name.toLowerCase().indexOf(q) !== -1; });
      var rows = shown.map(function (r) {
        if (repoState(r).waiting) waiting = true;
        return repoRow(r, room);
      }).join('');
      return '<div class="gh-install"><div class="gh-install-head"><strong>' + esc(i.account) + '<span>' +
        (i.suspended ? 'suspended on GitHub' : i.selection === 'all' ? 'all repositories' : plural(i.repos.length, 'repository', 'repositories') + ' shared') + '</span></strong>' +
        '<a href="' + esc(i.manageUrl) + '" target="_blank" rel="noopener noreferrer">Add or remove on GitHub</a></div>' +
        (rows ? '<ul class="gh-repos">' + rows + '</ul>' : '<p class="ob-hint gh-empty">' + (q ? 'No repository matches.' : 'No repositories shared with the app yet.') + '</p>') + '</div>';
    }).join('');
    ghResults(all);
    return waiting || Object.keys(ghBusy).length > 0;
  }

  // Step 3: what the scans found, across every repository.
  function ghResults(repos) {
    var box = document.querySelector('[data-gh-wait]');
    if (!box) return;
    var text = box.querySelector('[data-gh-wait-text]');
    var projects = [];
    var running = 0;
    repos.forEach(function (r) {
      if (r.enabled && repoState(r).waiting) running++;
      if (r.enabled) projects = projects.concat(r.projects || []);
    });
    box.classList.remove('is-done', 'is-idle');
    if (projects.length) {
      var vuln = projects.reduce(function (n, p) { return n + (p.vulnerable || 0); }, 0);
      box.classList.add('is-done');
      text.innerHTML = '<strong>' + plural(projects.length, 'project', 'projects') + '</strong> from GitHub, ' +
        (vuln ? plural(vuln, 'vulnerable package', 'vulnerable packages') : 'nothing known to be vulnerable') + '. ' +
        '<a href="/scans?view=projects">Open Projects →</a>' + (vuln ? ' · <a href="/findings">Triage findings →</a>' : '');
    } else if (running) {
      text.textContent = 'Scanning ' + plural(running, 'repository', 'repositories') + '… this usually takes under a minute.';
    } else {
      box.classList.add('is-idle');
      text.textContent = 'Findings appear here once a repository is scanned.';
    }
  }

  function ghAct(id, path, body, busyText) {
    ghBusy[id] = busyText;
    delete ghNote[id];
    renderGithub(ghData);
    return api(path, { method: 'POST', body: JSON.stringify(body || {}) }).then(function (r) {
      delete ghBusy[id];
      if (r.status === 401) return signedOut(SESSION_ENDED);
      if (r.ok && r.payload && r.payload.queued) ghPending[id] = Date.now();
      if (!r.ok) {
        var msg = esc((r.payload && r.payload.error) || 'That did not work. Try again.');
        if (r.payload && r.payload.code === 'repo_limit') msg += ' <a href="/pricing">See Enterprise</a>';
        ghNote[id] = { html: msg, bad: true };
      }
      loadGithub();
    }, function () {
      delete ghBusy[id];
      ghNote[id] = { html: 'Could not reach the server. Try again.', bad: true };
      renderGithub(ghData);
    });
  }

  if (ghList) {
    ghList.addEventListener('click', function (event) {
      var toggle = event.target.closest('[data-gh-toggle]');
      var scan = event.target.closest('[data-gh-scan]');
      if (toggle && ghData) {
        var id = Number(toggle.getAttribute('data-gh-toggle'));
        var on = toggle.getAttribute('aria-checked') !== 'true';
        if (on && toggle.getAttribute('data-blocked')) {
          ghNote[id] = { html: 'Your plan scans ' + plural(ghData.limit, 'repository', 'repositories') + ' and ' + (ghData.limit === 1 ? 'it is' : 'they are') + ' all in use. Switch one off first, or <a href="/pricing">scan all of them on Enterprise</a>.', bad: true };
          renderGithub(ghData);
          return;
        }
        ghAct(id, '/github/repos/' + id, { enabled: on }, on ? 'Switching on…' : 'Switching off…');
      } else if (scan && ghData) {
        var sid = Number(scan.getAttribute('data-gh-scan'));
        ghAct(sid, '/github/repos/' + sid + '/scan', {}, 'Queued…');
      }
    });
    ghList.addEventListener('input', function (event) {
      if (!event.target.matches('[data-gh-filter]')) return;
      ghFilter = event.target.value;
      var at = event.target.selectionStart;
      renderGithub(ghData);
      var box = ghList.querySelector('[data-gh-filter]');
      if (box) { box.focus(); box.setSelectionRange(at, at); }
    });
  }

  function loadGithub() {
    clearTimeout(ghTimer);
    ghTimer = null;
    if (!ghList || document.documentElement.getAttribute('data-auth') !== 'in') return;
    api('/github').then(function (r) {
      if (r.status === 401) return signedOut(SESSION_ENDED);
      if (!r.ok) { ghList.innerHTML = '<p class="ob-hint">' + esc((r.payload && r.payload.error) || 'Your GitHub installs could not be read.') + '</p>'; return; }
      var waiting = renderGithub(r.payload);
      // Refreshed every few seconds while a scan is under way.
      if (waiting && !document.hidden) ghTimer = setTimeout(loadGithub, 5000);
    });
  }
  if (ghList) {
    loadGithub();
    document.addEventListener('visibilitychange', function () { if (!document.hidden && !ghTimer) loadGithub(); });
  }

  choose(location.hash.slice(1) || (methods[0] && methods[0].getAttribute('data-method')) || 'github');
})();
