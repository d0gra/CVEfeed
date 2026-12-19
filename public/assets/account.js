/*
 * The account pages: /account (profile and this hour's allowance) and
 * /account/keys (mint and revoke keys). Both read /account/api/me.
 *
 * Which frame shows - signed in or out - is the stylesheet's call, from
 * data-auth on <html>. Here: the skeleton, the data, failures that are not
 * the session's fault, and signing out. Everything from the API is set as
 * text, never as markup.
 */
(function () {
  'use strict';

  var el = function (id) { return document.getElementById(id); };
  var root = document.querySelector('.account-page');
  var session = window.CvefeedSession;
  if (!root || !session) return;
  var view = root.getAttribute('data-view');
  var hinted = document.documentElement.getAttribute('data-auth') === 'in';
  var SESSION_ENDED = 'Your session has ended. Sign in again to pick up where you left off.';

  function node(tag, className, text) {
    var n = document.createElement(tag);
    if (className) n.className = className;
    if (text != null) n.textContent = text;
    return n;
  }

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

  /* ---------- states ---------- */

  function signedOut(message) {
    var note = el('acct-gate-note');
    if (note) { note.textContent = message || ''; note.hidden = !message; }
    session.signOut();
    el('acct-loading').hidden = true;
    el('acct-error').hidden = true;
  }

  function failed(message) {
    el('acct-loading').hidden = true;
    el('acct-error-text').textContent = message;
    el('acct-error').hidden = false;
  }

  el('acct-signin').addEventListener('click', function (event) {
    session.signIn(location.pathname, event.currentTarget);
  });
  el('acct-retry').addEventListener('click', function () {
    el('acct-error').hidden = true;
    el('acct-loading').hidden = false;
    load();
  });

  /* ---------- time ---------- */

  function when(iso) {
    if (!iso) return 'Never';
    var t = Date.parse(iso);
    if (!isFinite(t)) return 'Never';
    var s = Math.round((Date.now() - t) / 1000);
    if (s < 60) return 'Just now';
    if (s < 3600) return Math.round(s / 60) + ' min ago';
    if (s < 86400) return Math.round(s / 3600) + ' h ago';
    if (s < 86400 * 30) return Math.round(s / 86400) + ' d ago';
    return new Date(t).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
  }
  function exact(iso) { return iso ? new Date(iso).toLocaleString() : ''; }
  function minutesUntil(iso) {
    var ms = Date.parse(iso) - Date.now();
    return isFinite(ms) && ms > 0 ? Math.ceil(ms / 60000) : 0;
  }

  /* ---------- /account ---------- */

  var LABELS = {
    calls: ['MCP calls', 'Tool calls from your agents'],
    deps: ['Dependency checks', 'Web, CLI, CI and API checks together'],
    web: ['Web research', 'Agent web lookups'],
  };

  function renderBudgets(budgets) {
    var host = el('acct-budgets');
    host.textContent = '';
    ['calls', 'deps', 'web'].forEach(function (name) {
      var b = budgets[name];
      if (!b) return;
      var row = node('div', 'budget');
      var head = node('div', 'budget-head');
      var label = node('span');
      label.appendChild(node('strong', null, LABELS[name][0]));
      label.appendChild(node('span', 'budget-note', LABELS[name][1]));
      head.appendChild(label);
      head.appendChild(node('span', 'budget-count', b.used + ' of ' + b.limit + ' used'));
      var bar = node('div', 'budget-bar');
      var pct = Math.min(100, Math.round((b.used / Math.max(b.limit, 1)) * 100));
      bar.setAttribute('role', 'progressbar');
      bar.setAttribute('aria-label', LABELS[name][0] + ' used this hour');
      bar.setAttribute('aria-valuemin', '0');
      bar.setAttribute('aria-valuemax', String(b.limit));
      bar.setAttribute('aria-valuenow', String(b.used));
      var fill = node('span');
      fill.style.width = pct + '%';
      if (pct >= 90) fill.className = 'is-high';
      bar.appendChild(fill);
      row.appendChild(head);
      row.appendChild(bar);
      row.appendChild(node('span', 'budget-reset',
        b.remaining + ' left' + (b.used > 0 && b.resetAt ? ' · resets in ' + minutesUntil(b.resetAt) + ' min' : '')));
      host.appendChild(row);
    });
  }

  function renderOverview(me) {
    var email = me.email || 'your GitHub account';
    el('acct-email').textContent = email;
    el('acct-avatar').textContent = (email.charAt(0) || '?').toUpperCase();
    el('acct-tier').textContent = (me.tier || 'free') + ' tier';
    var enterprise = me.plan === 'enterprise';
    el('acct-plan').textContent = enterprise ? 'Enterprise' : 'Free plan';
    el('acct-plan').className = 'pill sm' + (enterprise ? ' pill-ent' : '');
    el('acct-upgrade').hidden = enterprise;
    el('acct-admin').hidden = !me.adminUrl;
    if (me.adminUrl) el('acct-admin').href = me.adminUrl;
    renderBudgets(me.budgets || {});
    var active = (me.keys || []).filter(function (k) { return k.active; }).length;
    el('acct-keys-summary').textContent = active + ' of ' + (me.keyLimit || 3) + ' active';
    el('acct-signout').onclick = function () {
      session.signOut();
      location.assign('/');
    };
  }

  /* ---------- /account/keys ---------- */

  var keyState = { active: 0, limit: 3 };

  function keyMessage(text, bad) {
    var msg = el('key-msg');
    msg.removeAttribute('data-cap');
    msg.textContent = text || '';
    msg.classList.toggle('is-bad', Boolean(bad));
  }

  function revokeButton(k) {
    var revoke = node('button', 'btn2 sm', 'Revoke');
    revoke.type = 'button';
    revoke.setAttribute('aria-label', 'Revoke ' + k.label);
    var timer = null;
    function reset() {
      revoke.classList.remove('is-armed', 'danger', 'is-busy');
      revoke.disabled = false;
      revoke.textContent = 'Revoke';
      revoke.setAttribute('aria-label', 'Revoke ' + k.label);
    }
    revoke.addEventListener('click', function () {
      /* Two presses: the first arms it, the second revokes. */
      if (!revoke.classList.contains('is-armed')) {
        revoke.classList.add('is-armed', 'danger');
        revoke.textContent = 'Confirm revoke';
        revoke.setAttribute('aria-label', 'Confirm revoking ' + k.label);
        timer = setTimeout(reset, 5000);
        return;
      }
      clearTimeout(timer);
      revoke.disabled = true;
      revoke.classList.add('is-busy');
      revoke.textContent = 'Revoking…';
      api('/keys/' + encodeURIComponent(k.id), { method: 'PATCH', body: JSON.stringify({ disabled: true }) }).then(function (r) {
        if (r.status === 401) { signedOut(SESSION_ENDED); return; }
        if (!r.ok) { reset(); keyMessage(r.payload.error || 'The key could not be revoked.', true); return; }
        keyMessage('Revoked ' + k.label + '. Anything using it stops working within a minute.');
        load();
      }, function () {
        reset();
        keyMessage('Could not reach your account. Check your connection and try again.', true);
      });
    });
    return revoke;
  }

  function renderKeys(me) {
    var keys = me.keys || [];
    var active = keys.filter(function (k) { return k.active; });
    var revoked = keys.filter(function (k) { return !k.active; });
    keyState = { active: active.length, limit: me.keyLimit || 3 };

    el('keys-count').textContent = active.length + ' of ' + keyState.limit + ' active';
    el('keys-count').classList.toggle('is-full', active.length >= keyState.limit);

    var rows = el('key-rows');
    rows.textContent = '';
    active.forEach(function (k) {
      var tr = document.createElement('tr');
      var name = node('td', 'key-name');
      name.appendChild(node('strong', null, k.label));
      var prefix = node('td', 'key-prefix');
      prefix.appendChild(node('code', null, k.key_prefix + '…'));
      var created = node('td', 'key-when', when(k.created_at));
      created.title = exact(k.created_at);
      var used = node('td', 'key-when' + (k.last_used_at ? '' : ' is-never'), when(k.last_used_at));
      if (k.last_used_at) used.title = exact(k.last_used_at);
      var actions = node('td', 'r');
      actions.appendChild(revokeButton(k));
      [name, prefix, created, used, actions].forEach(function (c) { tr.appendChild(c); });
      rows.appendChild(tr);
    });
    el('key-table-wrap').hidden = active.length === 0;
    el('key-empty').hidden = active.length > 0;

    var list = el('key-revoked-list');
    list.textContent = '';
    revoked.slice(0, 10).forEach(function (k) {
      var li = document.createElement('li');
      li.appendChild(node('span', 'key-name', k.label));
      li.appendChild(node('code', null, k.key_prefix + '…'));
      li.appendChild(node('span', 'key-when', 'revoked ' + when(k.disabled_at)));
      list.appendChild(li);
    });
    el('key-revoked-summary').textContent = 'Revoked keys (' + revoked.length + ')';
    el('key-revoked').hidden = revoked.length === 0;

    var full = active.length >= keyState.limit;
    var msg = el('key-msg');
    el('key-label').disabled = full;
    el('key-create').disabled = full;
    if (full && !msg.textContent) {
      keyMessage('You have ' + keyState.limit + ' active keys, the most an account can hold. Revoke one you no longer use to make another.');
      msg.setAttribute('data-cap', '1');
    } else if (!full && msg.getAttribute('data-cap')) {
      keyMessage('');
    }
  }

  function showNewKey(created) {
    var card = el('keys');
    var endpoint = card.getAttribute('data-endpoint');
    var origin = card.getAttribute('data-api');
    var key = created.key;
    var custom = origin && origin !== 'https://cve.zerocrew.in';
    el('key-new-name').textContent = '“' + (created.label || 'your key') + '”';
    el('key-new-value').textContent = key;
    el('key-use-cli').textContent =
      'export CVEFEED_API_KEY=' + key + '\n' +
      (custom ? 'export CVEFEED_API=' + origin + '\n' : '') +
      'npx github:d0gra/cvefeed-client check';
    el('key-use-action').textContent =
      '- uses: d0gra/cvefeed-client@v0\n' +
      '  with:\n' +
      '    api-key: ${{ secrets.CVEFEED_API_KEY }}' +
      (custom ? '\n    api-url: ' + origin : '');
    el('key-use-mcp').textContent = JSON.stringify({
      mcpServers: { cvefeed: { type: 'http', url: endpoint, headers: { Authorization: 'Bearer ' + key } } },
    }, null, 2);
    el('key-new').hidden = false;
    el('key-new').scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  }

  function hideNewKey() {
    /* Clear the plaintext from the page, not just from view. */
    ['key-new-value', 'key-use-cli', 'key-use-action', 'key-use-mcp'].forEach(function (id) { el(id).textContent = ''; });
    el('key-new').hidden = true;
  }

  function wireKeys() {
    document.querySelectorAll('[data-copy-from]').forEach(function (button) {
      button.addEventListener('click', function () {
        var source = el(button.getAttribute('data-copy-from'));
        // Looked up on each click: this script runs before shell.js defines it.
        var shell = window.CvefeedShell;
        if (!source || !source.textContent || !shell || !shell.copyText) return;
        shell.copyText(source.textContent).then(function (ok) {
          var before = button.textContent;
          button.textContent = ok ? 'Copied' : 'Copy failed';
          setTimeout(function () { button.textContent = before; }, 1600);
        });
      });
    });
    el('key-new-done').addEventListener('click', hideNewKey);
    el('key-label').addEventListener('input', function () {
      if (el('key-label').getAttribute('aria-invalid')) { el('key-label').removeAttribute('aria-invalid'); keyMessage(''); }
    });
    el('key-form').addEventListener('submit', function (event) {
      event.preventDefault();
      var input = el('key-label');
      var label = input.value.replace(/\s+/g, ' ').trim();
      if (!label) {
        input.setAttribute('aria-invalid', 'true');
        keyMessage('Give the key a name first, so you can tell it apart later.', true);
        input.focus();
        return;
      }
      var button = el('key-create');
      button.disabled = true;
      button.classList.add('is-busy');
      button.textContent = 'Creating…';
      keyMessage('');
      var done = function () {
        button.disabled = false;
        button.classList.remove('is-busy');
        button.textContent = 'Create key';
      };
      api('/keys', { method: 'POST', body: JSON.stringify({ label: label }) }).then(function (r) {
        done();
        if (r.status === 401) { signedOut(SESSION_ENDED); return; }
        if (!r.ok) {
          if (r.payload.code === 'label_invalid' || r.payload.code === 'duplicate_label') input.setAttribute('aria-invalid', 'true');
          keyMessage(r.payload.error || 'The key could not be created.', true);
          return;
        }
        input.value = '';
        input.removeAttribute('aria-invalid');
        showNewKey(r.payload);
        load();
      }, function () {
        done();
        keyMessage('Could not reach your account. Check your connection and try again.', true);
      });
    });
  }

  /* ---------- load ---------- */

  var loaded = false;
  function load() {
    return api('/me').then(function (r) {
      if (r.status === 401) { signedOut(SESSION_ENDED); return; }
      if (!r.ok) {
        if (loaded && view === 'keys') keyMessage(r.payload.error || 'Your account could not be refreshed.', true);
        else failed(r.payload.error || 'Your account could not be loaded.');
        return;
      }
      if (view === 'keys') renderKeys(r.payload);
      else if (view === 'account') renderOverview(r.payload);
      // The alerts view draws itself (alerts.js); /me only proves the session.
      loaded = true;
      el('acct-loading').hidden = true;
      el('acct-error').hidden = true;
      el('acct-app').hidden = false;
    }, function () {
      if (loaded && view === 'keys') keyMessage('Could not reach your account. Check your connection.', true);
      else failed('Could not reach your account. Check your connection and try again.');
    });
  }

  if (view === 'keys') wireKeys();
  if (!session.getToken()) signedOut(hinted ? SESSION_ENDED : '');
  else load();
})();
