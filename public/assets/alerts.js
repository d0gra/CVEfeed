/*
 * The Alerts card on /account: channels (Slack, Teams, signed webhook), a
 * test button, and the last delivery of each. Enterprise only; other plans
 * see what it is and where to get it. Everything from the API is set as
 * text, never as markup.
 */
(function () {
  'use strict';

  var el = function (id) { return document.getElementById(id); };
  var session = window.CvefeedSession;
  var card = el('alerts');
  if (!card || !session) return;

  var KIND = { slack: 'Slack', teams: 'Teams', webhook: 'Webhook' };
  var SEV = { critical: 'Critical', high: 'High+', medium: 'Medium+', low: 'Low+', none: 'Everything' };
  var PLACEHOLDER = {
    slack: 'https://hooks.slack.com/services/…',
    teams: 'https://…logic.azure.com/workflows/… (Teams Workflows webhook)',
    webhook: 'https://example.com/hooks/cvefeed'
  };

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

  function td(text, className) {
    var cell = document.createElement('td');
    if (className) cell.className = className;
    if (text != null) cell.textContent = text;
    return cell;
  }

  function when(iso) {
    if (!iso) return '';
    var d = new Date(iso);
    return isNaN(d) ? '' : d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  }

  function button(label, onClick) {
    var b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn2 sm';
    b.textContent = label;
    b.addEventListener('click', function () { onClick(b); });
    return b;
  }

  function msg(text) { el('alerts-msg').textContent = text || ''; }

  function render(data) {
    var enterprise = data.plan === 'enterprise';
    el('alerts-plan').textContent = enterprise ? 'Enterprise' : 'Free plan';
    el('alerts-upsell').hidden = enterprise;
    // A lapsed account still sees, and can remove, the channels it had.
    el('alerts-body').hidden = !enterprise && !(data.channels || []).length;
    el('alerts-form').hidden = !enterprise;
    if (enterprise && !data.configured) msg('Alerts are not configured on this host yet.');

    var lastBy = {};
    (data.deliveries || []).forEach(function (d) { if (!lastBy[d.channel_id]) lastBy[d.channel_id] = d; });

    var rows = el('alerts-rows');
    rows.textContent = '';
    (data.channels || []).forEach(function (c) {
      var tr = document.createElement('tr');
      tr.appendChild(td(c.name + (c.enabled ? '' : ' (off)')));
      tr.appendChild(td(KIND[c.kind] + ' · ' + c.url_hint, 'mono small'));
      tr.appendChild(td(SEV[c.min_severity] + (c.only_exploited ? ', exploitable only' : '')));
      var last = lastBy[c.id];
      tr.appendChild(td(
        last ? (last.ok ? 'Delivered ' : 'Failed ') + when(last.at) + (last.test ? ' (test)' : '') + (last.ok ? '' : ': ' + (last.error || 'HTTP ' + last.http_status))
          : c.last_error ? 'Failed: ' + c.last_error : 'Nothing sent yet'
      ));
      var actions = td(null, 'r');
      if (enterprise) {
        actions.appendChild(button('Send test', function (b) {
          b.disabled = true;
          msg('Sending a test…');
          api('/alerts/channels/' + encodeURIComponent(c.id) + '/test', { method: 'POST' }).then(function (r) {
            msg(r.ok && r.payload.ok ? 'Test delivered to ' + c.name + '.' : 'Test failed: ' + (r.payload.error || 'HTTP ' + r.payload.status));
            load();
          });
        }));
        actions.appendChild(button(c.enabled ? 'Turn off' : 'Turn on', function (b) {
          b.disabled = true;
          api('/alerts/channels/' + encodeURIComponent(c.id), { method: 'PATCH', body: JSON.stringify({ enabled: !c.enabled }) }).then(function (r) {
            if (!r.ok) msg(r.payload.error || 'It could not be changed.');
            load();
          });
        }));
      }
      actions.appendChild(button('Remove', function (b) {
        if (!window.confirm('Remove ' + c.name + '? It stops receiving alerts.')) return;
        b.disabled = true;
        api('/alerts/channels/' + encodeURIComponent(c.id), { method: 'DELETE' }).then(load);
      }));
      tr.appendChild(actions);
      rows.appendChild(tr);
    });
    el('alerts-table').hidden = !(data.channels || []).length;
    el('alerts-none').hidden = Boolean((data.channels || []).length);
  }

  function load() {
    if (!session.getToken()) return;
    api('/alerts').then(function (r) {
      if (r.status === 503 && r.payload.code === 'alerts_unavailable') { card.hidden = true; return; }
      if (!r.ok) { msg(r.payload.error || 'Alerts could not be loaded.'); return; }
      render(r.payload);
    });
  }

  el('alerts-kind').addEventListener('change', function () {
    el('alerts-url').placeholder = PLACEHOLDER[el('alerts-kind').value];
  });

  el('alerts-form').addEventListener('submit', function (event) {
    event.preventDefault();
    var body = {
      kind: el('alerts-kind').value,
      name: el('alerts-name').value.trim(),
      url: el('alerts-url').value.trim(),
      minSeverity: el('alerts-sev').value,
      onlyExploited: el('alerts-exploited').checked
    };
    if (!body.name || !body.url) { msg('Give it a name and a URL.'); return; }
    el('alerts-add').disabled = true;
    msg('Adding…');
    api('/alerts/channels', { method: 'POST', body: JSON.stringify(body) }).then(function (r) {
      el('alerts-add').disabled = false;
      if (!r.ok) { msg(r.payload.error || 'It could not be added.'); return; }
      msg('Added ' + body.name + '. Send a test to check it.');
      el('alerts-url').value = '';
      el('alerts-name').value = '';
      el('alerts-secret').hidden = !r.payload.secret;
      if (r.payload.secret) el('alerts-secret-value').textContent = r.payload.secret;
      load();
    });
  });

  load();
})();
