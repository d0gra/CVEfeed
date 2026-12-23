/*
 * Alerts settings (/account/alerts): destinations, one rule per signal, a
 * preview of the message, and recent deliveries. The markup and the words are
 * in src/pages/alerts.js. Each change is saved as it is made, one at a time,
 * and put back if the server refuses it. Everything from the API is set as
 * text, never as markup.
 */
(function () {
  'use strict';

  var el = function (id) { return document.getElementById(id); };
  var session = window.CvefeedSession;
  var root = el('alerts');
  if (!root || !session) return;

  var KIND = { slack: 'Slack', teams: 'Teams', webhook: 'Signed webhook' };
  var SIGNALS = Array.prototype.map.call(root.querySelectorAll('.al-rule'), function (n) { return n.dataset.signal; });
  var EXPLOITED = ['kev_added', 'ssvc_active', 'exploit_published'];
  var SEV = { critical: 'Critical only', high: 'High and above', medium: 'Medium and above', low: 'Low and above' };
  var URLS = {
    slack: { hosts: [/^hooks\.slack\.com$/i], hint: 'https://hooks.slack.com/services/…', bad: 'This is not a Slack incoming-webhook URL.', how: 'In Slack: create an app with Incoming Webhooks on, then Add New Webhook and pick the channel.' },
    teams: { hosts: [/^[a-z0-9-]+\.webhook\.office\.com$/i, /^prod-\d+\.[a-z0-9-]+\.logic\.azure\.com$/i, /^[a-z0-9.-]+\.environment\.api\.powerplatform\.com$/i], hint: 'https://…powerplatform.com/…', bad: 'This is not a Teams Workflows webhook URL.', how: 'In Teams: channel menu, Workflows, then "Post to a channel when a webhook request is received".' },
    webhook: { hint: 'https://example.com/hooks/cvefeed', how: 'A public https address. Every request is signed, and you get the secret once, after saving.' }
  };

  var data = null; // /alerts
  var watch = null; // /watch
  var openRule = null;
  var previewOf = 'kev_added';
  var format = 'slack';
  var previews = {};
  var logAll = false;

  /* ---------- small things ---------- */

  function api(path, method, body) {
    var headers = { Authorization: 'Bearer ' + session.getToken() };
    if (body) headers['Content-Type'] = 'application/json';
    return fetch('/account/api' + path, { method: method || 'GET', headers: headers, body: body ? JSON.stringify(body) : undefined }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (p) { return { ok: r.ok, status: r.status, payload: p }; });
    }, function () {
      return { ok: false, status: 0, payload: { error: 'cvefeed could not be reached. Check your connection.' } };
    });
  }

  // Writes go one after another, so quick clicks land in the order they were made.
  var queue = Promise.resolve();
  function write(path, method, body) {
    var next = queue.then(function () { return api(path, method, body); });
    queue = next.catch(function () {});
    return next;
  }

  function node(tag, className, text) {
    var n = document.createElement(tag);
    if (className) n.className = className;
    if (text != null) n.textContent = text;
    return n;
  }
  function button(className, text, onClick) {
    var b = node('button', className, text);
    b.type = 'button';
    b.addEventListener('click', onClick);
    return b;
  }
  function mark(kind) { return el('al-mark-' + kind).content.cloneNode(true); }
  function ago(iso) {
    var s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
    if (s < 90) return 'just now';
    if (s < 3600) return Math.round(s / 60) + ' min ago';
    if (s < 86400) return Math.round(s / 3600) + ' h ago';
    return Math.round(s / 86400) + ' d ago';
  }
  function clock(iso) { return new Date(iso).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }); }
  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many || one + 's'); }
  function takes(channel, signal) { return !channel.signals || channel.signals.indexOf(signal) !== -1; }
  function enterprise() { return data.plan === 'enterprise'; }
  function press(b, on) { b.setAttribute('aria-pressed', on ? 'true' : 'false'); }
  function outcome(d) { return d.ok ? 'Delivered' : d.http_status ? 'HTTP ' + d.http_status : 'Failed'; }

  /* ---------- the top of the page ---------- */

  function renderTop() {
    var hourly = (watch && watch.hourly) || null;
    var on = data.channels.filter(function (c) { return c.enabled; }).length;
    el('al-actions').hidden = !enterprise();
    el('al-pause').textContent = data.pausedAt ? 'Resume' : 'Pause all';
    el('al-pause').hidden = !data.channels.length && !data.pausedAt;

    var note = '';
    if (!data.configured) note = 'This host cannot send alerts yet: its ALERT_SECRET_KEY is not set. Rules can be read but not changed.';
    else if (data.pausedAt) note = 'Alerts are paused since ' + new Date(data.pausedAt).toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) + '. What is new meanwhile arrives together when you resume.';
    else if (hourly && !hourly.inventory) note = 'Nothing is being checked. Alerts compare new advisories with the package lists of your projects, and keeping those is off.';
    else if (hourly && hourly.lastAt && !hourly.nextAt) note = 'The hourly check is overdue: it last ran ' + ago(hourly.lastAt) + '. Nothing new is sent until it runs.';
    el('al-note').hidden = !note || !enterprise();
    el('al-note-text').textContent = note;
    el('al-resume').hidden = !data.pausedAt || !data.configured;
    el('al-note-link').hidden = !(hourly && !hourly.inventory) || !data.configured || Boolean(data.pausedAt);

    var week = data.week;
    var total = week.sent + week.failed;
    el('al-k-sent').textContent = week.sent;
    el('al-k-sent-sub').textContent = 'to ' + plural(on, 'active destination');
    el('al-k-rate').textContent = total ? (week.failed ? Math.min(99.9, Math.round((week.sent / total) * 1000) / 10) : 100) + '%' : '–';
    el('al-k-rate-sub').textContent = !total ? 'nothing sent this week' : week.failed ? week.failed + ' failed this week' : 'none failed this week';
    var active = SIGNALS.filter(function (s) { return data.rules[s].enabled; });
    var reach = active.filter(function (s) { return data.channels.some(function (c) { return c.enabled && takes(c, s); }); });
    el('al-k-rules').textContent = active.length + ' of ' + SIGNALS.length;
    el('al-k-rules-sub').textContent = reach.length === active.length ? 'all with a destination' : (active.length - reach.length) + ' with no destination';
    var next = !data.pausedAt && hourly && hourly.on;
    el('al-k-next').textContent = next && hourly.nextAt ? clock(hourly.nextAt) : next && !hourly.lastAt ? 'Soon' : '–';
    el('al-k-next-sub').textContent = data.pausedAt ? 'paused' : !hourly ? '' : !hourly.on ? 'hourly checks are off' : hourly.lastAt ? 'last checked ' + ago(hourly.lastAt) : 'first check within the hour';
  }

  /* ---------- destinations ---------- */

  function gets(c) {
    var n = SIGNALS.filter(function (s) { return takes(c, s); }).length;
    if (n === SIGNALS.length) return 'Every rule';
    if (!n) return 'No rules';
    if (n === 3 && EXPLOITED.every(function (s) { return takes(c, s); })) return 'Exploited only';
    return plural(n, 'rule');
  }

  function lastOf(c) {
    var d = data.deliveries.find(function (x) { return x.channel_id === c.id; });
    var pill = node('span', 'pill');
    if (!d) {
      pill.className = 'pill pill-quiet';
      pill.textContent = 'Nothing sent yet';
      return pill;
    }
    pill.className = 'pill ' + (d.ok ? 'pill-low' : 'pill-crit');
    pill.appendChild(node('span', 'dot'));
    pill.appendChild(document.createTextNode(outcome(d) + ' · ' + ago(d.at) + (d.test ? ' · test' : '')));
    if (d.error) pill.title = d.error;
    return pill;
  }

  function toggle(label, on, onClick) {
    var b = button('al-sw', null, onClick);
    b.setAttribute('role', 'switch');
    b.setAttribute('aria-checked', on ? 'true' : 'false');
    b.setAttribute('aria-label', label);
    b.appendChild(node('span'));
    return b;
  }

  function renderDestinations() {
    var list = data.channels;
    el('al-count').textContent = list.length ? list.length + ' of ' + data.maxChannels : '';
    el('al-table').hidden = !list.length;
    el('al-empty').hidden = Boolean(list.length) || !enterprise();
    el('al-add').disabled = !data.configured || list.length >= data.maxChannels;
    el('al-add-first').disabled = !data.configured;
    var rows = el('al-rows');
    rows.textContent = '';
    list.forEach(function (c) {
      var tr = node('tr', c.enabled ? '' : 'is-off');
      var who = node('td');
      var wrap = node('div', 'al-who');
      wrap.appendChild(mark(c.kind));
      var words = node('div');
      words.appendChild(node('div', 'al-name', c.name));
      words.appendChild(node('div', 'al-where', KIND[c.kind] + ' · ' + c.url_hint));
      wrap.appendChild(words);
      who.appendChild(wrap);
      tr.appendChild(who);
      tr.appendChild(node('td', 'al-gets', gets(c)));

      var last = node('td');
      last.appendChild(lastOf(c));
      if (!c.enabled && c.failures >= 10) last.appendChild(node('div', 'al-where', 'Turned off after ' + c.failures + ' failures'));
      tr.appendChild(last);

      var sw = node('td');
      sw.appendChild(toggle(c.name, c.enabled, function () { patchChannel(c, { enabled: !c.enabled }); }));
      // Off is always allowed; back on is part of the plan.
      if (!enterprise() && !c.enabled) sw.firstChild.disabled = true;
      tr.appendChild(sw);

      var act = node('td', 'r');
      if (enterprise()) act.appendChild(button('btn2 sm', 'Edit', function () { openDrawer(c); }));
      else act.appendChild(button('btn2 sm', 'Remove', function (e) { removeChannel(c, e.currentTarget); }));
      act.firstChild.setAttribute('aria-label', act.firstChild.textContent + ' ' + c.name);
      tr.appendChild(act);
      rows.appendChild(tr);
    });
  }

  /* Change a channel here first, then there; back again if it is refused. */
  function patchChannel(c, patch, say) {
    var before = {};
    Object.keys(patch).forEach(function (k) { before[k] = c[k]; c[k] = patch[k]; });
    render();
    return write('/alerts/channels/' + encodeURIComponent(c.id), 'PATCH', patch).then(function (r) {
      // Not signals or enabled: a later click may already have changed them.
      if (r.ok) { c.failures = r.payload.channel.failures; c.last_error = r.payload.channel.last_error; } else Object.assign(c, before);
      render();
      if (say) say(r);
      else if (!r.ok) flash(r.payload.error);
      return r;
    });
  }

  /* Destructive, so it takes a second click. */
  function armed(b, run) {
    if (b.dataset.armed) { delete b.dataset.armed; b.classList.remove('is-armed'); run(); return; }
    var text = b.textContent;
    b.dataset.armed = '1';
    b.classList.add('is-armed');
    b.textContent = 'Remove for good?';
    setTimeout(function () {
      if (!b.dataset.armed) return;
      delete b.dataset.armed;
      b.classList.remove('is-armed');
      b.textContent = text;
    }, 4000);
  }
  function removeChannel(c, b, done) {
    armed(b, function () {
      b.disabled = true;
      write('/alerts/channels/' + encodeURIComponent(c.id), 'DELETE').then(function (r) {
        b.disabled = false;
        b.textContent = 'Remove';
        if (!r.ok && r.status !== 404) { (done ? drawerMsg : flash)(r.payload.error || 'It could not be removed.', true); return; }
        data.channels = data.channels.filter(function (x) { return x.id !== c.id; });
        data.deliveries = data.deliveries.filter(function (d) { return d.channel_id !== c.id; });
        render();
        if (done) done();
      });
    });
  }

  var flashTimer;
  function flash(text) {
    var box = el('acct-notices');
    if (!box) return;
    box.textContent = '';
    var n = node('div', 'al-note is-bad', text || 'That could not be saved.');
    n.setAttribute('role', 'alert');
    box.appendChild(n);
    clearTimeout(flashTimer);
    flashTimer = setTimeout(function () { box.textContent = ''; }, 8000);
  }

  /* ---------- rules ---------- */

  var ruleNode = function (signal) { return root.querySelector('.al-rule[data-signal="' + signal + '"]'); };

  function summary(signal) {
    var r = data.rules[signal];
    if (!r.enabled) return [['Off', 'pill-quiet']];
    var out = [];
    if ('epssMin' in r) out.push([[r.epssMin != null ? '≥ ' + r.epssMin + '%' : '', r.epssTop != null ? 'top ' + r.epssTop + '%' : ''].filter(Boolean).join(' or ')]);
    if ('daysBefore' in r) out.push([plural(r.daysBefore, 'day') + ' before']);
    if (SEV[r.minSeverity]) out.push([SEV[r.minSeverity]]);
    if (r.projects) out.push([plural(r.projects.length, 'project')]);
    if (r.directOnly) out.push(['Direct only']);
    if (r.fixOnly) out.push(['With a fix']);
    var to = data.channels.filter(function (c) { return c.enabled && takes(c, signal); });
    out.push(to.length ? [to.length === 1 ? to[0].name : plural(to.length, 'destination')] : ['No destination', 'pill-med']);
    return out;
  }

  function pick(select, value) {
    var v = value == null ? '' : String(value);
    // A value set through the API may not be one of the choices.
    if (!Array.prototype.some.call(select.options, function (o) { return o.value === v; })) {
      var unit = select.dataset.field === 'daysBefore' ? ' days before' : '%';
      select.add(new Option(v + unit, v));
    }
    select.value = v;
  }

  function renderRule(signal) {
    var n = ruleNode(signal);
    var r = data.rules[signal];
    var locked = !data.configured;
    var isOpen = openRule === signal;
    n.classList.toggle('is-off', !r.enabled);
    n.classList.toggle('is-open', isOpen);
    var sw = n.querySelector('.al-sw');
    sw.setAttribute('aria-checked', r.enabled ? 'true' : 'false');
    sw.disabled = locked;
    n.querySelector('.al-open').setAttribute('aria-expanded', isOpen ? 'true' : 'false');
    n.querySelector('.al-edit').hidden = !isOpen;

    var sum = n.querySelector('[data-summary]');
    sum.textContent = '';
    summary(signal).forEach(function (s) { sum.appendChild(node('span', 'pill ' + (s[1] || 'pill-muted'), s[0])); });
    if (!isOpen) return;

    n.querySelectorAll('[data-field]').forEach(function (f) {
      if (f.type === 'checkbox') f.checked = r[f.dataset.field];
      else pick(f, r[f.dataset.field]);
      f.disabled = locked;
    });
    n.querySelectorAll('[data-direct]').forEach(function (b) { press(b, (b.dataset.direct === '1') === r.directOnly); b.disabled = locked; });
    renderProjects(n, r, locked);

    var dests = n.querySelector('[data-dest-list]');
    dests.textContent = '';
    data.channels.forEach(function (c) {
      var b = button('al-chip', c.name + (c.enabled ? '' : ' (off)'), function () { route(signal, c); });
      b.dataset.channel = c.id;
      press(b, takes(c, signal));
      b.disabled = locked;
      dests.appendChild(b);
    });
    if (!data.channels.length) {
      dests.appendChild(node('span', 'al-fixed', 'No destinations yet.'));
      var add = button('btn2 sm', 'Add destination', function () { openDrawer(); });
      add.disabled = locked;
      dests.appendChild(add);
    }
  }

  // "Only some" is open but nothing is picked yet: nothing to save until one is.
  var picking = {};
  function renderProjects(n, r, locked) {
    var signal = n.dataset.signal;
    var some = Boolean(r.projects || picking[signal]);
    n.querySelectorAll('[data-projects]').forEach(function (b) { press(b, (b.dataset.projects === 'some') === some); b.disabled = locked; });
    var box = n.querySelector('[data-project-list]');
    box.hidden = !some;
    box.textContent = '';
    if (!some) return;
    var known = ((watch && watch.hourly && watch.hourly.projects) || []).slice();
    (r.projects || []).forEach(function (p) { if (known.indexOf(p) === -1) known.push(p); });
    known.sort().forEach(function (p) {
      var on = (r.projects || []).indexOf(p) !== -1;
      var b = button('al-chip', p, function () {
        var next = on ? r.projects.filter(function (x) { return x !== p; }) : (r.projects || []).concat(p);
        if (!next.length) { picking[signal] = true; saveRule(signal, { projects: null }, 'Pick at least one, or it covers all projects.'); return; }
        delete picking[signal];
        saveRule(signal, { projects: next });
      });
      b.dataset.project = p;
      press(b, on);
      b.disabled = locked;
      box.appendChild(b);
    });
    box.appendChild(node('p', 'al-help', !known.length ? 'No projects with a kept package list yet.' : r.projects ? 'New projects are not added to this list by themselves.' : 'Pick at least one. Until then this covers all projects.'));
  }

  function saved(signal, text, bad) {
    var s = ruleNode(signal).querySelector('[data-saved]');
    s.textContent = text;
    s.classList.toggle('is-bad', Boolean(bad));
    clearTimeout(s._t);
    if (!bad) s._t = setTimeout(function () { s.textContent = ''; }, 2500);
  }

  function saveRule(signal, patch, message) {
    var r = data.rules[signal];
    var before = {};
    Object.keys(patch).forEach(function (k) { before[k] = r[k]; r[k] = patch[k]; });
    keepFocus(render);
    if ('mention' in patch) loadPreview();
    write('/alerts/rules/' + signal, 'PATCH', patch).then(function (res) {
      if (res.ok) { saved(signal, message || 'Saved'); return; }
      Object.assign(r, before);
      keepFocus(render);
      if ('mention' in patch) loadPreview();
      saved(signal, res.payload.error || 'It could not be saved.', true);
      if (openRule !== signal) flash(res.payload.error);
    });
  }

  function route(signal, c) {
    var now = SIGNALS.filter(function (s) { return takes(c, s); });
    var next = takes(c, signal) ? now.filter(function (s) { return s !== signal; }) : now.concat(signal);
    keepFocus(function () {
      patchChannel(c, { signals: next.length === SIGNALS.length ? null : next }, function (r) {
        if (r.ok) saved(signal, 'Saved');
        else saved(signal, r.payload.error || 'It could not be saved.', true);
      });
    });
  }

  /* Drawing again replaces the chips, so put the keyboard back where it was. */
  function keepFocus(draw) {
    var a = document.activeElement;
    var rule = a && a.closest && a.closest('.al-rule');
    var at = a && a.dataset && (a.dataset.channel ? ['channel', a.dataset.channel] : a.dataset.project ? ['project', a.dataset.project] : null);
    draw();
    if (!rule || !at) return;
    var again = Array.prototype.find.call(rule.querySelectorAll('.al-chip'), function (b) { return b.dataset[at[0]] === at[1]; });
    if (again) again.focus();
  }

  function show(signal) {
    openRule = openRule === signal ? null : signal;
    if (openRule) { previewOf = openRule; loadPreview(); }
    SIGNALS.forEach(renderRule);
  }

  el('al-rules').addEventListener('click', function (e) {
    var n = e.target.closest('.al-rule');
    if (!n || !data) return;
    var signal = n.dataset.signal;
    var b = e.target.closest('button');
    if (b && b.classList.contains('al-sw')) saveRule(signal, { enabled: !data.rules[signal].enabled });
    else if (b && b.dataset.direct) saveRule(signal, { directOnly: b.dataset.direct === '1' });
    else if (b && b.dataset.projects) {
      if (b.dataset.projects === 'some') { picking[signal] = true; renderRule(signal); }
      else { delete picking[signal]; if (data.rules[signal].projects) saveRule(signal, { projects: null }); else renderRule(signal); }
    } else if ((b && b.classList.contains('al-open')) || (!b && e.target.closest('.al-rule-row'))) show(signal);
  });
  el('al-rules').addEventListener('change', function (e) {
    var field = e.target.dataset.field;
    if (!field) return;
    var signal = e.target.closest('.al-rule').dataset.signal;
    var value = e.target.type === 'checkbox' ? e.target.checked : field === 'minSeverity' ? e.target.value : e.target.value === '' ? null : Number(e.target.value);
    var patch = {};
    patch[field] = value;
    saveRule(signal, patch);
  });

  /* ---------- preview ---------- */

  /* Slack's mrkdwn, for the few forms lib/alerts/format.js writes. */
  function unescape(t) { return t.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&'); }
  function link(url, text) {
    var a = node('a', null, text);
    if (/^https:\/\//.test(url)) a.href = url;
    a.target = '_blank';
    a.rel = 'noopener';
    return a;
  }
  function mrkdwn(text) {
    var out = node('div', 'al-line');
    var re = /\*<([^|>]+)\|([^>]+)>\*|<(https:[^|>]+)\|([^>]+)>|<!here>|\*([^*\n]+)\*|`([^`]+)`/g;
    var at = 0;
    var m;
    while ((m = re.exec(text))) {
      out.appendChild(document.createTextNode(unescape(text.slice(at, m.index))));
      if (m[1] || m[3]) {
        var a = link(m[1] || m[3], unescape(m[2] || m[4]));
        if (m[1]) a.className = 'is-strong';
        out.appendChild(a);
      } else if (m[5]) out.appendChild(node('strong', null, unescape(m[5])));
      else if (m[6]) out.appendChild(node('code', null, unescape(m[6])));
      else out.appendChild(node('span', 'al-here', '@here'));
      at = re.lastIndex;
    }
    out.appendChild(document.createTextNode(unescape(text.slice(at))));
    return out;
  }
  function card(text) {
    var out = node('div', 'al-line');
    var plain = function (t) { return t.replace(/\\([\\[\]()*_`>#])/g, '$1'); };
    var m = /^\[((?:\\.|[^\]])+)\]\((https:[^)]+)\)/.exec(text);
    if (m) out.appendChild(link(m[2], plain(m[1])));
    out.appendChild(document.createTextNode(plain(m ? text.slice(m[0].length) : text)));
    return out;
  }

  function drawPreview() {
    var box = el('al-preview');
    var p = previews[previewOf + (data.rules[previewOf].mention ? '+' : '')];
    box.textContent = '';
    box.className = 'al-preview is-' + format;
    el('al-prev-rule').textContent = ruleNode(previewOf).querySelector('h3').textContent;
    if (!p) return;
    if (p.error) { box.appendChild(node('p', 'al-help', p.error)); return; }
    if (format === 'webhook') { box.appendChild(node('pre', null, JSON.stringify(p.webhook, null, 2))); return; }
    var who = node('div', 'al-msg-who');
    who.appendChild(node('strong', null, 'cvefeed'));
    who.appendChild(node('span', 'al-app', format === 'slack' ? 'APP' : 'Workflow'));
    box.appendChild(who);
    if (format === 'slack') {
      p.slack.blocks.forEach(function (b) {
        if (b.type === 'header') box.appendChild(node('div', 'al-msg-head', b.text.text));
        else if (b.type === 'section') box.appendChild(mrkdwn(b.text.text));
        else if (b.type === 'context') { var c = mrkdwn(b.elements[0].text); c.classList.add('is-dim'); box.appendChild(c); }
      });
      return;
    }
    var content = p.teams.attachments[0].content;
    var inner = node('div', 'al-card');
    content.body.forEach(function (b) {
      if (b.type === 'TextBlock') { inner.appendChild(node('div', 'al-msg-head', b.text)); return; }
      var group = node('div', 'al-card-group');
      b.items.forEach(function (t) {
        var line = card(t.text);
        if (t.weight) line.classList.add('is-strong');
        if (t.isSubtle) line.classList.add('is-dim');
        group.appendChild(line);
      });
      inner.appendChild(group);
    });
    content.actions.forEach(function (a) { var x = link(a.url, a.title); x.className = 'al-card-btn'; inner.appendChild(x); });
    box.appendChild(inner);
  }

  function loadPreview() {
    var signal = previewOf;
    var mention = data.rules[signal].mention;
    var key = signal + (mention ? '+' : '');
    drawPreview();
    if (previews[key] && !previews[key].error) return;
    api('/alerts/preview?signal=' + signal + (mention ? '&mention=1' : '')).then(function (r) {
      previews[key] = r.ok ? r.payload : { error: r.payload.error || 'The preview could not be loaded.' };
      drawPreview();
    });
  }

  root.querySelectorAll('[data-format]').forEach(function (b) {
    b.addEventListener('click', function () {
      format = b.dataset.format;
      root.querySelectorAll('[data-format]').forEach(function (x) { press(x, x === b); });
      drawPreview();
    });
  });

  function renderTest() {
    var to = el('al-test-to');
    var was = to.value;
    to.textContent = '';
    data.channels.forEach(function (c) { to.add(new Option(c.name, c.id)); });
    if (data.channels.some(function (c) { return c.id === was; })) to.value = was;
    el('al-test').hidden = !data.channels.length || !data.configured;
  }

  function testSaved(c, signal, say) {
    say('Sending a test to ' + c.name + '…');
    return write('/alerts/channels/' + encodeURIComponent(c.id) + '/test', 'POST', { signal: signal }).then(function (r) {
      var good = r.ok && r.payload.ok;
      say(good ? 'Test delivered to ' + c.name + '.' : 'Test failed: ' + (r.payload.error || 'HTTP ' + r.payload.status), !good);
      if (r.ok) refresh();
      return good;
    });
  }

  el('al-test-go').addEventListener('click', function () {
    var c = data.channels.find(function (x) { return x.id === el('al-test-to').value; });
    if (!c) return;
    var b = this;
    b.disabled = true;
    testSaved(c, previewOf, function (text, bad) {
      var m = el('al-test-msg');
      m.hidden = false;
      m.textContent = text;
      m.classList.toggle('is-bad', Boolean(bad));
    }).then(function () { b.disabled = false; });
  });

  /* ---------- deliveries ---------- */

  function renderLog() {
    var list = el('al-log');
    var names = {};
    data.channels.forEach(function (c) { names[c.id] = c.name; });
    list.textContent = '';
    data.deliveries.slice(0, logAll ? 100 : 6).forEach(function (d) {
      var li = node('li');
      li.appendChild(node('span', 'dot ' + (d.ok ? 'dot-low' : 'dot-crit')));
      var words = node('div', 'grow');
      var line = node('div', 'al-log-name', names[d.channel_id] || 'Removed destination');
      line.appendChild(node('span', 'faint', d.test ? ' · test' : ' · ' + plural(d.events, 'finding')));
      words.appendChild(line);
      if (!d.ok) words.appendChild(node('div', 'al-log-err', (d.error || 'HTTP ' + d.http_status) + (d.attempts > 1 ? ', after ' + d.attempts + ' tries' : '')));
      li.appendChild(words);
      var t = node('time', 'al-log-at', ago(d.at));
      t.dateTime = d.at;
      t.title = new Date(d.at).toLocaleString();
      li.appendChild(t);
      list.appendChild(li);
    });
    el('al-log-none').hidden = Boolean(data.deliveries.length);
    el('al-log-all').hidden = data.deliveries.length <= 6;
    el('al-log-all').textContent = logAll ? 'Show fewer' : 'Show all';
  }
  el('al-log-all').addEventListener('click', function () { logAll = !logAll; renderLog(); });

  /* ---------- the drawer ---------- */

  var drawer = el('al-drawer');
  var form = el('al-form');
  var editing = null; // the channel being edited, or just saved
  var finished = false;
  var value = function (name) { var i = form.querySelector('input[name="' + name + '"]:checked'); return i ? i.value : null; };
  var setValue = function (name, v) { form.querySelectorAll('input[name="' + name + '"]').forEach(function (i) { i.checked = i.value === v; }); };
  var kindNow = function () { return editing ? editing.kind : value('kind'); };

  function drawerMsg(text, bad) {
    var m = el('al-d-msg');
    m.hidden = !text;
    m.textContent = text || '';
    m.classList.toggle('is-bad', Boolean(bad));
    m.classList.toggle('is-good', /^Test delivered/.test(text || ''));
  }

  function checkUrl() {
    var raw = el('al-d-url').value.trim();
    var rules = URLS[kindNow()];
    if (!raw) return { ok: Boolean(editing), text: editing ? 'Leave empty to keep ' + editing.url_hint : '' };
    var u;
    try { u = new URL(raw); } catch (e) { return { ok: false, text: 'That is not a full URL yet.' }; }
    if (u.protocol !== 'https:') return { ok: false, text: 'It must start with https://.' };
    if (rules.hosts && !rules.hosts.some(function (h) { return h.test(u.hostname); })) return { ok: false, text: rules.bad };
    return { ok: true, good: true, text: 'Looks right. Stored encrypted; only the host and last 4 characters are shown again.' };
  }

  function drawUrl() {
    var kind = kindNow();
    var c = checkUrl();
    var m = el('al-d-url-msg');
    m.textContent = c.text;
    m.classList.toggle('is-bad', !c.ok && Boolean(c.text));
    m.classList.toggle('is-good', Boolean(c.good));
    el('al-d-url').placeholder = editing ? 'Paste a new URL to replace it' : URLS[kind].hint;
    el('al-d-how').textContent = editing ? '' : URLS[kind].how;
    el('al-d-name').placeholder = kind === 'webhook' ? 'e.g. SIEM ingest' : 'e.g. #sec-incidents';
    // A webhook cannot be tested before it has a secret to sign with.
    el('al-d-test').hidden = !editing && kind === 'webhook';
    el('al-d-pick').hidden = value('preset') !== 'custom';
  }

  function chosen() {
    var p = value('preset');
    if (p === 'all') return null;
    if (p === 'exploited') return EXPLOITED.slice();
    return Array.prototype.map.call(form.querySelectorAll('input[name="signal"]:checked'), function (i) { return i.value; });
  }

  function openDrawer(channel) {
    editing = channel || null;
    finished = false;
    form.reset();
    drawerMsg('');
    el('al-d-body').hidden = false;
    el('al-d-done').hidden = true;
    el('al-d-kinds').hidden = Boolean(editing);
    el('al-d-title').textContent = editing ? 'Edit ' + editing.name : 'Add destination';
    el('al-d-sub').textContent = editing ? KIND[editing.kind] + ' · ' + editing.url_hint : 'Where cvefeed should post, and what it should send there.';
    el('al-d-remove').hidden = !editing;
    el('al-d-remove').textContent = 'Remove';
    el('al-d-cancel').hidden = false;
    el('al-d-save').textContent = editing ? 'Save changes' : 'Save destination';
    el('al-d-save').disabled = false;
    el('al-d-test').disabled = false;
    if (editing) {
      el('al-d-name').value = editing.name;
      setValue('preset', !editing.signals ? 'all' : gets(editing) === 'Exploited only' ? 'exploited' : 'custom');
    }
    form.querySelectorAll('input[name="signal"]').forEach(function (i) { i.checked = editing ? takes(editing, i.value) : EXPLOITED.indexOf(i.value) !== -1; });
    drawUrl();
    drawer.showModal();
    el('al-d-name').focus();
  }

  form.addEventListener('input', function () { drawUrl(); drawerMsg(''); });
  el('al-add').addEventListener('click', function () { openDrawer(); });
  el('al-add-first').addEventListener('click', function () { openDrawer(); });
  el('al-d-close').addEventListener('click', function () { drawer.close(); });
  el('al-d-cancel').addEventListener('click', function () { drawer.close(); });
  // The secret is gone once this closes, so nothing leaves it in the page.
  drawer.addEventListener('close', function () { el('al-d-secret').textContent = ''; el('al-d-url').value = ''; });
  el('al-d-remove').addEventListener('click', function () { removeChannel(editing, this, function () { drawer.close(); }); });
  el('al-d-copy').addEventListener('click', function () {
    var b = this;
    navigator.clipboard.writeText(el('al-d-secret').textContent).then(function () {
      b.textContent = 'Copied';
      setTimeout(function () { b.textContent = 'Copy'; }, 2000);
    }, function () { drawerMsg('It could not be copied. Select it and copy it by hand.', true); });
  });

  el('al-d-test').addEventListener('click', function () {
    var b = this;
    var url = el('al-d-url').value.trim();
    var check = checkUrl();
    if (!finished && !check.ok) { drawerMsg(check.text || 'Paste the webhook URL first.', true); el('al-d-url').focus(); return; }
    b.disabled = true;
    var done = function () { b.disabled = false; };
    if (editing && !url) { testSaved(editing, undefined, drawerMsg).then(done); return; }
    if (kindNow() === 'webhook') { drawerMsg('Save the new URL first, then test it.', true); done(); return; }
    drawerMsg('Sending a test…');
    api('/alerts/test', 'POST', { kind: kindNow(), url: url }).then(function (r) {
      var good = r.ok && r.payload.ok;
      drawerMsg(good ? 'Test delivered. Check the channel for it.' : 'Test failed: ' + (r.payload.error || 'HTTP ' + r.payload.status), !good);
      done();
    });
  });

  form.addEventListener('submit', function (e) {
    e.preventDefault();
    if (finished) { drawer.close(); return; }
    var name = el('al-d-name').value.trim();
    var url = el('al-d-url').value.trim();
    var check = checkUrl();
    var signals = chosen();
    if (!name) { drawerMsg('Give it a name.', true); el('al-d-name').focus(); return; }
    if (!check.ok) { drawerMsg(check.text || 'Paste the webhook URL.', true); el('al-d-url').focus(); return; }
    if (signals && !signals.length && !editing) { drawerMsg('Pick at least one rule.', true); return; }
    var body = { name: name, signals: signals };
    if (url) body.url = url;
    if (!editing) body.kind = kindNow();
    el('al-d-save').disabled = true;
    drawerMsg('Saving…');
    write('/alerts/channels' + (editing ? '/' + encodeURIComponent(editing.id) : ''), editing ? 'PATCH' : 'POST', body).then(function (r) {
      el('al-d-save').disabled = false;
      if (!r.ok) { drawerMsg(r.payload.error || 'It could not be saved.', true); return; }
      if (editing) Object.assign(editing, r.payload.channel);
      else data.channels.push(r.payload.channel);
      render();
      if (!r.payload.secret) { drawer.close(); return; }
      // A webhook: its secret, once, and now it can be tested.
      editing = data.channels[data.channels.length - 1];
      finished = true;
      el('al-d-url').value = '';
      el('al-d-body').hidden = true;
      el('al-d-done').hidden = false;
      el('al-d-secret').textContent = r.payload.secret;
      el('al-d-title').textContent = name + ' is saved';
      el('al-d-sub').textContent = KIND.webhook + ' · ' + editing.url_hint;
      el('al-d-test').hidden = false;
      el('al-d-cancel').hidden = true;
      el('al-d-save').textContent = 'Done';
      drawerMsg('');
    });
  });

  /* ---------- the whole page ---------- */

  function setPaused(paused) {
    var before = data.pausedAt;
    data.pausedAt = paused ? new Date().toISOString() : null;
    renderTop();
    write('/alerts/paused', 'PUT', { paused: paused }).then(function (r) {
      data.pausedAt = r.ok ? r.payload.pausedAt : before;
      renderTop();
      if (!r.ok) flash(r.payload.error);
    });
  }
  el('al-pause').addEventListener('click', function () { setPaused(!data.pausedAt); });
  el('al-resume').addEventListener('click', function () { setPaused(false); });

  function render() {
    var ent = enterprise();
    el('al-loading').hidden = true;
    el('al-error').hidden = true;
    el('al-upsell').hidden = ent;
    el('al-kpis').hidden = !ent;
    // A lapsed account still sees, and can remove, the destinations it had.
    el('al-main').hidden = !ent && !data.channels.length;
    el('al-rules').hidden = !ent;
    el('al-side').hidden = !ent;
    renderTop();
    renderDestinations();
    if (!ent) return;
    SIGNALS.forEach(renderRule);
    renderTest();
    renderLog();
  }

  function fail(text) {
    el('al-loading').hidden = true;
    el('al-error').hidden = false;
    el('al-error-text').textContent = text;
  }

  /* After a test: the new delivery, without disturbing anything being edited. */
  function refresh() {
    return api('/alerts').then(function (r) {
      if (!r.ok) return;
      data.deliveries = r.payload.deliveries;
      data.week = r.payload.week;
      renderTop();
      renderDestinations();
      renderLog();
    });
  }

  function load() {
    if (!session.getToken()) return;
    el('al-error').hidden = true;
    el('al-loading').hidden = false;
    Promise.all([api('/alerts'), api('/watch')]).then(function (all) {
      var r = all[0];
      if (!r.ok) { fail(r.payload.error || 'Your alert settings could not be loaded.'); return; }
      data = r.payload;
      watch = all[1].ok ? all[1].payload : null;
      if (enterprise()) { openRule = 'kev_added'; loadPreview(); }
      render();
    });
  }
  el('al-retry').addEventListener('click', load);
  load();
})();
