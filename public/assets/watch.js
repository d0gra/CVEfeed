/*
 * The sidebar's monitoring card, on every workspace page: is anything
 * checking your projects without you opening them, and when did it last run.
 * Filled from /account/api/watch; hidden when signed out or on any error, so
 * it never claims watching it cannot vouch for.
 */
(function () {
  'use strict';

  function ago(iso) {
    var s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
    if (s < 90) return 'just now';
    if (s < 3600) return Math.round(s / 60) + ' min ago';
    if (s < 86400) return Math.round(s / 3600) + ' h ago';
    return Math.round(s / 86400) + ' d ago';
  }
  function until(iso) {
    var m = Math.round((Date.parse(iso) - Date.now()) / 60000);
    return m <= 1 ? 'next any minute' : 'next in ' + m + ' min';
  }

  function fill() {
    var card = document.getElementById('ws-watch');
    var session = window.CvefeedSession;
    if (!card || !session || !session.getToken()) return;
    fetch('/account/api/watch', { headers: { Authorization: 'Bearer ' + session.getToken() } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (w) {
        if (!w) return;
        var hourly = w.hourly || {};
        var push = (w.push && w.push.repos) || [];
        var on = Boolean(hourly.on || push.length);
        var title = card.querySelector('[data-watch-title]');
        var sub = card.querySelector('[data-watch-sub]');
        card.classList.toggle('is-on', on);
        card.classList.toggle('is-stale', Boolean(hourly.on && !hourly.nextAt));
        if (hourly.on) {
          title.textContent = 'Watching hourly';
          sub.textContent = hourly.lastAt
            ? 'Checked ' + ago(hourly.lastAt) + (hourly.nextAt ? ' · ' + until(hourly.nextAt) : ' · overdue')
            : 'First check within the hour';
        } else if (push.length) {
          title.textContent = 'Watching on push';
          sub.textContent = push.length + ' GitHub ' + (push.length === 1 ? 'repository' : 'repositories') + (hourly.enterprise ? '' : ' · hourly on Enterprise');
        } else {
          title.textContent = 'Not watched';
          sub.textContent = hourly.enterprise ? 'Turn on hourly checks' : 'Checked only when scanned';
        }
        card.title = on ? 'What checks your projects automatically' : 'Nothing checks your projects between scans';
        card.hidden = false;
      })
      .catch(function () { /* stays hidden */ });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', fill);
  else fill();
})();
