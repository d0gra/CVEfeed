/*
 * Cal.com element-click embed for "Talk to sales". Any element with
 * data-cal-link="cve.zerocrew.in/30min" data-cal-namespace="30min" opens the
 * booking calendar over the page. The embed script loads from app.cal.com on
 * first use of Cal(). The button is also a plain link to the booking page,
 * for browsers without script; the click handler below stops it navigating.
 */
(function (C, A, L) { let p = function (a, ar) { a.q.push(ar); }; let d = C.document; C.Cal = C.Cal || function () { let cal = C.Cal; let ar = arguments; if (!cal.loaded) { cal.ns = {}; cal.q = cal.q || []; d.head.appendChild(d.createElement("script")).src = A; cal.loaded = true; } if (ar[0] === L) { const api = function () { p(api, arguments); }; const namespace = ar[1]; api.q = api.q || []; if (typeof namespace === "string") { cal.ns[namespace] = cal.ns[namespace] || api; p(cal.ns[namespace], ar); p(cal, ["initNamespace", namespace]); } else p(cal, ar); return; } p(cal, ar); }; })(window, "https://app.cal.com/embed/embed.js", "init");
Cal("init", "30min", { origin: "https://app.cal.com" });
Cal.config = Cal.config || {};
Cal.config.forwardQueryParams = true;
Cal.ns["30min"]("ui", { hideEventTypeDetails: false, layout: "week_view" });
// The trigger is a real link to the booking page, for browsers without this
// script. With it, the popup opens instead, so the link must not also navigate.
document.addEventListener('click', function (e) {
  var el = e.target instanceof Element && e.target.closest('a[data-cal-link]');
  if (el && !e.metaKey && !e.ctrlKey && !e.shiftKey && e.button === 0) e.preventDefault();
});
