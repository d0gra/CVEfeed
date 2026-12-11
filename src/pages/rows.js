/**
 * The pieces every server-rendered list shares: a score, a vulnerability
 * cell, exploit pills, the federal deadline, and the page head with its
 * stat cards. One definition, so the exploited, AI stack, vendor and
 * category pages read as one system.
 */
import { escapeHtml, ICON_COPY } from './layout.js';

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

export const idOf = (item) => item.cveId ?? item.ghsaId ?? item.advisoryId ?? item.id;

export function shortDate(value) {
  // new Date(null) is 1 January 1970, which is not "no date".
  if (!value) return '';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  const sameYear = date.getUTCFullYear() === new Date().getUTCFullYear();
  return `${MONTHS[date.getUTCMonth()]} ${date.getUTCDate()}${sameYear ? '' : `, ${date.getUTCFullYear()}`}`;
}

/** Whole days from today (UTC) to a calendar date: 0 today, -2 two days ago. */
export function daysUntil(value) {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  const now = new Date();
  const a = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const b = Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate());
  return Math.round((b - a) / 86_400_000);
}

export const fmt = (n) => (Number.isFinite(n) ? n.toLocaleString('en-US') : '–');

export function scoreCell(item) {
  const sev = item.severity ?? 'none';
  const score = item.score != null ? Number(item.score).toFixed(1) : '–';
  return `<span class="score s-${escapeHtml(sev)}">${escapeHtml(score)}</span>`;
}

/** The ID, what it affects, and the advisory's own title. */
export function vulnCell(item, { showStack = true } = {}) {
  const id = idOf(item);
  const name = [item.vendor, item.product].filter(Boolean).join(' ') || (item.vendors ?? []).join(', ');
  const stack = showStack && item.stack?.subjects?.length
    ? ` <span class="pill pill-ai sm">AI · ${escapeHtml(item.stack.subjects[0])}</span>`
    : '';
  return `<a class="vid" href="/cve/${encodeURIComponent(id)}">${escapeHtml(id)}</a>
    ${name || stack ? `<div class="vname">${escapeHtml(name)}${stack}</div>` : ''}
    <div class="vdesc clip">${escapeHtml(item.title ?? '')}</div>`;
}

/** Exploit evidence as at most two pills: the strongest, then what adds to it. */
export function exploitPills(item, { inWild = true } = {}) {
  const x = item.exploitation ?? {};
  const pills = [];
  if (inWild && item.exploited) pills.push('<span class="pill pill-crit"><span class="dot dot-crit"></span>In the wild</span>');
  if (item.kev?.ransomware) pills.push('<span class="pill pill-crit">Ransomware use</span>');
  if (x.weaponized) pills.push('<span class="pill pill-high"><span class="dot dot-high"></span>Metasploit</span>');
  else if (x.publicExploit) pills.push('<span class="pill pill-high">Public exploit</span>');
  else if (x.publicPoc) pills.push('<span class="pill pill-med">Proof of concept</span>');
  if (x.scannable) pills.push('<span class="pill">Nuclei</span>');
  if (!pills.length) return '<span class="pill pill-quiet">None known</span>';
  return pills.slice(0, 2).join(' ');
}

/** The federal deadline as a word, in the risk colours. */
export function deadlineHtml(item) {
  const due = item.kev?.dueDate;
  const n = daysUntil(due);
  if (n === null) return '<span class="due due-none">No deadline</span>';
  if (n === 0) return '<span class="due due-crit"><span class="dot"></span>Today</span>';
  if (n === 1) return '<span class="due due-high"><span class="dot"></span>Tomorrow</span>';
  if (n > 1 && n <= 7) return `<span class="due due-high"><span class="dot"></span>In ${n} days</span>`;
  if (n > 7) return `<span class="due due-past"><span class="dot"></span>${escapeHtml(shortDate(due))}</span>`;
  if (n >= -30) return `<span class="due due-crit"><span class="dot"></span>${-n} day${n === -1 ? '' : 's'} overdue</span>`;
  return `<span class="due due-past"><span class="dot"></span>Past deadline</span>`;
}

export const epssCell = (item) =>
  Number.isFinite(item.epss) ? `<span class="mono small muted">${escapeHtml(Number(item.epss).toFixed(2))}%</span>` : '<span class="ghost">–</span>';

/** The title block every list page opens with. */
export function pageHead({ crumbs = [], title, sub, actions = '' }) {
  const trail = crumbs
    .map(([label, href]) => (href ? `<a href="${escapeHtml(href)}">${escapeHtml(label)}</a><span>/</span>` : `<span>${escapeHtml(label)}</span>`))
    .join('');
  return `${trail ? `<nav class="crumbs" aria-label="Breadcrumb">${trail}</nav>` : ''}
  <div class="page-head">
    <div><h1 class="page-title">${title}</h1>${sub ? `<p class="page-sub">${sub}</p>` : ''}</div>
    ${actions ? `<div class="page-actions">${actions}</div>` : ''}
  </div>`;
}

/** A row of summary cards. Each is [label, value, note, tone, href]. */
export function statCards(cards) {
  return `<section class="stats" style="--cols:${cards.length}">${cards
    .map(([label, value, note, tone, href]) => {
      const tag = href ? 'a' : 'div';
      return `<${tag} class="stat"${href ? ` href="${escapeHtml(href)}"` : ''}>
        <div class="stat-label">${escapeHtml(label)}</div>
        <div class="stat-value${tone ? ` v-${tone}` : ''}">${escapeHtml(String(value))}</div>
        <div class="stat-note">${escapeHtml(note ?? '') || '&nbsp;'}</div>
      </${tag}>`;
    })
    .join('')}</section>`;
}

/** A small "copy this request" button. */
export const copyButton = (label, text, toast = 'Copied') =>
  `<button type="button" class="btn2" data-copy="${escapeHtml(text)}" data-copy-toast="${escapeHtml(toast)}">${ICON_COPY} ${escapeHtml(label)}</button>`;

/** Horizontal bars for a side card. Each entry is [label, count, href, colour]. */
export function barCard(title, entries) {
  if (!entries.length) return '';
  const max = Math.max(1, ...entries.map(([, n]) => n));
  return `<div class="card card-pad"><div class="lbl">${escapeHtml(title)}</div><div style="margin-top:10px">${entries
    .map(
      ([label, n, href, color]) =>
        `<div class="bar">${href ? `<a href="${escapeHtml(href)}">${escapeHtml(label)}</a>` : `<span>${escapeHtml(label)}</span>`}<span class="track"><i style="width:${Math.round((n / max) * 100)}%${color ? `;background:${color}` : ''}"></i></span><span class="mono">${fmt(n)}</span></div>`,
    )
    .join('')}</div></div>`;
}

/**
 * Client-side table tools for a server-rendered list: tabs or a segmented
 * control that re-sort or filter rows by their data attributes, a text
 * filter, "show more", and CSV export of what is visible. Rendered once per
 * page; every page that uses it marks its table with data-list.
 */
export const LIST_SCRIPT = `<script>
(function () {
  var table = document.querySelector('[data-list]');
  if (!table) return;
  var body = table.tBodies[0];
  var rows = Array.prototype.slice.call(body.querySelectorAll('tr[data-id]'));
  var groups = Array.prototype.slice.call(body.querySelectorAll('tr.group-row'));
  var step = Number(table.dataset.step || 50);
  var shown = step;
  var mode = { sort: table.dataset.sort || '', filter: '', text: '' };
  var more = document.querySelector('[data-list-more]');
  var count = document.querySelector('[data-list-count]');
  var num = function (r, k) { var v = Number(r.dataset[k]); return isFinite(v) ? v : -Infinity; };
  var sorters = {
    due: function (a, b) { return num(a, 'order') - num(b, 'order'); },
    added: function (a, b) { return num(b, 'added') - num(a, 'added'); },
    score: function (a, b) { return num(b, 'score') - num(a, 'score'); },
    published: function (a, b) { return num(b, 'published') - num(a, 'published'); },
    exploit: function (a, b) { return num(b, 'exploit') - num(a, 'exploit') || num(b, 'score') - num(a, 'score'); },
    epss: function (a, b) { return num(b, 'epss') - num(a, 'epss'); },
    count: function (a, b) { return num(b, 'count') - num(a, 'count'); },
    name: function (a, b) { return a.dataset.text.localeCompare(b.dataset.text); },
    priority: function (a, b) { return num(a, 'order') - num(b, 'order'); }
  };
  function render() {
    var list = rows.filter(function (r) {
      if (mode.filter && r.dataset[mode.filter] !== '1') return false;
      if (mode.text && r.dataset.text.indexOf(mode.text) === -1) return false;
      return true;
    });
    if (sorters[mode.sort]) list.sort(sorters[mode.sort]);
    var grouped = mode.sort === (table.dataset.groupSort || 'due') && groups.length && !mode.text && !mode.filter;
    rows.forEach(function (r) { r.hidden = true; });
    groups.forEach(function (g) { g.hidden = !grouped; });
    var frag = document.createDocumentFragment();
    list.forEach(function (r, i) {
      if (grouped) {
        var g = body.querySelector('tr.group-row[data-group="' + r.dataset.group + '"]');
        if (g && g.dataset.placed !== '1') { g.dataset.placed = '1'; frag.appendChild(g); }
      }
      r.hidden = i >= shown;
      frag.appendChild(r);
    });
    groups.forEach(function (g) { delete g.dataset.placed; if (!grouped) frag.appendChild(g); });
    body.appendChild(frag);
    if (count) count.textContent = 'Showing ' + Math.min(shown, list.length).toLocaleString('en-US') + ' of ' + list.length.toLocaleString('en-US');
    if (more) more.hidden = list.length <= shown;
    var empty = document.querySelector('[data-list-empty]');
    if (empty) empty.hidden = list.length > 0;
  }
  document.querySelectorAll('[data-list-sort], [data-list-filter]').forEach(function (b) {
    b.addEventListener('click', function (e) {
      e.preventDefault();
      var group = b.closest('.tabs, .seg');
      if (group) group.querySelectorAll('a, button').forEach(function (x) { x.classList.remove('on'); x.removeAttribute('aria-pressed'); });
      b.classList.add('on');
      if (b.closest('.seg')) b.setAttribute('aria-pressed', 'true');
      mode.sort = b.dataset.listSort || table.dataset.sort || '';
      mode.filter = b.dataset.listFilter || '';
      shown = step;
      render();
    });
  });
  var input = document.querySelector('[data-list-text]');
  if (input) input.addEventListener('input', function () { mode.text = input.value.trim().toLowerCase(); shown = step; render(); });
  if (more) more.addEventListener('click', function () { shown += step; render(); });
  var exp = document.querySelector('[data-list-export]');
  if (exp) exp.addEventListener('click', function () {
    var cell = function (v) { return '"' + String(v == null ? '' : v).replace(/"/g, '""') + '"'; };
    var lines = ['id,score,title,deadline,epss,url'];
    rows.filter(function (r) { return !r.hidden; }).forEach(function (r) {
      lines.push([r.dataset.id, r.dataset.score, r.dataset.title, r.dataset.due || '', r.dataset.epss || '', location.origin + '/cve/' + encodeURIComponent(r.dataset.id)].map(cell).join(','));
    });
    var a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([lines.join('\\n')], { type: 'text/csv' }));
    a.download = (exp.dataset.listExport || 'cvefeed') + '-' + new Date().toISOString().slice(0, 10) + '.csv';
    document.body.appendChild(a); a.click(); a.remove();
  });
  render();
})();
</script>`;

const EXPLOIT_RANK = { observed: 5, weaponized: 4, 'public-exploit': 3, 'proof-of-concept': 2, none: 1 };

/** The data attributes LIST_SCRIPT sorts and filters on. */
export function rowData(item, extra = {}) {
  const t = (v) => {
    const n = Date.parse(v ?? '');
    return Number.isFinite(n) ? n : '';
  };
  const attrs = {
    id: idOf(item),
    title: item.title ?? '',
    score: item.score ?? '',
    epss: Number.isFinite(item.epss) ? item.epss : '',
    published: t(item.published),
    added: t(item.kev?.dateAdded),
    due: item.kev?.dueDate ?? '',
    exploit: item.exploited ? 6 : EXPLOIT_RANK[item.exploitation?.maturity] ?? 0,
    hascode: item.exploitation?.weaponized || item.exploitation?.publicExploit || item.exploitation?.publicPoc ? 1 : 0,
    ransomware: item.kev?.ransomware ? 1 : 0,
    inwild: item.exploited ? 1 : 0,
    critical: item.severity === 'critical' ? 1 : 0,
    ai: item.stack?.categories?.length ? 1 : 0,
    text: [idOf(item), item.title, item.vendor, item.product, ...(item.vendors ?? []), ...(item.stack?.subjects ?? [])]
      .filter(Boolean).join(' ').toLowerCase(),
    ...extra,
  };
  return Object.entries(attrs)
    .map(([k, v]) => `data-${k}="${escapeHtml(v)}"`)
    .join(' ');
}
