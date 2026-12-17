/**
 * Scans: the overview (/scans) and one scan (/scans/:id).
 *
 * Both read the signed-in account's history through /account/api/scans. The
 * history is small by design (the newest few hundred summaries), so the
 * overview loads all of it once and filters, groups and charts in the page:
 * every filter is instant, and the URL keeps the view so it can be bookmarked.
 *
 * Text from scans (file paths, key names, advisory prose) is user- or
 * third-party-written: it only ever reaches the page through textContent.
 */

const { el, renderResult, MATURITY_LABEL } = await import(`./depResult.js${new URL(import.meta.url).search}`);

const root = document.querySelector('.scans-page');
const session = window.CvefeedSession ?? null;
const token = () => session?.getToken() ?? null;

const SOURCE_LABEL = { web: 'Web', cli: 'CLI', action: 'GitHub Action', api: 'API' };
const RISK_LABEL = { exploitable: 'Exploitable', vulnerable: 'Vulnerable', clean: 'Clean', incomplete: 'Incomplete' };
const RISK_DOT = { exploitable: 'crit', vulnerable: 'high', clean: 'low', incomplete: 'med' };
const RISK_COLOR = { exploitable: 'var(--crit)', vulnerable: 'var(--high)', clean: 'var(--low)', incomplete: 'var(--med)' };
const DAY = 86_400_000;
const PAGE_SIZE = 25;
const SVG = 'http://www.w3.org/2000/svg';

/* ---------- small helpers ---------- */

const $ = (id) => document.getElementById(id);
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function api(path, init = {}) {
  return fetch(`/account/api${path}`, {
    ...init,
    headers: { Authorization: `Bearer ${token()}`, ...(init.body ? { 'Content-Type': 'application/json' } : {}), ...(init.headers ?? {}) },
  })
    .then(async (r) => ({ ok: r.ok, status: r.status, payload: await r.json().catch(() => ({})) }))
    .catch((error) => ({ ok: false, status: 0, payload: { error: `The request failed: ${error.message}` } }));
}

function ago(iso) {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return '';
  const s = Math.round((Date.now() - t) / 1000);
  if (s < 60) return 'Just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  if (s < 86400 * 7) return `${Math.round(s / 86400)} d ago`;
  return new Date(t).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}
const fullDate = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });

const projectOf = (scan) => scan.label || scan.manifest_format || 'Pasted manifest';

/** A file path as a link that wraps at its slashes, never mid-name. */
function fileLink(name, href) {
  const a = Object.assign(el('a', 'scans-file'), { href });
  name.split('/').forEach((part, i, all) => {
    a.append(document.createTextNode(i < all.length - 1 ? `${part}/` : part));
    if (i < all.length - 1) a.append(document.createElement('wbr'));
  });
  return a;
}

/** The worst thing a scan found. An incomplete scan is never "clean". */
function riskOf(scan) {
  if (scan.osv_ok === false) return 'incomplete';
  if (scan.with_exploit > 0) return 'exploitable';
  if (scan.vulnerable > 0) return 'vulnerable';
  return 'clean';
}
const riskScore = (scan) => (scan.with_exploit ?? 0) * 10_000 + (scan.vulnerable ?? 0) * 10 + (scan.osv_ok === false ? 5 : 0);

function notice(text, kind = 'info') {
  const box = $('scans-notices');
  if (!box) return;
  const n = el('div', 'notice', text);
  n.dataset.kind = kind;
  box.replaceChildren(n);
}

/** Findings as risk pills: the language the rest of the product speaks. */
function findingPills(scan) {
  const wrap = el('span', 'pills scans-pills');
  if (scan.osv_ok === false) wrap.append(el('span', 'pill sm pill-med', 'Incomplete'));
  if (scan.with_exploit) wrap.append(el('span', 'pill sm pill-crit', `${scan.with_exploit} exploitable`));
  const plain = (scan.vulnerable ?? 0) - (scan.with_exploit ?? 0);
  if (plain > 0) wrap.append(el('span', 'pill sm pill-high', `${plain} vulnerable`));
  if (!scan.vulnerable && scan.osv_ok !== false) wrap.append(el('span', 'pill sm pill-low', 'Clean'));
  return wrap;
}

function sourceBadge(scan) {
  const wrap = el('span', 'scans-source');
  wrap.append(el('span', `dep-src is-${scan.source}`, SOURCE_LABEL[scan.source] ?? scan.source));
  if (scan.key_label) wrap.append(el('span', 'dep-src-key', scan.key_label));
  return wrap;
}

/** "+2 / −1" against the previous scan of the same project. */
function changeCell(scan, prev) {
  const cell = el('span', 'scans-change');
  if (!prev) {
    cell.append(el('span', 'faint', 'First scan'));
    return cell;
  }
  const dv = (scan.vulnerable ?? 0) - (prev.vulnerable ?? 0);
  const dx = (scan.with_exploit ?? 0) - (prev.with_exploit ?? 0);
  if (!dv && !dx) {
    cell.append(el('span', 'faint', 'No change'));
    return cell;
  }
  const part = (d, what) => {
    if (!d) return;
    const s = el('span', d > 0 ? 'is-worse' : 'is-better', `${d > 0 ? '+' : '−'}${Math.abs(d)} ${what}`);
    cell.append(s);
  };
  part(dx, 'exploitable');
  part(dv, 'vulnerable');
  return cell;
}

/** A tiny line of a project's vulnerable count over its runs, oldest first. */
function sparkline(points, { width = 96, height = 24, current = -1 } = {}) {
  const svg = document.createElementNS(SVG, 'svg');
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
  svg.setAttribute('width', width);
  svg.setAttribute('height', height);
  svg.setAttribute('class', 'spark');
  svg.setAttribute('aria-hidden', 'true');
  if (!points.length) return svg;
  const max = Math.max(1, ...points.map((p) => p.value));
  const step = points.length > 1 ? (width - 6) / (points.length - 1) : 0;
  const xy = points.map((p, i) => [3 + i * step, height - 3 - (p.value / max) * (height - 6)]);
  const line = document.createElementNS(SVG, 'polyline');
  line.setAttribute('points', xy.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' '));
  line.setAttribute('fill', 'none');
  line.setAttribute('stroke', 'var(--faint)');
  line.setAttribute('stroke-opacity', '.55');
  line.setAttribute('stroke-linejoin', 'round');
  line.setAttribute('stroke-width', '1.5');
  svg.append(line);
  points.forEach((p, i) => {
    const last = current < 0 ? i === points.length - 1 : i === current;
    // The run in question is the dot; the rest is the line. Every run where
    // something was exploitable keeps a small red mark, the one that matters.
    if (!last && p.risk !== 'exploitable') return;
    const dot = document.createElementNS(SVG, 'circle');
    dot.setAttribute('cx', xy[i][0].toFixed(1));
    dot.setAttribute('cy', xy[i][1].toFixed(1));
    dot.setAttribute('r', last ? '3' : '1.8');
    dot.setAttribute('fill', RISK_COLOR[p.risk]);
    svg.append(dot);
  });
  return svg;
}

function download(name, type, text) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = Object.assign(document.createElement('a'), { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** CSV that a spreadsheet will not execute: file names are user-written. */
function csvCell(value) {
  let text = Array.isArray(value) ? value.join(' ') : String(value ?? '');
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function exportScans(scans, format) {
  const stamp = new Date().toISOString().slice(0, 10);
  const rows = scans.map((s) => ({
    id: s.id,
    created_at: s.created_at,
    project: projectOf(s),
    source: s.source,
    api_key: s.key_label ?? '',
    format: s.manifest_format ?? '',
    ecosystems: s.ecosystems ?? [],
    packages_checked: s.checked ?? 0,
    vulnerable: s.vulnerable ?? 0,
    advisories: s.advisories ?? 0,
    with_exploit: s.with_exploit ?? 0,
    complete: s.osv_ok !== false,
    truncated: Boolean(s.truncated),
    url: `${location.origin}/scans/${s.id}`,
  }));
  if (format === 'json') {
    download(`cvefeed-scans-${stamp}.json`, 'application/json', JSON.stringify(rows, null, 2));
    return;
  }
  const head = Object.keys(rows[0] ?? { id: '' });
  const body = rows.map((r) => head.map((k) => csvCell(r[k])).join(','));
  download(`cvefeed-scans-${stamp}.csv`, 'text/csv', [head.join(','), ...body].join('\r\n'));
}

/** A button that asks once more before it acts. */
function twoPress(button, { confirmText, action, resetText = button.textContent }) {
  let timer = null;
  button.addEventListener('click', async () => {
    if (!button.classList.contains('is-armed')) {
      button.classList.add('is-armed');
      button.textContent = typeof confirmText === 'function' ? confirmText() : confirmText;
      timer = setTimeout(() => {
        button.classList.remove('is-armed');
        button.textContent = resetText;
      }, 4000);
      return;
    }
    clearTimeout(timer);
    button.classList.remove('is-armed');
    button.disabled = true;
    try {
      await action();
    } finally {
      button.disabled = false;
      button.textContent = resetText;
    }
  });
}

/** Every summary the account has, newest first. */
async function loadAllScans() {
  const all = [];
  let before = null;
  for (let page = 0; page < 20; page++) {
    const q = new URLSearchParams({ limit: '100' });
    if (before) q.set('before', before);
    const r = await api(`/scans?${q}`);
    if (!r.ok) return r;
    all.push(...(r.payload.scans ?? []));
    before = r.payload.next ?? null;
    if (!before) break;
  }
  return { ok: true, scans: all };
}

/** Index scans by project, oldest first within each, and link each to the one before it. */
function indexProjects(scans) {
  const byProject = new Map();
  for (const scan of [...scans].sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at))) {
    const key = projectOf(scan);
    if (!byProject.has(key)) byProject.set(key, []);
    const runs = byProject.get(key);
    scan._prev = runs[runs.length - 1] ?? null;
    runs.push(scan);
  }
  return byProject;
}

function failed(r) {
  $('scans-loading').hidden = true;
  if (r.status === 401) {
    session?.signOut();
    showGate();
    return;
  }
  notice(
    r.payload?.code === 'history_unavailable'
      ? 'Scan history is not available on this server yet.'
      : r.payload?.error || 'Your scans could not be loaded. Try again in a moment.',
    'error',
  );
}

function showGate() {
  $('scans-loading').hidden = true;
  $('scans-gate').hidden = false;
  $('scans-signin')?.addEventListener('click', () => session?.signIn(location.pathname + location.search));
}

/* =====================================================================
 * The overview
 * ===================================================================== */

async function overview() {
  const loaded = await loadAllScans();
  if (!loaded.ok) return failed(loaded);
  $('scans-loading').hidden = true;

  let scans = loaded.scans;
  if (new URLSearchParams(location.search).get('deleted')) notice('The scan was deleted.', 'info');

  if (!scans.length) {
    $('scans-empty').hidden = false;
    return;
  }
  $('scans-app').hidden = false;
  $('scans-export').hidden = false;

  let projects = indexProjects(scans);

  /* ---------- state, kept in the URL ---------- */

  const params = new URLSearchParams(location.search);
  const set = (name) => new Set((params.get(name) ?? '').split(',').filter(Boolean));
  const state = {
    view: params.get('view') === 'scans' || params.get('project') ? 'scans' : 'projects',
    q: params.get('q') ?? '',
    range: ['1', '7', '30'].includes(params.get('range')) ? params.get('range') : 'all',
    findings: set('find'),
    source: set('source'),
    key: set('key'),
    eco: set('eco'),
    project: params.get('project') ?? '',
    sort: params.get('sort') ?? 'created_at',
    dir: params.get('dir') === 'asc' ? 'asc' : 'desc',
    page: Math.max(Number.parseInt(params.get('page'), 10) || 1, 1),
  };
  const selected = new Set();

  function writeUrl() {
    const q = new URLSearchParams();
    if (state.view === 'scans') q.set('view', 'scans');
    if (state.q) q.set('q', state.q);
    if (state.range !== 'all') q.set('range', state.range);
    for (const name of ['findings', 'source', 'key', 'eco']) {
      if (state[name].size) q.set(name === 'findings' ? 'find' : name, [...state[name]].join(','));
    }
    if (state.project) q.set('project', state.project);
    if (state.sort !== 'created_at' || state.dir !== 'desc') {
      q.set('sort', state.sort);
      q.set('dir', state.dir);
    }
    if (state.page > 1) q.set('page', String(state.page));
    const text = q.toString();
    history.replaceState(null, '', `${location.pathname}${text ? `?${text}` : ''}`);
  }

  /* ---------- KPIs ---------- */

  function kpis() {
    const latest = [...projects.values()].map((runs) => runs[runs.length - 1]);
    const exposed = latest.filter((s) => s.vulnerable > 0).length;
    const exploitable = latest.reduce((n, s) => n + (s.with_exploit ?? 0), 0);
    const vulnerable = latest.reduce((n, s) => n + (s.vulnerable ?? 0), 0);
    const now = Date.now();
    const month = scans.filter((s) => now - Date.parse(s.created_at) < 30 * DAY).length;
    const week = scans.filter((s) => now - Date.parse(s.created_at) < 7 * DAY).length;
    const last = scans[0];

    const card = (label, value, note, tone, onClick) => {
      const box = el(onClick ? 'button' : 'div', 'stat');
      if (onClick) {
        box.type = 'button';
        box.addEventListener('click', onClick);
      }
      box.append(el('div', 'stat-label', label), el('div', `stat-value${tone ? ` v-${tone}` : ''}`, String(value)), el('div', 'stat-note', note));
      return box;
    };
    const filterTo = (finding) => () => {
      Object.assign(state, { view: 'scans', findings: new Set([finding]), page: 1 });
      render();
      $('view-scans').scrollIntoView({ block: 'start', behavior: 'smooth' });
    };

    $('scans-kpis').replaceChildren(
      card('Exploitable now', exploitable, 'packages with known exploit code, latest scans', exploitable ? 'crit' : 'low', exploitable ? filterTo('exploitable') : null),
      card('Vulnerable now', vulnerable, 'packages with advisories, latest scans', vulnerable ? 'high' : 'low', vulnerable ? filterTo('vulnerable') : null),
      card('Exposed projects', `${exposed}/${projects.size}`, exposed ? `${plural(exposed, 'lockfile')} with findings` : 'every lockfile is clean', exposed ? 'high' : 'low'),
      card('Scans · 30 days', month, `${week} in the last 7 days`),
      card('Last scan', ago(last.created_at), `${SOURCE_LABEL[last.source] ?? last.source} · ${projectOf(last)}`),
    );
  }

  /* ---------- activity chart ---------- */

  function chart() {
    const days = 30;
    const start = new Date();
    start.setHours(0, 0, 0, 0);
    const first = start.getTime() - (days - 1) * DAY;
    const buckets = Array.from({ length: days }, (_, i) => ({ t: first + i * DAY, exploitable: 0, vulnerable: 0, clean: 0, incomplete: 0, total: 0 }));
    for (const s of scans) {
      const t = Date.parse(s.created_at);
      const i = Math.floor((t - first) / DAY);
      if (i < 0 || i >= days) continue;
      buckets[i][riskOf(s)] += 1;
      buckets[i].total += 1;
    }
    const max = Math.max(1, ...buckets.map((b) => b.total));
    const W = 900;
    const H = 150;
    const padL = 28;
    const padB = 22;
    const plotH = H - padB - 8;
    const slot = (W - padL) / days;
    const bw = Math.max(4, slot * 0.62);

    const svg = document.createElementNS(SVG, 'svg');
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svg.setAttribute('class', 'scans-chart-svg');
    svg.setAttribute('role', 'img');
    const total = buckets.reduce((n, b) => n + b.total, 0);
    svg.setAttribute('aria-label', `${plural(total, 'scan')} in the last 30 days`);

    const ticks = max <= 4 ? Array.from({ length: max + 1 }, (_, i) => i) : [0, Math.round(max / 2), max];
    for (const v of ticks) {
      const y = 8 + plotH - (v / max) * plotH;
      const line = document.createElementNS(SVG, 'line');
      Object.entries({ x1: padL, x2: W, y1: y, y2: y, stroke: 'var(--line)', 'stroke-width': 1 }).forEach(([k, val]) => line.setAttribute(k, val));
      const label = document.createElementNS(SVG, 'text');
      Object.entries({ x: padL - 8, y: y + 4, 'text-anchor': 'end', class: 'scans-axis' }).forEach(([k, val]) => label.setAttribute(k, val));
      label.textContent = String(v);
      svg.append(line, label);
    }

    buckets.forEach((b, i) => {
      const x = padL + i * slot + (slot - bw) / 2;
      const g = document.createElementNS(SVG, 'g');
      g.setAttribute('class', 'scans-bar');
      const title = document.createElementNS(SVG, 'title');
      const date = new Date(b.t).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
      const parts = ['exploitable', 'vulnerable', 'incomplete', 'clean'].filter((k) => b[k]).map((k) => `${b[k]} ${RISK_LABEL[k].toLowerCase()}`);
      title.textContent = `${date}: ${plural(b.total, 'scan')}${parts.length ? ` (${parts.join(', ')})` : ''}`;
      g.append(title);
      // A full-height hit area, so an empty day still answers a hover.
      const hit = document.createElementNS(SVG, 'rect');
      Object.entries({ x: padL + i * slot, y: 8, width: slot, height: plotH, fill: 'transparent' }).forEach(([k, val]) => hit.setAttribute(k, val));
      g.append(hit);
      let y = 8 + plotH;
      for (const k of ['clean', 'incomplete', 'vulnerable', 'exploitable']) {
        if (!b[k]) continue;
        const h = (b[k] / max) * plotH;
        y -= h;
        const r = document.createElementNS(SVG, 'rect');
        Object.entries({ x, y, width: bw, height: Math.max(h - 1, 1), rx: 2, fill: RISK_COLOR[k] }).forEach(([key, val]) => r.setAttribute(key, val));
        g.append(r);
      }
      if (i % 5 === 4 || i === days - 1) {
        const label = document.createElementNS(SVG, 'text');
        Object.entries({ x: x + bw / 2, y: H - 6, 'text-anchor': 'middle', class: 'scans-axis' }).forEach(([k, val]) => label.setAttribute(k, val));
        label.textContent = i === days - 1 ? 'Today' : date;
        g.append(label);
      }
      svg.append(g);
    });
    $('scans-chart').replaceChildren(svg);
  }

  /* ---------- projects ---------- */

  function projectRows() {
    const rows = [...projects.entries()].map(([name, runs]) => ({ name, runs, latest: runs[runs.length - 1] }));
    rows.sort((a, b) => riskScore(b.latest) - riskScore(a.latest) || Date.parse(b.latest.created_at) - Date.parse(a.latest.created_at));
    $('n-projects').textContent = String(rows.length);

    $('project-rows').replaceChildren(
      ...rows.map(({ name, runs, latest }) => {
        const tr = el('tr', 'scans-row');
        tr.tabIndex = 0;
        const open = () => location.assign(`/scans/${latest.id}`);
        tr.addEventListener('click', (event) => {
          if (!event.target.closest('button, a')) open();
        });
        tr.addEventListener('keydown', (event) => {
          if (event.key === 'Enter' && event.target === tr) open();
        });

        const proj = el('td', 'scans-project');
        proj.append(fileLink(name, `/scans/${latest.id}`));
        if (latest.ecosystems?.length) proj.append(el('div', 'cell-note', latest.ecosystems.join(', ')));

        const found = el('td');
        found.append(findingPills(latest));

        const trend = el('td', 'scans-trend');
        trend.append(sparkline(runs.slice(-16).map((s) => ({ value: s.vulnerable ?? 0, risk: riskOf(s) }))));

        const change = el('td', 'c-change');
        change.append(changeCell(latest, latest._prev));

        const count = el('td', 'r c-count');
        const runsButton = el('button', 'link-btn', String(runs.length));
        runsButton.type = 'button';
        runsButton.title = `Every scan of ${name}`;
        runsButton.addEventListener('click', () => {
          Object.assign(state, { view: 'scans', project: name, page: 1 });
          render();
        });
        count.append(runsButton);

        const last = el('td', 'scans-when');
        const when = el('div', null, ago(latest.created_at));
        when.title = fullDate(latest.created_at);
        last.append(when, sourceBadge(latest));

        tr.append(proj, found, trend, change, count, last);
        return tr;
      }),
    );
  }

  /* ---------- all scans: filters ---------- */

  const inRange = (s) => state.range === 'all' || Date.now() - Date.parse(s.created_at) < Number(state.range) * DAY;

  function matches(s, skip) {
    if (!inRange(s)) return false;
    if (state.project && projectOf(s) !== state.project) return false;
    if (state.q) {
      const hay = `${projectOf(s)} ${s.key_label ?? ''} ${s.manifest_format ?? ''} ${(s.ecosystems ?? []).join(' ')}`.toLowerCase();
      if (!hay.includes(state.q.toLowerCase())) return false;
    }
    if (skip !== 'findings' && state.findings.size && !state.findings.has(riskOf(s))) return false;
    if (skip !== 'source' && state.source.size && !state.source.has(s.source)) return false;
    if (skip !== 'key' && state.key.size && !state.key.has(s.key_label ?? '(none)')) return false;
    if (skip !== 'eco' && state.eco.size && !(s.ecosystems ?? []).some((e) => state.eco.has(e))) return false;
    return true;
  }

  /** One facet: a checkbox per value, counted against every other filter. */
  function facet(name, values, labelFor, dotFor) {
    const box = $(`f-${name === 'findings' ? 'findings' : name}`);
    const counts = new Map(values.map((v) => [v, 0]));
    for (const s of scans) {
      if (!matches(s, name)) continue;
      const vs = name === 'findings' ? [riskOf(s)] : name === 'source' ? [s.source] : name === 'key' ? [s.key_label ?? '(none)'] : s.ecosystems ?? [];
      for (const v of vs) if (counts.has(v)) counts.set(v, counts.get(v) + 1);
    }
    box.replaceChildren(
      ...values.map((v) => {
        const label = el('label', 'chk');
        const input = Object.assign(document.createElement('input'), { type: 'checkbox', checked: state[name].has(v) });
        input.addEventListener('change', () => {
          if (input.checked) state[name].add(v);
          else state[name].delete(v);
          state.page = 1;
          render();
        });
        const left = el('span');
        left.append(input);
        if (dotFor) left.append(el('span', `dot dot-${dotFor(v)}`));
        left.append(document.createTextNode(labelFor(v)));
        label.append(left, el('span', null, String(counts.get(v))));
        label.dataset.empty = String(counts.get(v) === 0 && !state[name].has(v));
        return label;
      }),
    );
    box.closest('.filter-group').hidden = values.length === 0 || (name === 'key' && values.length === 1 && values[0] === '(none)');
  }

  function facets() {
    facet('findings', ['exploitable', 'vulnerable', 'clean', 'incomplete'], (v) => RISK_LABEL[v], (v) => RISK_DOT[v]);
    facet('source', ['web', 'cli', 'action', 'api'].filter((v) => scans.some((s) => s.source === v)), (v) => SOURCE_LABEL[v]);
    const keys = [...new Set(scans.map((s) => s.key_label ?? '(none)'))].sort((a, b) => (a === '(none)') - (b === '(none)') || a.localeCompare(b));
    facet('key', keys, (v) => (v === '(none)' ? 'Signed-in browser' : v));
    facet('eco', [...new Set(scans.flatMap((s) => s.ecosystems ?? []))].sort(), (v) => v);
    for (const b of $('f-range').querySelectorAll('button')) b.setAttribute('aria-pressed', String(b.dataset.range === state.range));
    const on = state.findings.size + state.source.size + state.key.size + state.eco.size + (state.range !== 'all') + Boolean(state.q) + Boolean(state.project);
    $('filters-count').textContent = on ? ` · ${on} on` : '';
    if ($('f-q').value !== state.q) $('f-q').value = state.q;
  }

  function sorted(list) {
    const dir = state.dir === 'asc' ? 1 : -1;
    const value = {
      created_at: (s) => Date.parse(s.created_at),
      checked: (s) => s.checked ?? 0,
      risk: riskScore,
    }[state.sort] ?? ((s) => Date.parse(s.created_at));
    return [...list].sort((a, b) => (value(a) - value(b)) * dir || Date.parse(b.created_at) - Date.parse(a.created_at));
  }

  function showing(total, from, to) {
    const bar = $('scans-showing');
    bar.replaceChildren(el('span', null, total ? `Showing ${from}–${to} of ${plural(total, 'scan')}` : 'No scans'));
    const chip = (label, clear) => {
      const c = el('span', 'chip');
      c.append(el('span', null, label));
      const x = el('button', null, '×');
      x.type = 'button';
      x.setAttribute('aria-label', `Remove filter ${label}`);
      x.addEventListener('click', () => {
        clear();
        state.page = 1;
        render();
      });
      c.append(x);
      bar.append(c);
    };
    if (state.project) chip(`Project: ${state.project}`, () => (state.project = ''));
    if (state.q) chip(`“${state.q}”`, () => (state.q = ''));
    if (state.range !== 'all') chip(`Last ${state.range === '1' ? '24 hours' : `${state.range} days`}`, () => (state.range = 'all'));
    for (const v of state.findings) chip(RISK_LABEL[v], () => state.findings.delete(v));
    for (const v of state.source) chip(SOURCE_LABEL[v], () => state.source.delete(v));
    for (const v of state.key) chip(`Key: ${v === '(none)' ? 'browser' : v}`, () => state.key.delete(v));
    for (const v of state.eco) chip(v, () => state.eco.delete(v));
  }

  function scanRows() {
    const filtered = sorted(scans.filter((s) => matches(s)));
    const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    state.page = Math.min(state.page, pages);
    const start = (state.page - 1) * PAGE_SIZE;
    const page = filtered.slice(start, start + PAGE_SIZE);
    $('n-scans').textContent = String(scans.length);
    showing(filtered.length, filtered.length ? start + 1 : 0, start + page.length);
    $('scans-none').hidden = filtered.length > 0;
    $('scan-rows').closest('.tablewrap').hidden = filtered.length === 0;

    $('scan-rows').replaceChildren(
      ...page.map((s) => {
        const tr = el('tr', 'scans-row');
        tr.tabIndex = 0;
        tr.classList.toggle('is-selected', selected.has(s.id));
        const open = () => location.assign(`/scans/${s.id}`);
        tr.addEventListener('click', (event) => {
          if (!event.target.closest('input, button, a, label')) open();
        });
        tr.addEventListener('keydown', (event) => {
          if (event.key === 'Enter' && event.target === tr) open();
        });

        const check = el('td', 'c-check');
        const box = Object.assign(document.createElement('input'), { type: 'checkbox', checked: selected.has(s.id) });
        box.setAttribute('aria-label', `Select the scan of ${projectOf(s)} from ${ago(s.created_at)}`);
        box.addEventListener('change', () => {
          if (box.checked) selected.add(s.id);
          else selected.delete(s.id);
          tr.classList.toggle('is-selected', box.checked);
          bulkBar();
        });
        check.append(box);

        const when = el('td', 'scans-when', ago(s.created_at));
        when.title = fullDate(s.created_at);
        const proj = el('td', 'scans-project');
        proj.append(fileLink(projectOf(s), `/scans/${s.id}`));
        if (s.ecosystems?.length) proj.append(el('div', 'cell-note', s.ecosystems.join(', ')));
        const src = el('td', 'c-src');
        src.append(sourceBadge(s));
        const found = el('td');
        found.append(findingPills(s));
        const change = el('td', 'c-change');
        change.append(changeCell(s, s._prev));

        tr.append(check, when, proj, src, el('td', 'r mono c-pkgs', String(s.checked ?? 0)), found, change);
        return tr;
      }),
    );

    const all = $('sel-all');
    all.checked = page.length > 0 && page.every((s) => selected.has(s.id));
    all.indeterminate = !all.checked && page.some((s) => selected.has(s.id));
    all.onchange = () => {
      for (const s of page) {
        if (all.checked) selected.add(s.id);
        else selected.delete(s.id);
      }
      scanRows();
      bulkBar();
    };

    for (const b of document.querySelectorAll('.sort')) {
      const on = b.dataset.sort === state.sort;
      b.closest('th').setAttribute('aria-sort', on ? (state.dir === 'asc' ? 'ascending' : 'descending') : 'none');
      b.dataset.dir = on ? state.dir : '';
    }

    const pager = $('scans-pager');
    pager.replaceChildren();
    if (pages > 1) {
      const prev = el('button', 'btn2 sm', '← Newer');
      const next = el('button', 'btn2 sm', 'Older →');
      prev.disabled = state.page <= 1;
      next.disabled = state.page >= pages;
      prev.onclick = () => {
        state.page -= 1;
        render();
      };
      next.onclick = () => {
        state.page += 1;
        render();
      };
      const nav = el('span', 'scans-pager-nav');
      nav.append(prev, next);
      pager.append(el('span', null, `Page ${state.page} of ${pages}`), nav);
    }
    return filtered;
  }

  function bulkBar() {
    $('scans-bulk').hidden = selected.size === 0;
    $('bulk-count').textContent = `${plural(selected.size, 'scan')} selected`;
  }

  /* ---------- tabs ---------- */

  function tabs() {
    const onProjects = state.view === 'projects';
    $('tab-projects').setAttribute('aria-selected', String(onProjects));
    $('tab-scans').setAttribute('aria-selected', String(!onProjects));
    $('view-projects').hidden = !onProjects;
    $('view-scans').hidden = onProjects;
  }

  let current = [];
  function render() {
    tabs();
    projectRows();
    if (state.view === 'scans') {
      facets();
      current = scanRows();
    } else {
      $('n-scans').textContent = String(scans.length);
      current = scans;
    }
    bulkBar();
    writeUrl();
  }

  function reindex() {
    projects = indexProjects(scans);
    if (!scans.length) {
      $('scans-app').hidden = true;
      $('scans-export').hidden = true;
      $('scans-empty').hidden = false;
      history.replaceState(null, '', location.pathname);
      return false;
    }
    kpis();
    chart();
    return true;
  }

  /* ---------- wiring ---------- */

  $('tab-projects').addEventListener('click', () => {
    state.view = 'projects';
    render();
  });
  $('tab-scans').addEventListener('click', () => {
    state.view = 'scans';
    render();
  });
  for (const tab of [$('tab-projects'), $('tab-scans')]) {
    tab.addEventListener('keydown', (event) => {
      if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
      state.view = state.view === 'projects' ? 'scans' : 'projects';
      render();
      $(state.view === 'projects' ? 'tab-projects' : 'tab-scans').focus();
    });
  }

  // On a phone the filters fold into one row above the table.
  $('filters-toggle').addEventListener('click', () => {
    const open = !$('scans-filters').classList.contains('open');
    $('scans-filters').classList.toggle('open', open);
    $('filters-toggle').setAttribute('aria-expanded', String(open));
  });

  let typing = null;
  $('f-q').addEventListener('input', () => {
    clearTimeout(typing);
    typing = setTimeout(() => {
      state.q = $('f-q').value.trim();
      state.page = 1;
      render();
    }, 150);
  });
  for (const b of $('f-range').querySelectorAll('button')) {
    b.addEventListener('click', () => {
      state.range = b.dataset.range;
      state.page = 1;
      render();
    });
  }
  const reset = () => {
    Object.assign(state, { q: '', range: 'all', findings: new Set(), source: new Set(), key: new Set(), eco: new Set(), project: '', page: 1 });
    render();
  };
  $('f-reset').addEventListener('click', reset);
  $('f-reset-2').addEventListener('click', reset);

  for (const b of document.querySelectorAll('.sort')) {
    b.addEventListener('click', () => {
      if (state.sort === b.dataset.sort) state.dir = state.dir === 'asc' ? 'desc' : 'asc';
      else Object.assign(state, { sort: b.dataset.sort, dir: 'desc' });
      state.page = 1;
      render();
    });
  }

  for (const b of document.querySelectorAll('[data-export]')) {
    b.addEventListener('click', () => exportScans(state.view === 'scans' ? sorted(scans.filter((s) => matches(s))) : scans, b.dataset.export));
  }
  $('bulk-export').addEventListener('click', () => exportScans(scans.filter((s) => selected.has(s.id)), 'csv'));
  $('bulk-clear').addEventListener('click', () => {
    selected.clear();
    render();
  });

  twoPress($('bulk-delete'), {
    confirmText: () => `Delete ${plural(selected.size, 'scan')}?`,
    action: async () => {
      const ids = [...selected];
      let deleted = 0;
      for (let i = 0; i < ids.length; i += 100) {
        const r = await api('/scans/delete', { method: 'POST', body: JSON.stringify({ ids: ids.slice(i, i + 100) }) });
        if (!r.ok) {
          notice(r.payload.error || 'Those scans could not be deleted.', 'error');
          return;
        }
        deleted += r.payload.deleted ?? 0;
      }
      const gone = new Set(ids);
      scans = scans.filter((s) => !gone.has(s.id));
      selected.clear();
      notice(`Deleted ${plural(deleted, 'scan')}.`);
      if (reindex()) render();
    },
  });

  twoPress($('scans-wipe'), {
    confirmText: () => `Delete all ${plural(scans.length, 'scan')}? This cannot be undone`,
    action: async () => {
      const r = await api('/scans', { method: 'DELETE' });
      if (!r.ok) {
        notice(r.payload.error || 'Your scans could not be deleted.', 'error');
        return;
      }
      scans = [];
      selected.clear();
      reindex();
    },
  });

  kpis();
  chart();
  render();
}

/* =====================================================================
 * One scan
 * ===================================================================== */

/** Every finding in a result, keyed so two scans of one project compare. */
function findingsOf(result) {
  const map = new Map();
  for (const pkg of result?.packages ?? []) {
    for (const v of pkg.vulnerabilities ?? []) {
      map.set(`${pkg.ecosystem}:${pkg.package}|${v.id}`, { pkg, vuln: v });
    }
  }
  return map;
}

function diffCard(scan, prev, prevResult) {
  const card = $('scan-diff');
  card.hidden = false;
  card.replaceChildren();
  const head = el('div', 'scan-diff-head');
  const title = el('div');
  title.append(el('h2', 'sec-title', 'Changes since the previous scan'));
  card.append(head);
  head.append(title);

  if (!prev) {
    title.append(el('p', 'sec-sub', `This is the first scan of ${projectOf(scan)}. The next one will be compared against it.`));
    return { added: null };
  }
  const back = Object.assign(el('a', 'small', `Previous scan · ${ago(prev.created_at)} →`), { href: `/scans/${prev.id}` });
  head.append(back);

  const now = findingsOf(scan.result);
  const before = findingsOf(prevResult);
  const added = [...now.entries()].filter(([k]) => !before.has(k)).map(([, f]) => f);
  const fixed = [...before.entries()].filter(([k]) => !now.has(k)).map(([, f]) => f);
  const kept = [...now.keys()].filter((k) => before.has(k)).length;

  const caveats = [];
  if (Boolean(scan.result?.onlyExploitable) !== Boolean(prevResult?.onlyExploitable)) caveats.push('One of the two scans was filtered to exploitable findings only, so the comparison is partial.');
  if (scan.truncated || prev.truncated) caveats.push('One of the two scans was too large to keep in full, so the comparison is partial.');
  if (scan.osv_ok === false || prev.osv_ok === false) caveats.push('One of the two scans could not reach the advisory source, so a “fixed” finding may only be missing.');
  title.append(
    el(
      'p',
      'sec-sub',
      !added.length && !fixed.length
        ? `No findings appeared or went away${kept ? `; ${plural(kept, 'finding')} still open` : ''}.`
        : `${plural(added.length, 'new finding')}, ${plural(fixed.length, 'fixed finding')}, ${kept} still open.`,
    ),
  );

  const cols = el('div', 'scan-diff-cols');
  const column = (label, tone, items, render) => {
    const col = el('section', `scan-diff-col is-${tone}`);
    const h = el('h3', 'scan-diff-label');
    h.append(el('span', `dot dot-${tone === 'new' ? 'crit' : 'low'}`), document.createTextNode(`${label} `), el('span', 'mono faint', String(items.length)));
    col.append(h);
    if (!items.length) {
      col.append(el('p', 'small faint', tone === 'new' ? 'Nothing new.' : 'Nothing fixed.'));
      return col;
    }
    const ul = el('ul', 'scan-diff-list');
    for (const item of items.slice(0, 15)) ul.append(render(item));
    col.append(ul);
    if (items.length > 15) col.append(el('p', 'small faint', `and ${items.length - 15} more`));
    return col;
  };
  const line = ({ pkg, vuln }, tone) => {
    const li = el('li');
    li.append(el('code', 'scan-diff-pkg', `${pkg.package}@${pkg.version}`));
    const id = /^CVE-/.test(vuln.id) ? Object.assign(el('a', 'vid', vuln.id), { href: `/cve/${encodeURIComponent(vuln.id)}` }) : el('span', 'vid', vuln.id);
    li.append(id);
    if (tone === 'new' && (vuln.knownExploited || vuln.exploitation)) {
      li.append(el('span', 'pill sm pill-crit', vuln.knownExploited ? 'Exploited in the wild' : MATURITY_LABEL[vuln.exploitation.maturity] ?? 'Exploit'));
    } else if (vuln.severity) {
      li.append(el('span', `dep-sev is-${vuln.severity}`, vuln.severity));
    }
    return li;
  };
  cols.append(column('New', 'new', added, (f) => line(f, 'new')), column('Fixed', 'fixed', fixed, (f) => line(f, 'fixed')));
  card.append(cols);
  for (const c of caveats) card.append(el('p', 'scan-diff-caveat', c));
  return { added, fixed };
}

async function detail() {
  const app = $('scan-app');
  const id = app.dataset.scanId;
  const [one, list] = await Promise.all([api(`/scans/${encodeURIComponent(id)}`), loadAllScans()]);
  if (!one.ok) {
    if (one.status === 404) {
      $('scans-loading').hidden = true;
      $('scan-missing').hidden = false;
      $('scan-title').textContent = 'Scan not found';
      return;
    }
    return failed(one);
  }
  $('scans-loading').hidden = true;
  const scan = one.payload;
  const scans = list.ok ? list.scans : [scan];
  const projects = indexProjects(scans);
  const runs = projects.get(projectOf(scan)) ?? [scan];
  const at = runs.findIndex((s) => s.id === scan.id);
  const prev = at > 0 ? runs[at - 1] : null;
  const next = at >= 0 && at < runs.length - 1 ? runs[at + 1] : null;
  const name = projectOf(scan);

  document.title = `${name} · ${ago(scan.created_at)} | Scans | cvefeed`;
  $('scan-crumb').textContent = name;
  $('scan-title').textContent = name;
  const sub = [fullDate(scan.created_at), SOURCE_LABEL[scan.source] ?? scan.source];
  if (scan.key_label) sub.push(`key “${scan.key_label}”`);
  if (scan.ecosystems?.length) sub.push(scan.ecosystems.join(', '));
  $('scan-sub').textContent = sub.join(' · ');

  const prevResult = prev ? (await api(`/scans/${prev.id}`)).payload?.result : null;

  /* KPIs */
  const r = scan.result ?? {};
  const stat = (label, value, note, tone) => {
    const box = el('div', 'stat');
    box.append(el('div', 'stat-label', label), el('div', `stat-value${tone ? ` v-${tone}` : ''}`, String(value)), el('div', 'stat-note', note || ' '));
    return box;
  };
  const dv = prev ? (scan.vulnerable ?? 0) - (prev.vulnerable ?? 0) : null;
  $('scan-kpis').replaceChildren(
    stat('Exploitable', scan.with_exploit ?? 0, 'packages with known exploit code', scan.with_exploit ? 'crit' : 'low'),
    stat('Vulnerable', scan.vulnerable ?? 0, `${plural(scan.advisories ?? 0, 'advisory', 'advisories')}`, scan.vulnerable ? 'high' : 'low'),
    stat('Packages checked', scan.checked ?? 0, r.cleanPackages != null ? `${r.cleanPackages} with no advisories` : ''),
    stat('Since last scan', dv == null ? '—' : dv === 0 ? '±0' : `${dv > 0 ? '+' : '−'}${Math.abs(dv)}`, prev ? `vulnerable packages vs ${ago(prev.created_at)}` : 'first scan of this project', dv > 0 ? 'crit' : dv < 0 ? 'low' : ''),
    stat('Status', scan.osv_ok === false ? 'Incomplete' : scan.truncated ? 'Partial' : 'Complete', scan.osv_ok === false ? 'advisory source unreachable' : scan.truncated ? 'detail trimmed to fit' : 'every package answered', scan.osv_ok === false ? 'high' : ''),
  );

  diffCard(scan, prev, prevResult);

  const notes = $('scan-notes');
  notes.replaceChildren();
  if (r.onlyExploitable) notes.append(el('p', 'caveat info', 'This check was run with “Only what is exploitable”, so packages with no known exploit are not listed.'));
  if (scan.truncated) notes.append(el('p', 'caveat info', 'This scan was large, so only advisory ids and fixes were kept, not the full write-ups.'));

  const result = $('scan-result');
  renderResult(result, r, { summary: false });
  result.prepend(el('h2', 'sec-title scan-result-title', 'Findings'));

  /* details */
  const meta = $('scan-meta');
  const kv = (k, v) => {
    const row = el('div', 'kv');
    row.append(el('span', null, k), typeof v === 'string' ? el('span', null, v) : v);
    meta.append(row);
  };
  const idCell = el('span', 'scan-id');
  const idCode = el('code', 'mono small', scan.id.slice(0, 8));
  const copy = el('button', 'btn2 sm', 'Copy');
  copy.type = 'button';
  copy.dataset.copy = scan.id;
  copy.dataset.copyToast = 'Scan ID copied';
  idCell.append(idCode, copy);
  kv('Scan ID', idCell);
  kv('Source', sourceBadge(scan));
  kv('Format', scan.manifest_format ?? '—');
  kv('Ecosystems', (scan.ecosystems ?? []).join(', ') || '—');
  kv('Scanned', fullDate(scan.created_at));
  kv('Lockfile kept', 'No — findings only');

  /* this project */
  if (runs.length) {
    $('scan-history-card').hidden = false;
    const recent = runs.slice(-16);
    $('scan-spark').replaceChildren(sparkline(recent.map((s) => ({ value: s.vulnerable ?? 0, risk: riskOf(s) })), { width: 280, height: 44, current: recent.findIndex((s) => s.id === scan.id) }));
    const list = el('ul', 'scan-runs');
    for (const s of [...runs].reverse().slice(0, 6)) {
      const li = el('li', s.id === scan.id ? 'is-current' : '');
      const a = Object.assign(el('a', null, ago(s.created_at)), { href: `/scans/${s.id}` });
      a.title = fullDate(s.created_at);
      if (s.id === scan.id) a.setAttribute('aria-current', 'page');
      li.append(el('span', `dot dot-${RISK_DOT[riskOf(s)]}`), a, findingPills(s));
      list.append(li);
    }
    $('scan-runs').replaceChildren(list);
    $('scan-project-link').textContent = `All ${plural(runs.length, 'scan')} of this project →`;
    $('scan-project-link').href = `/scans?view=scans&project=${encodeURIComponent(name)}`;
  }

  /* actions */
  $('scan-actions').hidden = false;
  const navTo = (a, target) => {
    if (!target) return;
    a.href = `/scans/${target.id}`;
    a.removeAttribute('aria-disabled');
    a.title = fullDate(target.created_at);
  };
  navTo($('scan-older'), prev);
  navTo($('scan-newer'), next);
  $('scan-json').addEventListener('click', () => {
    const { result: res, ...summary } = scan;
    download(`cvefeed-scan-${scan.id.slice(0, 8)}.json`, 'application/json', JSON.stringify({ ...summary, project: name, result: res }, null, 2));
  });
  twoPress($('scan-delete'), {
    confirmText: 'Delete this scan?',
    action: async () => {
      const d = await api(`/scans/${scan.id}`, { method: 'DELETE' });
      if (!d.ok && d.status !== 404) {
        notice(d.payload.error || 'The scan could not be deleted.', 'error');
        return;
      }
      location.assign('/scans?deleted=1');
    },
  });

  app.hidden = false;
}

/* ---------- start ---------- */

if (root) {
  if (!session || !token()) showGate();
  else if (root.dataset.view === 'detail') detail();
  else overview();
}
