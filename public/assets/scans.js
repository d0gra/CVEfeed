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

const CI_NAME = { github: 'GitHub Actions', gitlab: 'GitLab CI', bitbucket: 'Bitbucket Pipelines', azure: 'Azure Pipelines', circleci: 'CircleCI', jenkins: 'Jenkins', buildkite: 'Buildkite', git: 'git' };

/** The repository, branch and commit a CI run checked, with a link to the run. */
function ciLine(ci) {
  const line = el('p', 'scan-ci');
  const host = ci.provider === 'gitlab' ? 'https://gitlab.com/' : ci.provider === 'bitbucket' ? 'https://bitbucket.org/' : 'https://github.com/';
  const repoLink = (path, text, cls) => {
    // Only for the hosted forges, where the path is the address.
    if (!['github', 'gitlab', 'bitbucket'].includes(ci.provider) || !ci.repo) return el('span', cls, text);
    const a = el('a', cls, text);
    a.href = host + path;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    return a;
  };
  if (ci.repo) line.append(repoLink(ci.repo, ci.repo, 'scan-ci-repo'));
  if (ci.ref) line.append(el('span', 'scan-ci-ref', ci.ref));
  if (ci.commit) {
    const path = ci.provider === 'gitlab' ? `${ci.repo}/-/commit/${ci.commit}` : ci.provider === 'bitbucket' ? `${ci.repo}/commits/${ci.commit}` : `${ci.repo}/commit/${ci.commit}`;
    line.append(repoLink(path, ci.commit.slice(0, 7), 'scan-ci-commit mono'));
  }
  line.append(el('span', 'scan-ci-via', CI_NAME[ci.provider] ?? ci.provider));
  if (ci.runUrl) {
    const a = el('a', 'scan-ci-run', 'View run ↗');
    a.href = ci.runUrl;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    line.append(a);
  }
  return line;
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
function twoPress(button, { confirmText, action, resetText = button.textContent, busyText = 'Deleting…' }) {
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
    button.classList.add('is-busy');
    button.setAttribute('aria-busy', 'true');
    button.textContent = typeof busyText === 'function' ? busyText() : busyText;
    try {
      await action();
    } finally {
      button.disabled = false;
      button.classList.remove('is-busy');
      button.removeAttribute('aria-busy');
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
    showGate('Your session has ended. Sign in again to pick up where you left off.');
    return;
  }
  notice(
    r.payload?.code === 'history_unavailable'
      ? 'Scan history is not available on this server yet.'
      : r.payload?.error || 'Your scans could not be loaded. Try again in a moment.',
    'error',
  );
}

/** Signed out, or the server refused the session: the gate shows by data-auth. */
function showGate(message) {
  const note = $('scans-gate-note');
  if (note && message) {
    note.textContent = message;
    note.hidden = false;
  }
  if (session) session.signOut();
  else document.documentElement.setAttribute('data-auth', 'out');
  $('scans-loading').hidden = true;
}
$('scans-signin')?.addEventListener('click', (event) => session?.signIn(location.pathname + location.search, event.currentTarget));

/* =====================================================================
 * The workspace: /scans
 *
 * One pass over the history works out, per project, which findings are open,
 * when each was first seen, and when each was fixed. Every view reads that:
 * the overview's numbers and chart, the findings list, the projects table and
 * the change column of the scan log.
 * ===================================================================== */

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'unrated'];
const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', unrated: 'Unrated' };
const SEV_TONE = { critical: 'crit', high: 'high', medium: 'med', low: 'low', unrated: 'quiet' };
const X_ORDER = ['wild', 'code', 'poc', 'none'];
const X_LABEL = { wild: 'Exploited in the wild', code: 'Exploit code', poc: 'Proof of concept', none: 'No known exploit' };
const X_SHORT = { wild: 'In the wild', code: 'Exploit code', poc: 'PoC', none: '' };
const X_TONE = { wild: 'crit', code: 'high', poc: 'med', none: 'none' };
const STALE_DAYS = 14;
const VIEWS = ['overview', 'findings', 'projects', 'scans'];
const VIEW_HEAD = {
  overview: ['Overview', 'What is exposed across every lockfile you check, and how it is moving.'],
  findings: ['Findings', 'Every advisory open in your projects, one row each, ranked by what an attacker could do with it.'],
  projects: ['Projects', 'Each lockfile you check, with what is open in it now.'],
  scans: ['Scans', 'Every check on your account, from the browser, the CLI, CI and the API, newest first.'],
};

const sevOf = (f) => f.severity ?? 'unrated';
function exploitOf(f) {
  if (f.knownExploited || f.maturity === 'observed') return 'wild';
  if (f.maturity === 'weaponized' || f.maturity === 'public-exploit') return 'code';
  if (f.maturity === 'proof-of-concept') return 'poc';
  return 'none';
}
const isExploitable = (f) => exploitOf(f) !== 'none';
const findingRisk = (f) => (3 - X_ORDER.indexOf(exploitOf(f))) * 1000 + (4 - SEV_ORDER.indexOf(sevOf(f))) * 100 + (f.cvss ?? 0);

function duration(ms) {
  const h = ms / 3_600_000;
  if (h < 1) return '<1 h';
  if (h < 48) return `${Math.round(h)} h`;
  const d = h / 24;
  return `${d < 10 ? d.toFixed(1).replace(/\.0$/, '') : Math.round(d)} d`;
}
const shortDate = (t) => new Date(t).toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
const median = (list) => {
  if (!list.length) return null;
  const s = [...list].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};

/** Open, new and fixed findings, worked out run by run within each project. */
function analyse(scans, index) {
  const F = index.findings ?? [];
  const seenById = new Map((index.scans ?? []).map((s) => [s.id, s]));
  const fixed = [];
  const events = [];
  const delta = new Map();
  const projects = [];

  for (const [name, runs] of indexProjects(scans)) {
    const open = new Map();
    let compared = false;
    for (const run of runs) {
      const seen = seenById.get(run.id);
      // A run that could not see everything changes nothing: a finding that is
      // missing from it is unknown, not fixed.
      if (!seen || run.osv_ok === false || seen.blind) {
        delta.set(run.id, { skipped: true });
        continue;
      }
      const t = Date.parse(run.created_at);
      const now = new Map(seen.seen);
      let added = 0;
      let gone = 0;
      for (const [fi, st] of open) {
        if (now.has(fi)) continue;
        if (seen.onlyExploitable && !isExploitable(F[fi])) continue;
        open.delete(fi);
        fixed.push({ f: F[fi], project: name, first: st.first, at: t, version: st.version, scanId: run.id });
        events.push({ t, d: -1, x: isExploitable(F[fi]) });
        gone += 1;
      }
      for (const [fi, version] of now) {
        const st = open.get(fi);
        if (st) {
          Object.assign(st, { version, scanId: run.id });
          continue;
        }
        open.set(fi, { first: t, version, scanId: run.id });
        events.push({ t, d: 1, x: isExploitable(F[fi]) });
        added += 1;
      }
      delta.set(run.id, { added, fixed: gone, first: !compared, open: open.size });
      compared = true;
    }
    const items = [...open].map(([fi, st]) => ({ f: F[fi], project: name, ...st }));
    const count = (pred) => items.filter((o) => pred(o.f)).length;
    projects.push({
      name,
      runs,
      latest: runs[runs.length - 1],
      open: items,
      sev: Object.fromEntries(SEV_ORDER.map((s) => [s, count((f) => sevOf(f) === s)])),
      exploitable: count(isExploitable),
      oldest: items.length ? Math.min(...items.map((o) => o.first)) : null,
    });
  }
  events.sort((a, b) => a.t - b.t);
  return { projects, open: projects.flatMap((p) => p.open), fixed, events, delta };
}

/** Open findings grouped by advisory: one row for each, with every project it is open in. */
function groupOpen(open) {
  const by = new Map();
  for (const o of open) {
    if (!by.has(o.f.key)) by.set(o.f.key, { f: o.f, items: [] });
    by.get(o.f.key).items.push(o);
  }
  return [...by.values()].map((g) => ({
    ...g,
    first: Math.min(...g.items.map((i) => i.first)),
    versions: [...new Set(g.items.map((i) => i.version).filter(Boolean))],
  }));
}

const projectRisk = (p) => p.exploitable * 1e8 + p.sev.critical * 1e6 + p.sev.high * 1e4 + p.sev.medium * 100 + p.sev.low + p.sev.unrated;
const isStale = (p) => Date.now() - Date.parse(p.latest.created_at) > STALE_DAYS * DAY;

/* ---------- cells ---------- */

function advisoryLink(id) {
  const a = el('a', 'vid', id);
  if (/^CVE-\d{4}-\d+$/.test(id)) a.href = `/cve/${encodeURIComponent(id)}`;
  else {
    a.href = `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
    a.rel = 'noopener noreferrer';
    a.target = '_blank';
  }
  return a;
}

function findingCell(f, versions = []) {
  const td = el('td', 'ff-finding');
  const top = el('div', 'ff-pkg');
  top.append(el('span', 'mono', f.package));
  if (versions.length) top.append(el('span', 'mono faint', `@${versions.slice(0, 2).join(', ')}${versions.length > 2 ? ` +${versions.length - 2}` : ''}`));
  const sub = el('div', 'ff-id');
  sub.append(advisoryLink(f.id));
  if (f.ecosystem) sub.append(el('span', 'faint', f.ecosystem));
  td.append(top, sub);
  return td;
}

const sevPill = (f) => el('span', `pill sm pill-${SEV_TONE[sevOf(f)]}`, SEV_LABEL[sevOf(f)]);
function exploitCell(f) {
  const x = exploitOf(f);
  const td = el('td', 'c-x');
  if (x === 'none') td.append(el('span', 'faint', '—'));
  else {
    const p = el('span', `pill sm pill-${X_TONE[x]}`, X_SHORT[x]);
    p.title = X_LABEL[x];
    td.append(p);
  }
  return td;
}
function fixCell(f) {
  const td = el('td', 'c-fix');
  if (f.fixedIn?.length) td.append(el('span', 'mono ff-fix', `→ ${f.fixedIn[0]}`));
  else td.append(el('span', 'faint', 'No fix yet'));
  return td;
}
function countCell(n, tone, className = '') {
  return el('td', `r mono ${n ? `t-${tone}` : 'num0'} ${className}`.trim(), String(n));
}

/** What a run changed, from the findings rather than the totals. */
function deltaCell(d) {
  const cell = el('span', 'scans-change');
  if (!d) cell.append(el('span', 'faint', '—'));
  else if (d.skipped) cell.append(el('span', 't-med', 'Not compared'));
  else if (d.first) cell.append(el('span', 'faint', d.open ? `First scan · ${d.open} open` : 'First scan · clean'));
  else if (!d.added && !d.fixed) cell.append(el('span', 'faint', 'No change'));
  else {
    if (d.added) cell.append(el('span', 'is-worse', `+${d.added} new`));
    if (d.fixed) cell.append(el('span', 'is-better', `${d.fixed} fixed`));
  }
  return cell;
}

function clickableRow(tr, href) {
  tr.classList.add('is-click');
  tr.tabIndex = 0;
  tr.addEventListener('click', (event) => {
    if (!event.target.closest('input, button, a, label')) location.assign(href);
  });
  tr.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && event.target === tr) location.assign(href);
  });
}

function stat(label, value, note, tone, onClick) {
  const box = el(onClick ? 'button' : 'div', 'stat');
  if (onClick) {
    box.type = 'button';
    box.addEventListener('click', onClick);
  }
  box.append(el('div', 'stat-label', label), el('div', `stat-value${tone ? ` v-${tone}` : ''}`, String(value)), el('div', 'stat-note', note));
  return box;
}

/** Horizontal bars, each optionally a filter. */
function bars(box, rows) {
  const max = Math.max(1, ...rows.map((r) => r.n));
  box.replaceChildren(
    ...rows.map((r) => {
      const row = el(r.onClick && r.n ? 'button' : 'div', 'hbar');
      if (row.tagName === 'BUTTON') {
        row.type = 'button';
        row.addEventListener('click', r.onClick);
      }
      const label = el('span', 'hbar-label');
      label.append(el('span', `dot dot-${r.tone}`), document.createTextNode(r.label));
      const track = el('span', 'hbar-track');
      const fill = el('i');
      fill.style.width = `${(r.n / max) * 100}%`;
      fill.style.background = r.tone === 'none' ? 'var(--none)' : `var(--${r.tone})`;
      track.append(fill);
      row.append(label, track, el('span', 'hbar-n', String(r.n)));
      return row;
    }),
  );
}

/** Open findings per day, all and exploitable, with a hover read-out. */
function trendChart(box, series) {
  // Drawn at the width it is shown at, so the axis text stays readable on a phone.
  const W = Math.max(300, Math.round(box.clientWidth || 760));
  const H = W < 520 ? 180 : 230;
  const padL = 34;
  const padR = 10;
  const padT = 12;
  const padB = 26;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const top = Math.max(...series.map((p) => p.all), 1);
  const step = top <= 4 ? 1 : top <= 10 ? 2 : top <= 25 ? 5 : Math.ceil(top / 4 / 5) * 5;
  const yMax = Math.ceil(top / step) * step;
  const x = (i) => padL + (series.length > 1 ? (i / (series.length - 1)) * plotW : plotW / 2);
  const y = (v) => padT + plotH - (v / yMax) * plotH;
  const node = (tag, attrs, text) => {
    const n = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    if (text != null) n.textContent = text;
    return n;
  };

  const svg = node('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', class: 'ov-svg' });
  const last = series[series.length - 1];
  svg.setAttribute('aria-label', `Open findings over the last ${series.length} days: ${last.all} open now, ${last.x} exploitable.`);
  for (let v = 0; v <= yMax; v += step) {
    svg.append(node('line', { x1: padL, x2: W - padR, y1: y(v), y2: y(v), class: 'ov-grid-line' }));
    svg.append(node('text', { x: padL - 8, y: y(v) + 4, 'text-anchor': 'end', class: 'ov-axis' }, String(v)));
  }
  const ticks = W < 520 ? 3 : 5;
  for (let k = 0; k < ticks; k++) {
    const i = Math.round((k / (ticks - 1)) * (series.length - 1));
    svg.append(node('text', { x: x(i), y: H - 6, 'text-anchor': k === 0 ? 'start' : k === ticks - 1 ? 'end' : 'middle', class: 'ov-axis' }, k === ticks - 1 ? 'Today' : shortDate(series[i].t)));
  }
  // Step lines: the count holds until the next scan changes it.
  const path = (key) =>
    series.map((p, i) => (i === 0 ? `M${x(0)},${y(p[key])}` : `H${x(i)}V${y(p[key])}`)).join('');
  svg.append(node('path', { d: `${path('all')}V${y(0)}H${x(0)}Z`, class: 'ov-area' }));
  svg.append(node('path', { d: path('all'), class: 'ov-line' }));
  svg.append(node('path', { d: path('x'), class: 'ov-line-x' }));

  const guide = node('line', { y1: padT, y2: padT + plotH, class: 'ov-guide', visibility: 'hidden' });
  const dotA = node('circle', { r: 3.5, class: 'ov-dot', visibility: 'hidden' });
  const dotX = node('circle', { r: 3.5, class: 'ov-dot-x', visibility: 'hidden' });
  const hit = node('rect', { x: padL, y: padT, width: plotW, height: plotH, fill: 'transparent' });
  svg.append(guide, dotA, dotX, hit);

  const tip = el('div', 'ov-tip');
  tip.hidden = true;
  const show = (event) => {
    const rect = svg.getBoundingClientRect();
    const sx = ((event.clientX - rect.left) / rect.width) * W;
    const i = Math.min(series.length - 1, Math.max(0, Math.round(((sx - padL) / plotW) * (series.length - 1))));
    const p = series[i];
    for (const n of [guide, dotA, dotX]) n.setAttribute('visibility', 'visible');
    guide.setAttribute('x1', x(i));
    guide.setAttribute('x2', x(i));
    dotA.setAttribute('cx', x(i));
    dotA.setAttribute('cy', y(p.all));
    dotX.setAttribute('cx', x(i));
    dotX.setAttribute('cy', y(p.x));
    tip.replaceChildren(
      el('div', 'ov-tip-date', i === series.length - 1 ? 'Today' : new Date(p.t).toLocaleDateString(undefined, { weekday: 'short', month: 'short', day: 'numeric' })),
      el('div', null, `${plural(p.all, 'open finding')}`),
      el('div', 't-crit', `${p.x} exploitable`),
    );
    tip.hidden = false;
    const left = (x(i) / W) * 100;
    tip.style.left = `${Math.min(Math.max(left, 12), 88)}%`;
  };
  const hide = () => {
    tip.hidden = true;
    for (const n of [guide, dotA, dotX]) n.setAttribute('visibility', 'hidden');
  };
  hit.addEventListener('pointermove', show);
  hit.addEventListener('pointerleave', hide);
  box.replaceChildren(svg, tip);
}

function trendSeries(events, days) {
  const end = new Date();
  end.setHours(23, 59, 59, 999);
  const first = end.getTime() - (days - 1) * DAY;
  const out = [];
  let i = 0;
  let all = 0;
  let xs = 0;
  for (let d = 0; d < days; d++) {
    const t = first + d * DAY;
    while (i < events.length && events[i].t <= t) {
      all += events[i].d;
      if (events[i].x) xs += events[i].d;
      i += 1;
    }
    out.push({ t: Math.min(t, Date.now()), all, x: xs });
  }
  return out;
}

/** A checkbox list for one filter, counted against every other filter. */
function facetList(box, values, chosen, counts, labelFor, dotFor, onChange) {
  box.replaceChildren(
    ...values.map((v) => {
      const label = el('label', 'chk');
      const input = Object.assign(document.createElement('input'), { type: 'checkbox', checked: chosen.has(v) });
      input.addEventListener('change', () => {
        if (input.checked) chosen.add(v);
        else chosen.delete(v);
        onChange();
      });
      const left = el('span');
      left.append(input);
      if (dotFor) left.append(el('span', `dot dot-${dotFor(v)}`));
      left.append(document.createTextNode(labelFor(v)));
      const n = counts.get(v) ?? 0;
      label.append(left, el('span', null, String(n)));
      label.dataset.empty = String(n === 0 && !chosen.has(v));
      return label;
    }),
  );
  box.closest('.filter-group').hidden = values.length === 0;
}

function pager(box, page, pages, go) {
  box.replaceChildren();
  if (pages <= 1) return;
  const prev = el('button', 'btn2 sm', '← Previous');
  const next = el('button', 'btn2 sm', 'Next →');
  prev.disabled = page <= 1;
  next.disabled = page >= pages;
  prev.onclick = () => go(page - 1);
  next.onclick = () => go(page + 1);
  const nav = el('span', 'scans-pager-nav');
  nav.append(prev, next);
  box.append(el('span', null, `Page ${page} of ${pages}`), nav);
}

function chipBar(bar, text, chips, rerender) {
  bar.replaceChildren(el('span', null, text));
  for (const [label, clear] of chips) {
    const c = el('span', 'chip');
    c.append(el('span', null, label));
    const x = el('button', null, '×');
    x.type = 'button';
    x.setAttribute('aria-label', `Remove filter ${label}`);
    x.addEventListener('click', () => {
      clear();
      rerender();
    });
    c.append(x);
    bar.append(c);
  }
}

function exportRows(name, rows, format) {
  const stamp = new Date().toISOString().slice(0, 10);
  if (format === 'json') {
    download(`cvefeed-${name}-${stamp}.json`, 'application/json', JSON.stringify(rows, null, 2));
    return;
  }
  const head = Object.keys(rows[0] ?? { empty: '' });
  download(`cvefeed-${name}-${stamp}.csv`, 'text/csv', [head.join(','), ...rows.map((r) => head.map((k) => csvCell(r[k])).join(','))].join('\r\n'));
}

async function overview() {
  const [loaded, idx] = await Promise.all([loadAllScans(), api('/scans/findings')]);
  if (!loaded.ok) return failed(loaded);
  $('scans-loading').hidden = true;

  let scans = loaded.scans;
  let index = idx.ok ? idx.payload : { scans: [], findings: [] };
  if (!idx.ok) notice('Findings could not be worked out just now, so only the scan log is complete. Reload to try again.', 'warn');
  if (new URLSearchParams(location.search).get('deleted')) notice('The scan was deleted.', 'info');

  if (!scans.length) {
    $('scans-empty').hidden = false;
    return;
  }
  $('scans-app').hidden = false;

  let A = analyse(scans, index);

  /* ---------- state, kept in the URL ---------- */

  /** The whole view state from a query string: on arrival, and on Back. */
  const stateFrom = (search) => {
  const params = new URLSearchParams(search);
  const set = (name) => new Set((params.get(name) ?? '').split(',').filter(Boolean));
  const requested = params.get('view');
  return {
    view: VIEWS.includes(requested) ? requested : params.get('project') ? 'scans' : 'overview',
    period: ['7', '90'].includes(params.get('period')) ? Number(params.get('period')) : 30,
    // findings
    fstatus: params.get('status') === 'fixed' ? 'fixed' : 'open',
    fq: params.get('fq') ?? '',
    fsev: set('sev'),
    fx: set('x'),
    feco: set('feco'),
    fproj: set('fproj'),
    fpage: Math.max(Number.parseInt(params.get('fpage'), 10) || 1, 1),
    // projects
    pq: params.get('pq') ?? '',
    pstatus: ['exposed', 'clean', 'stale'].includes(params.get('pstatus')) ? params.get('pstatus') : 'all',
    // scans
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
  };
  const state = stateFrom(location.search);
  const selected = new Set();
  const expanded = new Set();

  function url() {
    const q = new URLSearchParams();
    if (state.view !== 'overview') q.set('view', state.view);
    const put = (k, v, skip) => {
      if (v && v !== skip) q.set(k, v);
    };
    if (state.view === 'overview') put('period', String(state.period), '30');
    if (state.view === 'findings') {
      put('status', state.fstatus, 'open');
      put('fq', state.fq);
      put('sev', [...state.fsev].join(','));
      put('x', [...state.fx].join(','));
      put('feco', [...state.feco].join(','));
      put('fproj', [...state.fproj].join(','));
      put('fpage', String(state.fpage), '1');
    }
    if (state.view === 'projects') {
      put('pq', state.pq);
      put('pstatus', state.pstatus, 'all');
    }
    if (state.view === 'scans') {
      put('q', state.q);
      put('range', state.range, 'all');
      for (const name of ['findings', 'source', 'key', 'eco']) put(name === 'findings' ? 'find' : name, [...state[name]].join(','));
      put('project', state.project);
      if (state.sort !== 'created_at' || state.dir !== 'desc') {
        q.set('sort', state.sort);
        q.set('dir', state.dir);
      }
      put('page', String(state.page), '1');
    }
    const text = q.toString();
    return `${location.pathname}${text ? `?${text}` : ''}`;
  }

  function go(view, patch = {}) {
    Object.assign(state, patch, { view });
    history.pushState(null, '', url());
    render();
    window.scrollTo({ top: 0 });
  }

  /* ---------- overview ---------- */

  function renderOverview() {
    const since = Date.now() - state.period * DAY;
    const groups = groupOpen(A.open);
    const xs = A.open.filter((o) => isExploitable(o.f));
    const wild = A.open.filter((o) => exploitOf(o.f) === 'wild').length;
    const crit = A.open.filter((o) => sevOf(o.f) === 'critical').length;
    const critHigh = crit + A.open.filter((o) => sevOf(o.f) === 'high').length;
    const exposed = A.projects.filter((p) => p.open.length).length;
    const fixedP = A.fixed.filter((f) => f.at >= since).length;
    const newP = A.events.filter((e) => e.d > 0 && e.t >= since).length;
    const ttf = median(A.fixed.map((f) => f.at - f.first));
    const per = `${state.period} days`;

    $('ov-kpis').replaceChildren(
      stat('Open findings', A.open.length, `${plural(groups.length, 'advisory', 'advisories')} across ${plural(A.projects.length, 'project')}`, '', () => go('findings', { fstatus: 'open', fpage: 1 })),
      stat('Exploitable', xs.length, wild ? `${wild} exploited in the wild` : 'with exploit code or a PoC', xs.length ? 'crit' : 'low', xs.length ? () => go('findings', { fstatus: 'open', fx: new Set(['wild', 'code', 'poc']), fpage: 1 }) : null),
      stat('Critical & high', critHigh, `${crit} critical`, critHigh ? 'high' : 'low', critHigh ? () => go('findings', { fstatus: 'open', fsev: new Set(['critical', 'high']), fpage: 1 }) : null),
      stat('Exposed projects', `${exposed}/${A.projects.length}`, `${A.projects.length - exposed} clean`, exposed ? 'high' : 'low', exposed ? () => go('projects', { pstatus: 'exposed' }) : null),
      stat(`Fixed · ${per}`, fixedP, `${newP} new in the same ${per}`, fixedP ? 'low' : '', fixedP ? () => go('findings', { fstatus: 'fixed', fpage: 1 }) : null),
      stat('Time to fix', ttf == null ? '—' : duration(ttf), ttf == null ? 'nothing fixed yet' : `median of ${plural(A.fixed.length, 'fix', 'fixes')}`),
    );

    const series = trendSeries(A.events, state.period);
    const firstOpen = series[0].all;
    const lastOpen = series[series.length - 1].all;
    const move = lastOpen - firstOpen;
    $('ov-trend-sub').textContent = `As of each day's latest scans. ${move === 0 ? 'Level' : move > 0 ? `Up ${move}` : `Down ${-move}`} over ${per}.`;
    trendChart($('ov-trend'), series);
    for (const b of $('ws-period').querySelectorAll('button')) b.setAttribute('aria-pressed', String(Number(b.dataset.period) === state.period));

    bars(
      $('ov-sev'),
      SEV_ORDER.filter((s) => s !== 'unrated' || A.open.some((o) => sevOf(o.f) === 'unrated')).map((s) => ({
        label: SEV_LABEL[s],
        n: A.open.filter((o) => sevOf(o.f) === s).length,
        tone: SEV_TONE[s] === 'quiet' ? 'none' : SEV_TONE[s],
        onClick: () => go('findings', { fstatus: 'open', fsev: new Set([s]), fx: new Set(), fpage: 1 }),
      })),
    );
    bars(
      $('ov-exploit'),
      X_ORDER.map((k) => ({
        label: X_LABEL[k],
        n: A.open.filter((o) => exploitOf(o.f) === k).length,
        tone: X_TONE[k],
        onClick: () => go('findings', { fstatus: 'open', fx: new Set([k]), fsev: new Set(), fpage: 1 }),
      })),
    );

    const top = groups.sort((a, b) => findingRisk(b.f) - findingRisk(a.f) || a.first - b.first).slice(0, 6);
    $('ov-fix').replaceChildren(
      ...(top.length
        ? top.map((g) => {
            const tr = el('tr');
            const sev = el('td');
            sev.append(sevPill(g.f));
            tr.append(findingCell(g.f, g.versions), sev, exploitCell(g.f), fixCell(g.f), el('td', 'r mono', String(g.items.length)));
            clickableRow(tr, `/scans/${g.items[0].scanId}`);
            return tr;
          })
        : [emptyRow(5, 'Nothing is open. Every project came back clean on its latest complete scan.')]),
    );

    const risky = [...A.projects].sort((a, b) => projectRisk(b) - projectRisk(a)).slice(0, 6);
    $('ov-projects').replaceChildren(
      ...risky.map((p) => {
        const tr = el('tr');
        const name = el('td', 'scans-project');
        name.append(fileLink(p.name, `/scans/${p.latest.id}`));
        name.append(el('div', 'cell-note', `${ago(p.latest.created_at)}${isStale(p) ? ' · stale' : ''}`));
        tr.append(name, countCell(p.sev.critical, 'crit'), countCell(p.sev.high, 'high'), countCell(p.sev.medium, 'med'), countCell(p.sev.low, 'low'));
        clickableRow(tr, `/scans/${p.latest.id}`);
        return tr;
      }),
    );

    $('ov-activity').replaceChildren(
      ...scans.slice(0, 6).map((s) => {
        const tr = el('tr');
        const when = el('td', 'scans-when', ago(s.created_at));
        when.title = fullDate(s.created_at);
        const proj = el('td', 'scans-project');
        proj.append(fileLink(projectOf(s), `/scans/${s.id}`));
        const src = el('td', 'c-src');
        src.append(sourceBadge(s));
        const change = el('td');
        change.append(deltaCell(A.delta.get(s.id)));
        tr.append(when, proj, src, change);
        clickableRow(tr, `/scans/${s.id}`);
        return tr;
      }),
    );

    const now = Date.now();
    const recent = (days) => scans.filter((s) => now - Date.parse(s.created_at) < days * DAY);
    const fresh = A.projects.filter((p) => now - Date.parse(p.latest.created_at) < 7 * DAY).length;
    const stale = A.projects.filter(isStale).length;
    const month = recent(30);
    const ci = month.filter((s) => s.source === 'action').length;
    const incomplete = month.filter((s) => s.osv_ok === false).length;
    const cov = $('ov-coverage');
    cov.replaceChildren();
    const kv = (k, v, tone, onClick) => {
      const row = el('div', 'kv');
      let value = el('span', tone ? `t-${tone}` : null, v);
      if (onClick) {
        value = el('button', 'link-btn', v);
        value.type = 'button';
        value.addEventListener('click', onClick);
      }
      row.append(el('span', null, k), value);
      cov.append(row);
    };
    kv('Scanned in the last 7 days', `${fresh} of ${plural(A.projects.length, 'project')}`, fresh < A.projects.length ? 'med' : 'low');
    kv(`Not scanned in ${STALE_DAYS} days`, String(stale), stale ? 'med' : '', stale ? () => go('projects', { pstatus: 'stale' }) : null);
    kv('Run from CI, last 30 days', month.length ? `${Math.round((ci / month.length) * 100)}% of ${plural(month.length, 'scan')}` : 'No scans');
    kv('Incomplete, last 30 days', String(incomplete), incomplete ? 'med' : '');
    kv('Ecosystems', [...new Set(scans.flatMap((s) => s.ecosystems ?? []))].sort().join(', ') || '—');
    const oldest = A.open.length ? Math.min(...A.open.map((o) => o.first)) : null;
    kv('Oldest open finding', oldest ? duration(now - oldest) : '—', oldest && now - oldest > 30 * DAY ? 'high' : '');
  }

  function emptyRow(cols, text) {
    const tr = el('tr');
    const td = el('td', 'ws-empty-cell', text);
    td.colSpan = cols;
    tr.append(td);
    return tr;
  }

  /* ---------- findings ---------- */

  function findingMatches(f, project, skip) {
    if (state.fq) {
      const hay = `${f.package} ${f.id} ${f.summary ?? ''} ${f.ecosystem ?? ''}`.toLowerCase();
      if (!hay.includes(state.fq.toLowerCase())) return false;
    }
    if (skip !== 'sev' && state.fsev.size && !state.fsev.has(sevOf(f))) return false;
    if (skip !== 'x' && state.fx.size && !state.fx.has(exploitOf(f))) return false;
    if (skip !== 'eco' && state.feco.size && !state.feco.has(f.ecosystem ?? '')) return false;
    if (skip !== 'proj' && state.fproj.size && !state.fproj.has(project)) return false;
    return true;
  }

  /** The findings view's rows: open advisories grouped, or fixed ones as they happened. */
  function findingRows(skip) {
    if (state.fstatus === 'fixed') return A.fixed.filter((x) => findingMatches(x.f, x.project, skip)).sort((a, b) => b.at - a.at);
    const items = A.open.filter((o) => findingMatches(o.f, o.project, skip));
    return groupOpen(items).sort((a, b) => findingRisk(b.f) - findingRisk(a.f) || a.first - b.first);
  }

  function renderFindings() {
    const rerender = () => {
      state.fpage = 1;
      render();
    };
    const pool = state.fstatus === 'fixed' ? A.fixed : A.open;
    const count = (skip, valueOf) => {
      const m = new Map();
      for (const o of pool) {
        if (!findingMatches(o.f, o.project, skip)) continue;
        const v = valueOf(o);
        m.set(v, (m.get(v) ?? 0) + 1);
      }
      return m;
    };
    facetList($('ff-sev'), SEV_ORDER.filter((s) => s !== 'unrated' || pool.some((o) => sevOf(o.f) === 'unrated')), state.fsev, count('sev', (o) => sevOf(o.f)), (v) => SEV_LABEL[v], (v) => (SEV_TONE[v] === 'quiet' ? 'none' : SEV_TONE[v]), rerender);
    facetList($('ff-x'), X_ORDER, state.fx, count('x', (o) => exploitOf(o.f)), (v) => X_LABEL[v], (v) => X_TONE[v], rerender);
    facetList($('ff-eco'), [...new Set(pool.map((o) => o.f.ecosystem ?? ''))].filter(Boolean).sort(), state.feco, count('eco', (o) => o.f.ecosystem ?? ''), (v) => v, null, rerender);
    facetList($('ff-proj'), [...new Set(pool.map((o) => o.project))].sort(), state.fproj, count('proj', (o) => o.project), (v) => v, null, rerender);
    if ($('ff-q').value !== state.fq) $('ff-q').value = state.fq;
    const on = state.fsev.size + state.fx.size + state.feco.size + state.fproj.size + Boolean(state.fq);
    $('ff-count').textContent = on ? ` · ${on} on` : '';

    $('ff-n-open').textContent = String(groupOpen(A.open).length);
    $('ff-n-fixed').textContent = String(A.fixed.length);
    for (const b of $('ff-status').querySelectorAll('button')) b.setAttribute('aria-pressed', String(b.dataset.status === state.fstatus));

    const rows = findingRows();
    const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
    state.fpage = Math.min(state.fpage, pages);
    const start = (state.fpage - 1) * PAGE_SIZE;
    const page = rows.slice(start, start + PAGE_SIZE);
    const what = state.fstatus === 'fixed' ? 'fix' : 'finding';
    chipBar(
      $('ff-showing'),
      rows.length ? `${start + 1}–${start + page.length} of ${plural(rows.length, what, what === 'fix' ? 'fixes' : 'findings')}${state.fstatus === 'open' ? ', most exploitable first' : ', newest first'}` : 'Nothing to show',
      [
        ...(state.fq ? [[`“${state.fq}”`, () => (state.fq = '')]] : []),
        ...[...state.fsev].map((v) => [SEV_LABEL[v], () => state.fsev.delete(v)]),
        ...[...state.fx].map((v) => [X_LABEL[v], () => state.fx.delete(v)]),
        ...[...state.feco].map((v) => [v, () => state.feco.delete(v)]),
        ...[...state.fproj].map((v) => [v, () => state.fproj.delete(v)]),
      ],
      rerender,
    );

    const head = el('tr');
    const th = (text, cls) => el('th', cls, text);
    if (state.fstatus === 'open') head.append(th('', 'c-exp'), th('Finding'), th('Severity'), th('Exploit', 'c-x'), th('Fix', 'c-fix'), th('Projects', 'r'), th('Open for', 'r c-age'));
    else head.append(th('Finding'), th('Severity'), th('Project', 'c-proj'), th('Fixed', 'r'), th('Took', 'r c-age'));
    $('ff-head').replaceChildren(head);

    $('ff-none').hidden = rows.length > 0;
    $('ff-none-text').textContent = pool.length
      ? 'No findings match these filters.'
      : state.fstatus === 'fixed'
        ? 'Nothing has been fixed yet. When a finding disappears from a project’s next complete scan, it shows up here.'
        : 'Nothing is open. Every project came back clean on its latest complete scan.';
    $('ff-wrap').hidden = rows.length === 0;

    const body = [];
    for (const r of page) {
      const tr = el('tr', 'ff-row');
      if (state.fstatus === 'fixed') {
        const sev = el('td');
        sev.append(sevPill(r.f));
        const proj = el('td', 'scans-project c-proj');
        proj.append(fileLink(r.project, `/scans/${r.scanId}`));
        const when = el('td', 'r scans-when', ago(new Date(r.at).toISOString()));
        when.title = fullDate(new Date(r.at).toISOString());
        tr.append(findingCell(r.f, [r.version]), sev, proj, when, el('td', 'r mono c-age', duration(r.at - r.first)));
        clickableRow(tr, `/scans/${r.scanId}`);
        body.push(tr);
        continue;
      }
      const open = expanded.has(r.f.key);
      const toggle = el('button', 'ff-toggle');
      toggle.type = 'button';
      toggle.setAttribute('aria-expanded', String(open));
      toggle.setAttribute('aria-label', `${open ? 'Hide' : 'Show'} details of ${r.f.id} in ${r.f.package}`);
      toggle.innerHTML = '<svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true"><path d="M4 2.5L7.5 6 4 9.5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>';
      const flip = () => {
        if (expanded.has(r.f.key)) expanded.delete(r.f.key);
        else expanded.add(r.f.key);
        renderFindings();
      };
      toggle.addEventListener('click', flip);
      const exp = el('td', 'c-exp');
      exp.append(toggle);
      const sev = el('td');
      sev.append(sevPill(r.f));
      const projectsCell = el('td', 'r mono', String(r.items.length));
      projectsCell.title = r.items.map((i) => i.project).join('\n');
      const age = el('td', 'r mono c-age', duration(Date.now() - r.first));
      age.title = `First seen ${fullDate(new Date(r.first).toISOString())} (within your kept history)`;
      tr.append(exp, findingCell(r.f, r.versions), sev, exploitCell(r.f), fixCell(r.f), projectsCell, age);
      tr.classList.toggle('is-open', open);
      tr.classList.add('is-click');
      tr.addEventListener('click', (event) => {
        if (!event.target.closest('a, button')) flip();
      });
      body.push(tr);

      if (open) {
        const more = el('tr', 'ff-detail');
        const td = el('td');
        td.colSpan = 7;
        if (r.f.summary) td.append(el('p', 'ff-summary', r.f.summary));
        const facts = el('div', 'ff-facts');
        if (r.f.cvss != null) facts.append(el('span', null, `CVSS ${r.f.cvss}`));
        facts.append(el('span', null, X_LABEL[exploitOf(r.f)]));
        if (r.f.fixedIn?.length) facts.append(el('span', null, `Fixed in ${r.f.fixedIn.join(', ')}`));
        const advisory = advisoryLink(r.f.id);
        advisory.textContent = /^CVE-/.test(r.f.id) ? 'Open the CVE record →' : 'Open the advisory →';
        facts.append(advisory);
        td.append(facts);
        const list = el('ul', 'ff-where');
        for (const i of [...r.items].sort((a, b) => a.first - b.first)) {
          const li = el('li');
          li.append(fileLink(i.project, `/scans/${i.scanId}`), el('span', 'mono faint', `@${i.version || '?'}`), el('span', 'faint', `open since ${shortDate(i.first)}`));
          list.append(li);
        }
        td.append(el('div', 'lbl', `Open in ${plural(r.items.length, 'project')}`), list);
        more.append(td);
        body.push(more);
      }
    }
    $('ff-rows').replaceChildren(...body);
    pager($('ff-pager'), state.fpage, pages, (p) => {
      state.fpage = p;
      render();
      $('view-findings').scrollIntoView({ block: 'start' });
    });
    return rows;
  }

  function findingsExport() {
    const iso = (t) => new Date(t).toISOString();
    if (state.fstatus === 'fixed') {
      return findingRows().map((x) => ({
        advisory: x.f.id, package: x.f.package, ecosystem: x.f.ecosystem ?? '', version: x.version, severity: sevOf(x.f), cvss: x.f.cvss ?? '',
        exploit: X_LABEL[exploitOf(x.f)], project: x.project, first_seen: iso(x.first), fixed_at: iso(x.at), days_to_fix: ((x.at - x.first) / DAY).toFixed(1),
        scan_url: `${location.origin}/scans/${x.scanId}`,
      }));
    }
    return findingRows().flatMap((g) =>
      g.items.map((i) => ({
        advisory: g.f.id, package: g.f.package, ecosystem: g.f.ecosystem ?? '', version: i.version, severity: sevOf(g.f), cvss: g.f.cvss ?? '',
        exploit: X_LABEL[exploitOf(g.f)], fixed_in: g.f.fixedIn ?? [], project: i.project, first_seen: iso(i.first),
        summary: g.f.summary ?? '', scan_url: `${location.origin}/scans/${i.scanId}`,
      })),
    );
  }

  /* ---------- projects ---------- */

  function projectList() {
    return A.projects
      .filter((p) => {
        if (state.pq && !p.name.toLowerCase().includes(state.pq.toLowerCase())) return false;
        if (state.pstatus === 'exposed') return p.open.length > 0;
        if (state.pstatus === 'clean') return p.open.length === 0;
        if (state.pstatus === 'stale') return isStale(p);
        return true;
      })
      .sort((a, b) => projectRisk(b) - projectRisk(a) || Date.parse(b.latest.created_at) - Date.parse(a.latest.created_at));
  }

  /**
   * Forget a project: every scan saved under its name, in batches the API
   * takes (100 at a time). Stops at the first refusal and says how far it got,
   * so a half-deleted project is never reported as gone.
   */
  async function deleteProject(p) {
    const ids = p.runs.map((s) => s.id);
    const gone = new Set();
    let failed = null;
    for (let i = 0; i < ids.length; i += 100) {
      const batch = ids.slice(i, i + 100);
      const r = await api('/scans/delete', { method: 'POST', body: JSON.stringify({ ids: batch }) });
      if (r.status === 401) return showGate('Your session has ended. Sign in again to pick up where you left off.');
      if (!r.ok) {
        failed = r.payload.error || 'The project could not be deleted.';
        break;
      }
      for (const id of batch) gone.add(id);
    }
    if (gone.size) {
      scans = scans.filter((s) => !gone.has(s.id));
      for (const id of gone) selected.delete(id);
    }
    if (failed) {
      notice(gone.size ? `${failed} ${plural(gone.size, 'scan')} of ${p.name} were deleted before that.` : failed, 'error');
    } else {
      if (state.project === p.name) state.project = '';
      notice(`Deleted ${p.name} and its ${plural(gone.size, 'scan')}.`);
    }
    if (gone.size && reindex()) render();
  }

  function renderProjects() {
    for (const b of $('pp-status').querySelectorAll('button')) b.setAttribute('aria-pressed', String(b.dataset.status === state.pstatus));
    if ($('pp-q').value !== state.pq) $('pp-q').value = state.pq;
    const list = projectList();
    $('pp-none').hidden = list.length > 0;
    $('pp-rows').closest('.tablewrap').hidden = list.length === 0;
    $('pp-rows').replaceChildren(
      ...list.map((p) => {
        const tr = el('tr');
        const name = el('td', 'scans-project');
        name.append(fileLink(p.name, `/scans/${p.latest.id}`));
        if (p.latest.ecosystems?.length) name.append(el('div', 'cell-note', p.latest.ecosystems.join(', ')));

        const status = el('td');
        const pills = el('span', 'pills scans-pills');
        if (p.latest.osv_ok === false) pills.append(el('span', 'pill sm pill-med', 'Incomplete'));
        if (p.exploitable) pills.append(el('span', 'pill sm pill-crit', 'Exploitable'));
        else if (p.open.length) pills.append(el('span', 'pill sm pill-high', 'Vulnerable'));
        else pills.append(el('span', 'pill sm pill-low', 'Clean'));
        if (isStale(p)) pills.append(el('span', 'pill sm pill-quiet', 'Stale'));
        status.append(pills);

        const trend = el('td', 'scans-trend c-trend');
        trend.append(sparkline(p.runs.slice(-16).map((s) => ({ value: s.vulnerable ?? 0, risk: riskOf(s) }))));

        const last = el('td', 'scans-when');
        const when = el('div', null, ago(p.latest.created_at));
        when.title = fullDate(p.latest.created_at);
        last.append(when, sourceBadge(p.latest));

        const count = el('td', 'r c-count');
        const runs = el('button', 'link-btn', String(p.runs.length));
        runs.type = 'button';
        runs.title = `Every scan of ${p.name}`;
        runs.addEventListener('click', () => go('scans', { project: p.name, page: 1 }));
        count.append(runs);

        const actions = el('td', 'r c-act');
        const remove = el('button', 'btn2 sm', 'Delete');
        remove.type = 'button';
        remove.setAttribute('aria-label', `Delete the project ${p.name} and its ${plural(p.runs.length, 'scan')}`);
        twoPress(remove, {
          confirmText: `Delete ${plural(p.runs.length, 'scan')}?`,
          resetText: 'Delete',
          action: () => deleteProject(p),
        });
        actions.append(remove);

        tr.append(
          name,
          status,
          countCell(p.sev.critical, 'crit'),
          countCell(p.sev.high, 'high'),
          countCell(p.sev.medium, 'med', 'c-ml'),
          countCell(p.sev.low, 'low', 'c-ml'),
          countCell(p.exploitable, 'crit', 'c-x'),
          el('td', `r mono c-age ${p.oldest ? '' : 'num0'}`, p.oldest ? duration(Date.now() - p.oldest) : '—'),
          trend,
          last,
          count,
          actions,
        );
        clickableRow(tr, `/scans/${p.latest.id}`);
        return tr;
      }),
    );
    return list;
  }

  const projectsExport = () =>
    projectList().map((p) => ({
      project: p.name, ecosystems: p.latest.ecosystems ?? [], status: p.open.length ? (p.exploitable ? 'exploitable' : 'vulnerable') : 'clean',
      critical: p.sev.critical, high: p.sev.high, medium: p.sev.medium, low: p.sev.low, unrated: p.sev.unrated, exploitable: p.exploitable,
      oldest_open_days: p.oldest ? ((Date.now() - p.oldest) / DAY).toFixed(1) : '', last_scan: p.latest.created_at, last_scan_complete: p.latest.osv_ok !== false,
      scans: p.runs.length, url: `${location.origin}/scans/${p.latest.id}`,
    }));

  /* ---------- scans ---------- */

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

  function scanFacets() {
    const rerender = () => {
      state.page = 1;
      render();
    };
    const count = (name, valuesOf) => {
      const m = new Map();
      for (const s of scans) {
        if (!matches(s, name)) continue;
        for (const v of valuesOf(s)) m.set(v, (m.get(v) ?? 0) + 1);
      }
      return m;
    };
    facetList($('f-findings'), ['exploitable', 'vulnerable', 'clean', 'incomplete'], state.findings, count('findings', (s) => [riskOf(s)]), (v) => RISK_LABEL[v], (v) => RISK_DOT[v], rerender);
    facetList($('f-source'), ['web', 'cli', 'action', 'api'].filter((v) => scans.some((s) => s.source === v)), state.source, count('source', (s) => [s.source]), (v) => SOURCE_LABEL[v], null, rerender);
    const keys = [...new Set(scans.map((s) => s.key_label ?? '(none)'))].sort((a, b) => (a === '(none)') - (b === '(none)') || a.localeCompare(b));
    facetList($('f-key'), keys, state.key, count('key', (s) => [s.key_label ?? '(none)']), (v) => (v === '(none)' ? 'Signed-in browser' : v), null, rerender);
    if (keys.length === 1 && keys[0] === '(none)') $('f-key').closest('.filter-group').hidden = true;
    facetList($('f-eco'), [...new Set(scans.flatMap((s) => s.ecosystems ?? []))].sort(), state.eco, count('eco', (s) => s.ecosystems ?? []), (v) => v, null, rerender);
    for (const b of $('f-range').querySelectorAll('button')) b.setAttribute('aria-pressed', String(b.dataset.range === state.range));
    const on = state.findings.size + state.source.size + state.key.size + state.eco.size + (state.range !== 'all') + Boolean(state.q) + Boolean(state.project);
    $('sf-count').textContent = on ? ` · ${on} on` : '';
    if ($('f-q').value !== state.q) $('f-q').value = state.q;
  }

  function sortedScans(list) {
    const dir = state.dir === 'asc' ? 1 : -1;
    const value = { created_at: (s) => Date.parse(s.created_at), checked: (s) => s.checked ?? 0, risk: riskScore }[state.sort] ?? ((s) => Date.parse(s.created_at));
    return [...list].sort((a, b) => (value(a) - value(b)) * dir || Date.parse(b.created_at) - Date.parse(a.created_at));
  }

  function renderScans() {
    scanFacets();
    const filtered = sortedScans(scans.filter((s) => matches(s)));
    const pages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
    state.page = Math.min(state.page, pages);
    const start = (state.page - 1) * PAGE_SIZE;
    const page = filtered.slice(start, start + PAGE_SIZE);
    chipBar(
      $('scans-showing'),
      filtered.length ? `${start + 1}–${start + page.length} of ${plural(filtered.length, 'scan')}` : 'No scans',
      [
        ...(state.project ? [[`Project: ${state.project}`, () => (state.project = '')]] : []),
        ...(state.q ? [[`“${state.q}”`, () => (state.q = '')]] : []),
        ...(state.range !== 'all' ? [[`Last ${state.range === '1' ? '24 hours' : `${state.range} days`}`, () => (state.range = 'all')]] : []),
        ...[...state.findings].map((v) => [RISK_LABEL[v], () => state.findings.delete(v)]),
        ...[...state.source].map((v) => [SOURCE_LABEL[v], () => state.source.delete(v)]),
        ...[...state.key].map((v) => [`Key: ${v === '(none)' ? 'browser' : v}`, () => state.key.delete(v)]),
        ...[...state.eco].map((v) => [v, () => state.eco.delete(v)]),
      ],
      () => {
        state.page = 1;
        render();
      },
    );
    $('scans-none').hidden = filtered.length > 0;
    $('scan-rows').closest('.tablewrap').hidden = filtered.length === 0;

    $('scan-rows').replaceChildren(
      ...page.map((s) => {
        const tr = el('tr', 'scans-row');
        tr.classList.toggle('is-selected', selected.has(s.id));
        clickableRow(tr, `/scans/${s.id}`);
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
        change.append(deltaCell(A.delta.get(s.id)));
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
      render();
    };
    for (const b of document.querySelectorAll('.sort')) {
      const on = b.dataset.sort === state.sort;
      b.closest('th').setAttribute('aria-sort', on ? (state.dir === 'asc' ? 'ascending' : 'descending') : 'none');
      b.dataset.dir = on ? state.dir : '';
    }
    pager($('scans-pager'), state.page, pages, (p) => {
      state.page = p;
      render();
      $('view-scans').scrollIntoView({ block: 'start' });
    });
    bulkBar();
    return filtered;
  }

  function bulkBar() {
    $('scans-bulk').hidden = selected.size === 0;
    $('bulk-count').textContent = `${plural(selected.size, 'scan')} selected`;
  }

  /* ---------- the frame ---------- */

  function render() {
    const [title, sub] = VIEW_HEAD[state.view];
    $('ws-title').textContent = title;
    $('ws-sub').textContent = sub;
    document.title = state.view === 'overview' ? 'Scans | cvefeed' : `${state.view === 'scans' ? 'All scans' : title} · Scans | cvefeed`;
    for (const a of document.querySelectorAll('.ws-link[data-view]')) {
      if (a.dataset.view === state.view) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    }
    $('n-findings').textContent = String(groupOpen(A.open).length);
    $('n-projects').textContent = String(A.projects.length);
    $('n-scans').textContent = String(scans.length);
    $('ws-period').hidden = state.view !== 'overview';
    $('scans-export').hidden = state.view === 'overview';
    for (const v of VIEWS) $(`view-${v}`).hidden = v !== state.view;
    ({ overview: renderOverview, findings: renderFindings, projects: renderProjects, scans: renderScans })[state.view]();
    history.replaceState(null, '', url());
  }

  function reindex() {
    A = analyse(scans, index);
    if (!scans.length) {
      $('scans-app').hidden = true;
      $('scans-export').hidden = true;
      if ($('ws-period')) $('ws-period').hidden = true;
      $('scans-empty').hidden = false;
      history.replaceState(null, '', location.pathname);
      return false;
    }
    return true;
  }

  /* ---------- wiring ---------- */

  for (const a of document.querySelectorAll('.ws-link[data-view], [data-go]')) {
    a.addEventListener('click', (event) => {
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
      event.preventDefault();
      go(a.dataset.view ?? a.dataset.go);
    });
  }
  // Back and Forward between views redraw from the URL, with no reload and
  // no skeleton: the history is already in the page.
  window.addEventListener('popstate', () => {
    Object.assign(state, stateFrom(location.search));
    selected.clear();
    render();
  });

  for (const b of $('ws-period').querySelectorAll('button')) {
    b.addEventListener('click', () => {
      state.period = Number(b.dataset.period);
      render();
    });
  }
  for (const b of $('ff-status').querySelectorAll('button')) {
    b.addEventListener('click', () => {
      Object.assign(state, { fstatus: b.dataset.status, fpage: 1 });
      render();
    });
  }
  for (const b of $('pp-status').querySelectorAll('button')) {
    b.addEventListener('click', () => {
      state.pstatus = b.dataset.status;
      render();
    });
  }
  const typed = (input, apply) => {
    let timer = null;
    input.addEventListener('input', () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        apply(input.value.trim());
        render();
      }, 150);
    });
  };
  typed($('ff-q'), (v) => Object.assign(state, { fq: v, fpage: 1 }));
  typed($('pp-q'), (v) => (state.pq = v));
  typed($('f-q'), (v) => Object.assign(state, { q: v, page: 1 }));
  for (const b of $('f-range').querySelectorAll('button')) {
    b.addEventListener('click', () => {
      Object.assign(state, { range: b.dataset.range, page: 1 });
      render();
    });
  }
  for (const b of document.querySelectorAll('[data-reset]')) {
    b.addEventListener('click', () => {
      if (b.dataset.reset === 'ff') Object.assign(state, { fq: '', fsev: new Set(), fx: new Set(), feco: new Set(), fproj: new Set(), fpage: 1 });
      else Object.assign(state, { q: '', range: 'all', findings: new Set(), source: new Set(), key: new Set(), eco: new Set(), project: '', page: 1 });
      render();
    });
  }
  // On a phone each filter column folds into one row above its table.
  for (const t of document.querySelectorAll('.filters-toggle')) {
    t.addEventListener('click', () => {
      const aside = t.closest('.filters');
      const open = !aside.classList.contains('open');
      aside.classList.toggle('open', open);
      t.setAttribute('aria-expanded', String(open));
    });
  }
  for (const b of document.querySelectorAll('.sort')) {
    b.addEventListener('click', () => {
      if (state.sort === b.dataset.sort) state.dir = state.dir === 'asc' ? 'desc' : 'asc';
      else Object.assign(state, { sort: b.dataset.sort, dir: 'desc' });
      state.page = 1;
      render();
    });
  }

  for (const b of document.querySelectorAll('[data-export]')) {
    b.addEventListener('click', () => {
      const format = b.dataset.export;
      if (state.view === 'findings') exportRows(state.fstatus === 'fixed' ? 'fixed-findings' : 'findings', findingsExport(), format);
      else if (state.view === 'projects') exportRows('projects', projectsExport(), format);
      else exportScans(sortedScans(scans.filter((s) => matches(s))), format);
    });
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
      index = { scans: [], findings: [] };
      selected.clear();
      reindex();
    },
  });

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
  if (list.ok) {
    $('n-scans').textContent = String(scans.length);
    $('n-projects').textContent = String(projects.size);
  }

  document.title = `${name} · ${ago(scan.created_at)} | Scans | cvefeed`;
  $('scan-crumb').textContent = name;
  $('scan-title').textContent = name;
  const sub = [fullDate(scan.created_at), SOURCE_LABEL[scan.source] ?? scan.source];
  if (scan.key_label) sub.push(`key “${scan.key_label}”`);
  if (scan.ecosystems?.length) sub.push(scan.ecosystems.join(', '));
  $('scan-sub').textContent = sub.join(' · ');
  const ci = scan.result?.ci;
  document.querySelector('.scan-ci')?.remove();
  if (ci && (ci.repo || ci.ref || ci.commit || ci.runUrl)) $('scan-sub').after(ciLine(ci));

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
  const hinted = document.documentElement.getAttribute('data-auth') === 'in';
  if (!session || !token()) showGate(hinted ? 'Your session has ended. Sign in again to pick up where you left off.' : '');
  else if (root.dataset.view === 'detail') detail();
  else overview();
}
