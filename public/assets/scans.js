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

const SOURCE_LABEL = { web: 'Web', cli: 'CLI', action: 'GitHub Action', app: 'GitHub App', api: 'API' };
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
  findings: ['Findings', 'The upgrades that close the most risk, first. Findings that need a decision wait in the triage inbox.'],
  projects: ['Projects', 'Each lockfile you check, with what is open in it now.'],
  scans: ['Scans', 'Every check on your account, from the browser, the CLI, CI and the API, newest first.'],
};

/* Triage decisions (/account/api/decisions), matched the way the server
   matches them: this project first, then one made for every project ('*'). */
const DECISION_LABEL = { not_affected: 'Not affected', risk_accepted: 'Risk accepted', under_investigation: 'Investigating', affected: 'Affected, fixing', fixed: 'Marked fixed' };
const CLOSING = new Set(['not_affected', 'fixed', 'risk_accepted']);
const ALL_PROJECTS = '*';
const decisionKey = (project, advisory, ecosystem, pkg) => [project, String(advisory).toUpperCase(), ecosystem ?? '', pkg].join('\u0000');
const closes = (d) => Boolean(d && CLOSING.has(d.status) && !d.expired);
function decisionLookup(list) {
  const by = new Map((list ?? []).map((d) => [decisionKey(d.project, d.advisory, d.ecosystem, d.package), d]));
  return (project, f) => by.get(decisionKey(project, f.id, f.ecosystem, f.package)) ?? by.get(decisionKey(ALL_PROJECTS, f.id, f.ecosystem, f.package)) ?? null;
}
/** A review deadline, as the day it was set for: stored as that day's end in UTC. */
const dueDate = (iso) => new Date(iso).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric', timeZone: 'UTC' });
function decisionChip(d) {
  const chip = el('span', `aff-dec is-${d.status}${d.expired ? ' is-expired' : ''}`, `${DECISION_LABEL[d.status] ?? d.status}${d.expired ? ' · expired' : ''}${d.project === ALL_PROJECTS ? ' · all projects' : ''}`);
  chip.title = [d.note, d.expiresAt ? `${d.expired ? 'Expired' : 'Review by'} ${dueDate(d.expiresAt)}` : ''].filter(Boolean).join('\n');
  return chip;
}

/* The status of a finding in triage: its decision, or none yet. */
const TRI_LABEL = { new: 'Needs triage', expired: 'Review due', under_investigation: 'Investigating', affected: 'Will fix', not_affected: 'Not affected', risk_accepted: 'Risk accepted', fixed: 'Marked fixed', mixed: 'Mixed' };
const TRI_ORDER = ['new', 'expired', 'under_investigation', 'affected', 'not_affected', 'risk_accepted', 'fixed'];
/** The choices in the panel and the row menu, in keyboard order. */
const OPTIONS = [
  ['affected', 'Will fix', 'Stays in the fix queue until the upgrade lands', '1'],
  ['not_affected', 'Not affected', 'Leaves the list, needs a reason', '2'],
  ['risk_accepted', 'Accept the risk', 'Hidden until a review date', '3'],
  ['under_investigation', 'Investigating', 'Stays open, labelled', '4'],
  ['fixed', 'Fixed', 'Leaves now; the next scan confirms', '5'],
  ['new', 'Needs triage', 'Clears the decision', '6'],
];
const JUSTIFICATIONS = [
  ['vulnerable_code_not_in_execute_path', 'Vulnerable code is never run'],
  ['vulnerable_code_not_present', 'Vulnerable code is not in our build'],
  ['component_not_present', 'Component is not actually present'],
  ['vulnerable_code_cannot_be_controlled_by_adversary', 'Attacker cannot reach or control it'],
  ['inline_mitigations_already_exist', 'Mitigated by our own controls'],
];
const statusOf = (d) => (!d ? 'new' : d.expired ? 'expired' : d.status);
function rowStatus(items) {
  const all = new Set(items.map((i) => statusOf(i.d)));
  return all.size === 1 ? [...all][0] : 'mixed';
}

/** Dotted versions compared part by part, numbers as numbers. */
function cmpVer(a, b) {
  const parts = (v) => String(v ?? '').replace(/^v/i, '').split(/[.+-]/).map((x) => (/^\d+$/.test(x) ? Number(x) : x));
  const x = parts(a);
  const y = parts(b);
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    const p = x[i] ?? 0;
    const q = y[i] ?? 0;
    if (p === q) continue;
    if (typeof p === 'number' && typeof q === 'number') return p - q;
    return String(p).localeCompare(String(q));
  }
  return 0;
}
/** The first listed fix above every installed version, else the highest one. */
function fixFor(f, versions = []) {
  const fixes = [...(f.fixedIn ?? [])].sort(cmpVer);
  if (!fixes.length) return null;
  const top = versions.filter(Boolean).sort(cmpVer).pop();
  return (top && fixes.find((v) => cmpVer(v, top) > 0)) || fixes[fixes.length - 1];
}

const sevOf = (f) => f.severity ?? 'unrated';
function exploitOf(f) {
  if (f.knownExploited || f.maturity === 'observed') return 'wild';
  if (f.maturity === 'weaponized' || f.maturity === 'public-exploit') return 'code';
  if (f.maturity === 'proof-of-concept') return 'poc';
  return 'none';
}
const isExploitable = (f) => exploitOf(f) !== 'none';
const findingRisk = (f) => (3 - X_ORDER.indexOf(exploitOf(f))) * 1000 + (4 - SEV_ORDER.indexOf(sevOf(f))) * 100 + (f.cvss ?? 0) + Math.min(f.epss ?? 0, 99) / 100;

/** A word for a shell, quoted unless it is plainly safe: package names come from lockfiles. */
const shellWord = (s) => (/^[\w@./:+=^~-]+$/.test(String(s)) ? String(s) : `'${String(s).replace(/'/g, `'\\''`)}'`);

/**
 * The command that moves one package to a version, in its ecosystem's own
 * tool. A transitive npm package is updated in place rather than installed,
 * which would make it a direct dependency.
 */
function fixCommand(eco, pkg, to, { direct } = {}) {
  switch (eco) {
    case 'npm':
      return direct === false ? `npm update ${shellWord(pkg)}` : `npm install ${shellWord(`${pkg}@${to}`)}`;
    case 'PyPI':
      return `pip install ${shellWord(`${pkg}==${to}`)}`;
    case 'Go':
      return `go get ${shellWord(`${pkg}@${String(to).startsWith('v') ? to : `v${to}`}`)}`;
    case 'crates.io':
      return `cargo update -p ${shellWord(pkg)} --precise ${shellWord(to)}`;
    case 'RubyGems':
      return `bundle update ${shellWord(pkg)}`;
    case 'NuGet':
      return `dotnet add package ${shellWord(pkg)} --version ${shellWord(to)}`;
    case 'Packagist':
      return `composer require ${shellWord(`${pkg}:^${to}`)}`;
    default:
      return `# ${eco ? `${eco}: ` : ''}upgrade ${pkg} to ${to}`;
  }
}

/** Several upgrades as one paste: one install per tool where the tool takes many. */
function fixCommands(ups) {
  const npm = ups.filter((u) => u.eco === 'npm' && u.direct !== false);
  const pip = ups.filter((u) => u.eco === 'PyPI');
  const lines = [];
  if (npm.length) lines.push(`npm install ${npm.map((u) => shellWord(`${u.pkg}@${u.to}`)).join(' ')}`);
  if (pip.length) lines.push(`pip install ${pip.map((u) => shellWord(`${u.pkg}==${u.to}`)).join(' ')}`);
  for (const u of ups) if (!npm.includes(u) && !pip.includes(u)) lines.push(fixCommand(u.eco, u.pkg, u.to, u));
  return lines.join('\n');
}

/** Why a finding, or a package's findings, rank where they do: the signals, worst first. */
function reasonsOf(fs) {
  const out = [];
  const xs = fs.map(exploitOf);
  if (fs.some((f) => f.knownExploited)) out.push(['In CISA KEV', 'crit']);
  else if (xs.includes('wild')) out.push(['Exploited in the wild', 'crit']);
  if (xs.includes('code')) out.push(['Public exploit', 'high']);
  else if (xs.includes('poc')) out.push(['Proof of concept', 'med']);
  const epss = Math.max(-1, ...fs.map((f) => (Number.isFinite(f.epss) ? f.epss : -1)));
  if (epss >= 0) out.push([`EPSS ${epss >= 10 ? Math.round(epss) : epss < 0.1 ? '<0.1' : epss.toFixed(1)}%`, epss >= 10 ? 'high' : 'quiet', 'Chance of exploitation in the next 30 days (FIRST EPSS)']);
  if (fs.some((f) => f.direct === true)) out.push(['Direct dependency', 'quiet']);
  else {
    const via = fs.find((f) => f.via)?.via;
    if (via) out.push([`Via ${via}`, 'quiet', 'A transitive dependency: this package pulls it in']);
    else if (fs.some((f) => f.direct === false)) out.push(['Transitive', 'quiet']);
  }
  return out;
}
function reasonChips(list) {
  const box = el('span', 'fq-why');
  for (const [text, tone, title] of list) {
    const chip = el('span', `fq-sig is-${tone}`, text);
    if (title) chip.title = title;
    box.append(chip);
  }
  return box;
}

/** Copy to the clipboard, and say so on the button for a moment. */
async function copyFrom(button, text, label = button.textContent) {
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = 'Copied';
  } catch {
    button.textContent = 'Copy failed';
  }
  setTimeout(() => (button.textContent = label), 1600);
}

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
function analyse(scans, index, decisionFor = () => null) {
  const F = index.findings ?? [];
  const decided = [];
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
    // A finding someone has closed (not affected, risk accepted, fixed) leaves
    // the open set and every count built on it; it is listed under Decided.
    const all = [...open].map(([fi, st]) => ({ f: F[fi], project: name, ...st, d: decisionFor(name, F[fi]) }));
    const items = all.filter((o) => !closes(o.d));
    decided.push(...all.filter((o) => closes(o.d)));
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
  return { projects, open: projects.flatMap((p) => p.open), fixed, decided, events, delta };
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
  const [loaded, idx, dec] = await Promise.all([loadAllScans(), api('/scans/findings'), api('/decisions')]);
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

  let decisionFor = decisionLookup(dec.ok ? dec.payload.decisions : []);
  let A = analyse(scans, index, decisionFor);

  // What watches the projects between scans; drawn once it arrives.
  let W = null;
  const wantMonitoring = location.hash === '#monitoring';
  api('/watch').then((r) => {
    if (!r.ok) return;
    W = r.payload;
    if (state.view === 'findings' || state.view === 'projects') render();
  });

  /** How a project is checked without anyone opening it: hourly, on push, on every CI run. */
  function watchOf(p) {
    if (!W) return [];
    const ways = [];
    const name = p.name.toLowerCase();
    if (W.hourly?.on && (W.hourly.projects ?? []).includes(p.name)) ways.push('hourly');
    if ((W.push?.repos ?? []).some((r) => name.startsWith(`${r.toLowerCase()}/`))) ways.push('on push');
    if (p.latest.source === 'action' && !isStale(p)) ways.push('every CI run');
    return ways;
  }
  const watchText = (ways) => (ways.length ? `${ways[0][0].toUpperCase()}${ways[0].slice(1)}${ways.slice(1).map((w) => ` + ${w}`).join('')}` : 'Not watched');

  /** After a decision is saved or cleared: read them again and redraw. */
  async function refreshDecisions() {
    const r = await api('/decisions');
    if (r.ok) decisionFor = decisionLookup(r.payload.decisions);
    A = analyse(scans, index, decisionFor);
    render();
  }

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
    // A link to one finding (f=) opens the inbox it is decided in; else the fix queue.
    fstatus: { fix: 'fix', action: 'action', triage: 'action', fixed: 'resolved', resolved: 'resolved', decided: 'decided', all: 'all' }[params.get('status')] ?? (params.get('f') ? 'action' : 'fix'),
    ftri: set('tri'),
    fgroup: params.get('group') === 'package' ? 'package' : '',
    fsort: ['age', 'projects'].includes(params.get('fsort')) ? params.get('fsort') : 'priority',
    focus: params.get('f') ?? '',
    fq: params.get('fq') ?? '',
    fsev: set('sev'),
    fx: set('x'),
    feco: set('feco'),
    fproj: set('fproj'),
    fpage: Math.max(Number.parseInt(params.get('fpage'), 10) || 1, 1),
    // projects
    pq: params.get('pq') ?? '',
    pstatus: ['exposed', 'clean', 'stale', 'watched', 'unwatched'].includes(params.get('pstatus')) ? params.get('pstatus') : 'all',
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

  function url() {
    const q = new URLSearchParams();
    if (state.view !== 'overview') q.set('view', state.view);
    const put = (k, v, skip) => {
      if (v && v !== skip) q.set(k, v);
    };
    if (state.view === 'overview') put('period', String(state.period), '30');
    if (state.view === 'findings') {
      put('status', state.fstatus, 'fix');
      put('tri', [...state.ftri].join(','));
      put('group', state.fgroup);
      put('fsort', state.fsort, 'priority');
      put('f', state.focus);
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
      stat('Open findings', A.open.length, `${plural(groups.length, 'advisory', 'advisories')} across ${plural(A.projects.length, 'project')}`, '', () => go('findings', { fstatus: 'action', fpage: 1 })),
      stat('Exploitable', xs.length, wild ? `${wild} exploited in the wild` : 'with exploit code or a PoC', xs.length ? 'crit' : 'low', xs.length ? () => go('findings', { fstatus: 'action', fx: new Set(['wild', 'code', 'poc']), fpage: 1 }) : null),
      stat('Critical & high', critHigh, `${crit} critical`, critHigh ? 'high' : 'low', critHigh ? () => go('findings', { fstatus: 'action', fsev: new Set(['critical', 'high']), fpage: 1 }) : null),
      stat('Exposed projects', `${exposed}/${A.projects.length}`, `${A.projects.length - exposed} clean`, exposed ? 'high' : 'low', exposed ? () => go('projects', { pstatus: 'exposed' }) : null),
      stat(`Fixed · ${per}`, fixedP, `${newP} new in the same ${per}`, fixedP ? 'low' : '', fixedP ? () => go('findings', { fstatus: 'resolved', fpage: 1 }) : null),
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
        onClick: () => go('findings', { fstatus: 'action', fsev: new Set([s]), fx: new Set(), fpage: 1 }),
      })),
    );
    bars(
      $('ov-exploit'),
      X_ORDER.map((k) => ({
        label: X_LABEL[k],
        n: A.open.filter((o) => exploitOf(o.f) === k).length,
        tone: X_TONE[k],
        onClick: () => go('findings', { fstatus: 'action', fx: new Set([k]), fsev: new Set(), fpage: 1 }),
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
    const ci = month.filter((s) => s.source === 'action' || s.source === 'app').length;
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
    kv('Automated, last 30 days', month.length ? `${Math.round((ci / month.length) * 100)}% of ${plural(month.length, 'scan')}` : 'No scans');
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

  const picked = new Set(); // advisory keys ticked for a decision on many
  const historyCache = new Map();
  let panelDraft = null; // the panel's form, kept across redraws: { for, status, just, note, exp, scope }
  let visible = []; // the rows on screen, in order, for J and K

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
  const itemMatches = (o, skip) => findingMatches(o.f, o.project, skip) && (skip === 'tri' || !state.ftri.size || state.ftri.has(statusOf(o.d)));

  /** What each tab lists: open findings, decided ones, both, or what went away. */
  function poolFor(view = state.fstatus) {
    if (view === 'resolved') return A.fixed;
    if (view === 'decided') return A.decided;
    if (view === 'all') return [...A.open, ...A.decided];
    return A.open;
  }

  /** The tab's rows: one per advisory, with every project it is in, or what went away, newest first. */
  function findingRows(skip) {
    const pool = poolFor();
    if (state.fstatus === 'resolved') return pool.filter((x) => findingMatches(x.f, x.project, skip)).sort((a, b) => b.at - a.at);
    const rows = groupOpen(pool.filter((o) => itemMatches(o, skip))).map((g) => ({ ...g, status: rowStatus(g.items) }));
    const order = {
      priority: (a, b) => findingRisk(b.f) - findingRisk(a.f) || a.first - b.first,
      age: (a, b) => a.first - b.first,
      projects: (a, b) => b.items.length - a.items.length || findingRisk(b.f) - findingRisk(a.f),
    };
    return rows.sort(order[state.fsort] ?? order.priority);
  }

  /** Rows grouped by package: one upgrade usually closes every advisory in it. */
  function packageGroups(rows) {
    const by = new Map();
    for (const r of rows) {
      const k = `${r.f.ecosystem ?? ''}:${r.f.package}`;
      if (!by.has(k)) by.set(k, { key: k, f: r.f, rows: [] });
      by.get(k).rows.push(r);
    }
    return [...by.values()]
      .map((g) => {
        const fixes = g.rows.map((r) => fixFor(r.f, r.versions));
        const known = fixes.filter(Boolean).sort(cmpVer);
        return {
          ...g,
          versions: [...new Set(g.rows.flatMap((r) => r.versions))],
          target: known.pop() ?? null,
          unfixed: fixes.filter((x) => !x).length,
          projects: [...new Set(g.rows.flatMap((r) => r.items.map((i) => i.project)))],
          risk: Math.max(...g.rows.map((r) => findingRisk(r.f))),
          worst: SEV_ORDER.find((s) => g.rows.some((r) => sevOf(r.f) === s)) ?? 'unrated',
        };
      })
      .sort((a, b) => b.risk - a.risk || b.rows.length - a.rows.length);
  }

  /** A row anywhere in the account, for the panel: the tab's own first, else open and decided together. */
  function rowFor(key, rows) {
    const here = rows.find((r) => r.f.key === key);
    if (here) return here;
    const all = groupOpen([...A.open, ...A.decided].filter((o) => o.f.key === key));
    return all.length ? { ...all[0], status: rowStatus(all[0].items) } : null;
  }

  const sevCvss = (f) => el('span', `pill sm pill-${SEV_TONE[sevOf(f)]}`, Number.isFinite(f.cvss) ? `${SEV_LABEL[sevOf(f)]} ${f.cvss.toFixed(1)}` : SEV_LABEL[sevOf(f)]);

  /** One menu, three facts and a filter: a checkbox list in a drop-down. */
  function fxFacet(id, values, chosen, counts, labelFor, dotFor) {
    const box = $(id);
    box.replaceChildren(
      ...values.map((v) => {
        const label = el('label', 'chk');
        const input = Object.assign(document.createElement('input'), { type: 'checkbox', checked: chosen.has(v) });
        input.addEventListener('change', () => {
          if (input.checked) chosen.add(v);
          else chosen.delete(v);
          state.fpage = 1;
          render();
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
    if (!values.length) box.append(el('p', 'fx-pop-empty faint', 'Nothing to filter by here.'));
    const menu = box.closest('details');
    menu.classList.toggle('is-on', chosen.size > 0);
    $(`${id}-val`).textContent = chosen.size === 1 ? labelFor([...chosen][0]) : chosen.size ? String(chosen.size) : '';
  }

  function statusButton(row, items = row.items) {
    const st = items === row.items ? row.status : rowStatus(items);
    const b = el('button', `fx-st is-${st}`);
    b.type = 'button';
    b.append(el('i', `fx-dot is-${st}`), document.createTextNode(TRI_LABEL[st]));
    const d = items.find((i) => i.d)?.d;
    const tip = [];
    if (d) {
      if (d.project === ALL_PROJECTS) tip.push('Decided for every project');
      if (d.expiresAt) tip.push(`${d.expired ? 'Review was due' : 'Review by'} ${dueDate(d.expiresAt)}`);
      if (d.note) tip.push(d.note);
    }
    b.title = tip.join('\n') || 'Set a status';
    b.setAttribute('aria-haspopup', 'menu');
    b.setAttribute('aria-label', `Status of ${row.f.id} in ${row.f.package}${items.length === 1 && row.items.length > 1 ? `, ${items[0].project}` : ''}: ${TRI_LABEL[st]}. Change it`);
    if (!row.f.ecosystem) {
      // A decision names one package in one ecosystem; without it, none can apply.
      b.disabled = true;
      b.title = 'This finding has no ecosystem recorded, so it cannot be decided here.';
    }
    b.addEventListener('click', (event) => {
      event.stopPropagation();
      openRowMenu(b, row, items);
    });
    return b;
  }

  function findingRow(r) {
    const tr = el('tr', 'fx-row');
    tr.dataset.key = r.f.key;
    tr.classList.toggle('is-focus', state.focus === r.f.key && !picked.size);
    tr.classList.toggle('is-picked', picked.has(r.f.key));
    const box = Object.assign(document.createElement('input'), { type: 'checkbox', checked: picked.has(r.f.key), disabled: !r.f.ecosystem });
    box.setAttribute('aria-label', `Select ${r.f.id} in ${r.f.package}`);
    box.addEventListener('click', (event) => event.stopPropagation());
    box.addEventListener('change', () => togglePick([r.f.key], box.checked));
    const pick = el('td', 'c-pick');
    pick.append(box);
    const sev = el('td', 'c-sev');
    sev.append(sevCvss(r.f));
    const st = el('td', 'c-st');
    st.append(statusButton(r));
    const fix = el('td', 'c-fix');
    const fv = fixFor(r.f, r.versions);
    fix.append(fv ? el('span', 'mono ff-fix', `→ ${fv}`) : el('span', 'faint', 'No fix yet'));
    const proj = el('td', 'r mono c-n', String(r.items.length));
    proj.title = r.items.map((i) => i.project).join('\n');
    const age = Date.now() - r.first;
    const open = el('td', `r mono c-age${age > 30 * DAY ? ' t-high' : ''}`, duration(age));
    open.title = `First seen ${fullDate(new Date(r.first).toISOString())}`;
    tr.append(pick, findingCell(r.f, r.versions), sev, exploitCell(r.f), st, fix, proj, open);
    tr.addEventListener('click', (event) => {
      if (event.target.closest('a, button, input, label')) return;
      if (event.shiftKey || event.metaKey || event.ctrlKey) togglePick([r.f.key], !picked.has(r.f.key));
      else focusRow(r.f.key);
    });
    return tr;
  }

  function groupRow(g) {
    const tr = el('tr', 'fx-grp');
    const td = el('td');
    td.colSpan = 8;
    const keys = g.rows.filter((r) => r.f.ecosystem).map((r) => r.f.key);
    const box = Object.assign(document.createElement('input'), { type: 'checkbox', checked: keys.length > 0 && keys.every((k) => picked.has(k)), disabled: !keys.length });
    box.indeterminate = !box.checked && keys.some((k) => picked.has(k));
    box.setAttribute('aria-label', `Select every finding in ${g.f.package}`);
    box.addEventListener('change', () => togglePick(keys, box.checked));
    const line = el('div', 'fx-grp-line');
    const name = el('span', 'mono fx-grp-name', g.f.package);
    if (g.versions.length) name.append(el('span', 'faint', `@${g.versions.slice(0, 2).join(', ')}${g.versions.length > 2 ? ` +${g.versions.length - 2}` : ''}`));
    line.append(box, name);
    if (g.target) line.append(el('span', 'mono ff-fix', `→ ${g.target}`));
    const n = g.rows.length;
    const what = g.target
      ? `${g.unfixed ? `fixes ${n - g.unfixed} of ${n}` : `fixes ${plural(n, 'advisory', 'advisories')}`}`
      : `${plural(n, 'advisory', 'advisories')}, no fix yet`;
    const where = el('span', 'faint fx-grp-what', `${what} · ${g.projects.length === 1 ? g.projects[0] : `in ${g.projects.length} projects`}`);
    where.title = g.projects.join('\n');
    line.append(where);
    line.append(el('span', 'spacer'));
    line.append(el('span', `pill sm pill-${SEV_TONE[g.worst]}`, SEV_LABEL[g.worst]));
    td.append(line);
    tr.append(td);
    return tr;
  }

  function resolvedRow(r) {
    const tr = el('tr', 'ff-row');
    const sev = el('td');
    sev.append(sevCvss(r.f));
    const proj = el('td', 'scans-project c-proj');
    proj.append(fileLink(r.project, `/scans/${r.scanId}`));
    const when = el('td', 'r scans-when', ago(new Date(r.at).toISOString()));
    when.title = fullDate(new Date(r.at).toISOString());
    tr.append(findingCell(r.f, [r.version]), sev, proj, when, el('td', 'r mono c-age', duration(r.at - r.first)));
    clickableRow(tr, `/scans/${r.scanId}`);
    return tr;
  }

  function togglePick(keys, on) {
    for (const k of keys) {
      if (on) picked.add(k);
      else picked.delete(k);
    }
    panelDraft = null;
    renderFindings();
  }

  function focusRow(key, { scroll = true } = {}) {
    if (state.focus !== key) panelDraft = null;
    state.focus = key;
    picked.clear();
    history.replaceState(null, '', url());
    renderFindings();
    if (scroll) document.querySelector(`.fx-row[data-key="${CSS.escape(key)}"]`)?.scrollIntoView({ block: 'nearest' });
  }

  function closePanel() {
    state.focus = '';
    panelDraft = null;
    picked.clear();
    history.replaceState(null, '', url());
    renderFindings();
  }

  function move(step) {
    if (!visible.length) return;
    const at = visible.indexOf(state.focus);
    const next = at === -1 ? (step > 0 ? 0 : visible.length - 1) : Math.min(Math.max(at + step, 0), visible.length - 1);
    focusRow(visible[next]);
  }

  /* ---------- the fix queue: open findings as upgrades ---------- */

  /** The open findings as upgrades, one per package: fixable first, then the most risk closed. */
  function queueGroups(rows = findingRows()) {
    return packageGroups(rows).sort((a, b) => Number(Boolean(b.target)) - Number(Boolean(a.target)) || b.risk - a.risk || b.rows.length - a.rows.length);
  }
  const upgradeOf = (g) => ({ eco: g.f.ecosystem, pkg: g.f.package, to: g.target, direct: g.rows.some((r) => r.f.direct === true) ? true : g.rows.some((r) => r.f.direct === false) ? false : undefined });

  /** Open the inbox on this finding. */
  function decide(key) {
    Object.assign(state, { fstatus: 'action', focus: key, fpage: 1, ftri: new Set() });
    picked.clear();
    panelDraft = null;
    history.pushState(null, '', url());
    render();
    document.querySelector(`.fx-row[data-key="${CSS.escape(key)}"]`)?.scrollIntoView({ block: 'nearest' });
  }

  function queueRow(g, rank) {
    const tr = el('tr', 'fq-row');
    const up = el('td', 'fq-up');
    const line = el('div', 'fq-up-line');
    line.append(el('span', 'mono fq-pkg', g.f.package));
    const from = g.versions.slice(0, 2).join(', ') + (g.versions.length > 2 ? ` +${g.versions.length - 2}` : '');
    if (from) line.append(el('span', 'mono faint', from));
    if (g.target) line.append(el('span', 'faint', '→'), el('span', 'mono ff-fix', g.target));
    up.append(line);
    const ids = g.rows.map((r) => r.f.id);
    up.append(el('div', 'cell-note mono', `${g.f.ecosystem ?? ''} · ${ids.slice(0, 2).join(', ')}${ids.length > 2 ? ` +${ids.length - 2}` : ''}`));

    const fixes = el('td', 'c-fixes');
    const box = el('span', 'fq-fixes');
    for (const s of SEV_ORDER) {
      const n = g.rows.filter((r) => sevOf(r.f) === s).length;
      if (n) box.append(el('span', `pill sm pill-${SEV_TONE[s]}`, `${n} ${SEV_LABEL[s].toLowerCase()}`));
    }
    fixes.append(box);
    if (g.target && g.unfixed) fixes.append(el('div', 'cell-note', `${g.unfixed} not fixed by it`));

    const why = el('td', 'fq-why-cell');
    const reasons = reasonsOf(g.rows.map((r) => r.f));
    if (!g.target) reasons.push(['No fixed version yet', 'med']);
    why.append(reasons.length ? reasonChips(reasons) : el('span', 'faint', SEV_LABEL[g.worst]));

    const where = el('td', 'c-where');
    where.append(el('span', null, g.projects.length === 1 ? g.projects[0].split('/').slice(-2).join('/') : plural(g.projects.length, 'project')));
    where.title = g.projects.join('\n');

    const act = el('td', 'r c-act');
    const acts = el('div', 'fq-acts');
    if (g.target) {
      const copy = el('button', 'btn2 sm', 'Copy fix');
      copy.type = 'button';
      const cmd = fixCommand(g.f.ecosystem, g.f.package, g.target, upgradeOf(g));
      copy.title = cmd;
      copy.addEventListener('click', (event) => {
        event.stopPropagation();
        copyFrom(copy, cmd, 'Copy fix');
      });
      acts.append(copy);
    }
    const dec = el('button', g.target ? 'link-btn' : 'btn2 sm', 'Decide');
    dec.type = 'button';
    dec.title = 'Open it in the triage inbox';
    dec.addEventListener('click', (event) => {
      event.stopPropagation();
      decide(g.rows[0].f.key);
    });
    acts.append(dec);
    act.append(acts);

    tr.append(el('td', 'r mono faint c-rank', String(rank)), up, fixes, why, where, act);
    tr.addEventListener('click', (event) => {
      if (event.target.closest('a, button, input')) return;
      decide(g.rows[0].f.key);
    });
    return tr;
  }

  function renderQueue() {
    const rows = findingRows();
    const groups = queueGroups(rows);
    const pages = Math.max(1, Math.ceil(groups.length / PAGE_SIZE));
    state.fpage = Math.min(state.fpage, pages);
    const start = (state.fpage - 1) * PAGE_SIZE;
    const page = groups.slice(start, start + PAGE_SIZE);
    chipBar(
      $('ff-showing'),
      groups.length ? `${start + 1}–${start + page.length} of ${plural(groups.length, 'upgrade')}, the most risk closed first` : 'Nothing to show',
      [
        ...(state.fq ? [[`“${state.fq}”`, () => (state.fq = '')]] : []),
        ...[...state.fsev].map((v) => [SEV_LABEL[v], () => state.fsev.delete(v)]),
        ...[...state.fx].map((v) => [X_LABEL[v], () => state.fx.delete(v)]),
        ...[...state.feco].map((v) => [v, () => state.feco.delete(v)]),
        ...[...state.fproj].map((v) => [v, () => state.fproj.delete(v)]),
      ],
      () => {
        state.fpage = 1;
        render();
      },
    );
    $('fq-rows').replaceChildren(...page.map((g, i) => queueRow(g, start + i + 1)));
    const card = $('fq-rows').closest('.fx-card');
    card.hidden = groups.length === 0;
    $('fq-none').hidden = groups.length > 0;
    $('fq-none-text').textContent = A.open.length ? 'No upgrades match these filters.' : 'Nothing is open. Every finding is fixed or decided, or every project came back clean.';

    const top = groups.filter((g) => g.target).slice(0, 3);
    const closes = top.reduce((n, g) => n + g.rows.length - g.unfixed, 0);
    $('fq-foot-text').textContent = top.length
      ? `${top.length === 1 ? 'The top upgrade closes' : `The top ${top.length} upgrades close`} ${closes} of ${plural(rows.length, 'open finding')}${rows.length ? ` (${Math.round((closes / rows.length) * 100)}%)` : ''}.`
      : 'No upgrade closes these yet: decide on them in the triage inbox.';
    const copyTop = $('fq-copy-top');
    copyTop.hidden = !top.length;
    copyTop.textContent = top.length === 1 ? 'Copy the top fix' : `Copy the top ${top.length} as one command`;
    copyTop.onclick = () => copyFrom(copyTop, fixCommands(top.map(upgradeOf)));
    pager($('fq-pager'), state.fpage, pages, (p) => {
      state.fpage = p;
      render();
      $('view-findings').scrollIntoView({ block: 'start' });
    });
  }

  /** The numbers over every tab, and what watches these projects. */
  function renderFindingsHead() {
    const open = groupOpen(A.open);
    const wild = open.filter((g) => exploitOf(g.f) === 'wild').length;
    const fixable = open.filter((g) => fixFor(g.f, g.versions)).length;
    const ups = packageGroups(open).filter((g) => g.target).length;
    const undecided = open.filter((g) => ['new', 'expired'].includes(rowStatus(g.items))).length;
    const week = A.fixed.filter((f) => f.at >= Date.now() - 7 * DAY).length;
    $('ff-kpis').replaceChildren(
      stat('Exploited in the wild', wild, wild ? 'open, fix these first' : 'none open', wild ? 'crit' : 'low', wild ? () => go('findings', { fstatus: 'fix', fx: new Set(['wild']), fsev: new Set(), fpage: 1 }) : null),
      stat('Fix available', fixable, ups ? `${plural(ups, 'upgrade')} close${ups === 1 ? 's' : ''} them` : 'no upgrade yet', fixable ? 'high' : '', fixable ? () => go('findings', { fstatus: 'fix', fx: new Set(), fsev: new Set(), fpage: 1 }) : null),
      stat('Needs a decision', undecided, 'not looked at yet', undecided ? 'med' : 'low', undecided ? () => go('findings', { fstatus: 'action', ftri: new Set(['new']), fpage: 1 }) : null),
      stat('Resolved this week', week, `${plural(A.fixed.length, 'fix', 'fixes')} in all`, week ? 'low' : '', week ? () => go('findings', { fstatus: 'resolved', fpage: 1 }) : null),
    );

    const box = $('ff-watch');
    if (!W || !A.projects.length) {
      box.hidden = true;
      return;
    }
    const n = A.projects.length;
    const watched = A.projects.filter((p) => watchOf(p).length).length;
    const parts = [];
    const hourly = A.projects.filter((p) => watchOf(p).includes('hourly')).length;
    const push = A.projects.filter((p) => watchOf(p).includes('on push')).length;
    const ci = A.projects.filter((p) => watchOf(p).includes('every CI run')).length;
    if (hourly) parts.push(`${hourly === n ? 'all' : hourly} matched against new advisories every hour${W.hourly.lastAt ? `, last ${ago(W.hourly.lastAt).toLowerCase()}` : ''}`);
    if (push) parts.push(`${plural(push, 'GitHub lockfile')} rescanned on push`);
    if (ci) parts.push(`${plural(ci, 'project')} checked on every CI run`);
    box.classList.toggle('is-on', watched > 0);
    box.classList.toggle('is-part', watched > 0 && watched < n);
    $('ff-watch-text').textContent = watched
      ? `Watching ${watched === n ? `all ${plural(n, 'project')}` : `${watched} of ${plural(n, 'project')}`} automatically: ${parts.join('; ')}.`
      : `Nothing checks these ${plural(n, 'project')} between scans: new advisories show up only when you scan again.`;
    box.hidden = false;
  }

  function renderFindings() {
    const resolved = state.fstatus === 'resolved';
    const queue = state.fstatus === 'fix';
    renderFindingsHead();
    $('ff-n-fix').textContent = String(packageGroups(groupOpen(A.open)).length);
    $('ff-n-action').textContent = String(groupOpen(A.open).length);
    $('ff-n-decided').textContent = String(groupOpen(A.decided).length);
    $('ff-n-resolved').textContent = String(A.fixed.length);
    for (const b of $('ff-status').querySelectorAll('button')) b.setAttribute('aria-selected', String(b.dataset.status === state.fstatus));

    const pool = poolFor();
    const count = (skip, valueOf) => {
      const m = new Map();
      for (const o of pool) {
        if (resolved ? !findingMatches(o.f, o.project, skip) : !itemMatches(o, skip)) continue;
        const v = valueOf(o);
        m.set(v, (m.get(v) ?? 0) + 1);
      }
      return m;
    };
    fxFacet('ff-sev', SEV_ORDER.filter((s) => s !== 'unrated' || pool.some((o) => sevOf(o.f) === 'unrated')), state.fsev, count('sev', (o) => sevOf(o.f)), (v) => SEV_LABEL[v], (v) => (SEV_TONE[v] === 'quiet' ? 'none' : SEV_TONE[v]));
    fxFacet('ff-x', X_ORDER, state.fx, count('x', (o) => exploitOf(o.f)), (v) => X_LABEL[v], (v) => X_TONE[v]);
    fxFacet('ff-tri', TRI_ORDER.filter((v) => pool.some((o) => statusOf(o.d) === v) || state.ftri.has(v)), state.ftri, count('tri', (o) => statusOf(o.d)), (v) => TRI_LABEL[v], null);
    fxFacet('ff-proj', [...new Set(pool.map((o) => o.project))].sort(), state.fproj, count('proj', (o) => o.project), (v) => v, null);
    fxFacet('ff-eco', [...new Set(pool.map((o) => o.f.ecosystem ?? ''))].filter(Boolean).sort(), state.feco, count('eco', (o) => o.f.ecosystem ?? ''), (v) => v, null);
    $('ff-tri').closest('details').hidden = resolved;
    if ($('ff-q').value !== state.fq) $('ff-q').value = state.fq;
    $('ff-group').value = state.fgroup;
    $('ff-sort').value = state.fsort;
    $('ff-group').disabled = resolved;
    $('ff-sort').disabled = resolved;
    const on = state.fsev.size + state.fx.size + state.feco.size + state.fproj.size + state.ftri.size + Boolean(state.fq);
    $('ff-reset').hidden = !on;

    $('ff-queue').hidden = !queue;
    $('ff-split').hidden = queue;
    $('ff-tri').closest('details').hidden = resolved || queue;
    $('ff-group').closest('label').hidden = queue;
    $('ff-sort').closest('label').hidden = queue;
    if (queue) {
      picked.clear();
      visible = [];
      document.body.classList.remove('fx-drawer-open');
      renderQueue();
      return [];
    }

    const rows = findingRows();
    if (!resolved) {
      const here = new Set(rows.map((r) => r.f.key));
      for (const k of [...picked]) if (!here.has(k)) picked.delete(k);
    } else picked.clear();

    const grouped = !resolved && state.fgroup === 'package';
    const units = grouped ? packageGroups(rows) : rows;
    const pages = Math.max(1, Math.ceil(units.length / PAGE_SIZE));
    state.fpage = Math.min(state.fpage, pages);
    const start = (state.fpage - 1) * PAGE_SIZE;
    const page = units.slice(start, start + PAGE_SIZE);

    const noun = resolved ? ['fix', 'fixes'] : grouped ? ['package', 'packages'] : ['finding', 'findings'];
    const order = resolved ? ', newest first' : grouped ? ', worst first' : { priority: ', most exploitable first', age: ', open longest first', projects: ', in most projects first' }[state.fsort];
    chipBar(
      $('ff-showing'),
      units.length ? `${start + 1}–${start + page.length} of ${plural(units.length, noun[0], noun[1])}${order}` : 'Nothing to show',
      [
        ...(state.fq ? [[`“${state.fq}”`, () => (state.fq = '')]] : []),
        ...[...state.fsev].map((v) => [SEV_LABEL[v], () => state.fsev.delete(v)]),
        ...[...state.fx].map((v) => [X_LABEL[v], () => state.fx.delete(v)]),
        ...[...state.ftri].map((v) => [TRI_LABEL[v], () => state.ftri.delete(v)]),
        ...[...state.feco].map((v) => [v, () => state.feco.delete(v)]),
        ...[...state.fproj].map((v) => [v, () => state.fproj.delete(v)]),
      ],
      () => {
        state.fpage = 1;
        render();
      },
    );

    const table = el('table', `t ws-table fx-table${resolved ? ' is-resolved' : ''}`);
    const head = el('tr');
    const th = (text, cls) => el('th', cls, text);
    if (resolved) head.append(th('Finding'), th('Severity'), th('Project', 'c-proj'), th('Resolved', 'r'), th('Took', 'r c-age'));
    else {
      const pageKeys = (grouped ? page.flatMap((g) => g.rows) : page).filter((r) => r.f.ecosystem).map((r) => r.f.key);
      const all = Object.assign(document.createElement('input'), { type: 'checkbox', checked: pageKeys.length > 0 && pageKeys.every((k) => picked.has(k)), disabled: !pageKeys.length });
      all.indeterminate = !all.checked && pageKeys.some((k) => picked.has(k));
      all.setAttribute('aria-label', 'Select every finding on this page');
      all.addEventListener('change', () => togglePick(pageKeys, all.checked));
      const c0 = el('th', 'c-pick');
      c0.append(all);
      head.append(c0, th('Finding'), th('Severity', 'c-sev'), th('Exploit', 'c-x'), th('Status', 'c-st'), th('Fix', 'c-fix'), th('Proj.', 'r c-n'), th('Open', 'r c-age'));
    }
    const thead = el('thead');
    thead.append(head);
    const tbody = el('tbody');
    if (resolved) tbody.append(...page.map(resolvedRow));
    else if (grouped) for (const g of page) tbody.append(groupRow(g), ...g.rows.map(findingRow));
    else tbody.append(...page.map(findingRow));
    table.append(thead, tbody);
    $('ff-list').replaceChildren(table);
    visible = resolved ? [] : (grouped ? page.flatMap((g) => g.rows) : page).map((r) => r.f.key);

    $('ff-none').hidden = rows.length > 0;
    $('ff-none-text').textContent = pool.length
      ? 'No findings match these filters.'
      : state.fstatus === 'decided'
        ? 'Nothing decided yet. Set a status on a finding, or tick several and decide on them together.'
        : resolved
          ? 'Nothing resolved yet. When a finding disappears from a project’s next complete scan, it shows up here.'
          : 'Nothing needs action. Every finding is decided, or every project came back clean.';
    $('ff-wrap').hidden = rows.length === 0;

    const fresh = rows.filter((r) => r.status === 'new').length;
    $('ff-foot-text').textContent = resolved
      ? `${plural(rows.length, 'finding')} resolved by an upgrade or a removal`
      : state.fstatus === 'action'
        ? `${rows.length} need action${fresh ? ` · ${fresh} not looked at yet` : ''}`
        : `${plural(rows.length, 'finding')}`;
    $('ff-foot').querySelector('.fx-keys').hidden = resolved;

    $('ff-bulk').hidden = picked.size === 0;
    $('ff-bulk-n').textContent = `${picked.size} selected`;
    $('ff-bulk-acts').replaceChildren(
      ...OPTIONS.filter(([v]) => v !== 'new').map(([v, label]) => {
        const b = el('button', null);
        b.type = 'button';
        b.append(el('i', `fx-dot is-${v}`), document.createTextNode(label));
        b.addEventListener('click', () => bulkQuick(v));
        return b;
      }),
    );

    pager($('ff-pager'), state.fpage, pages, (p) => {
      state.fpage = p;
      render();
      $('view-findings').scrollIntoView({ block: 'start' });
    });
    renderPanel(rows);
    return rows;
  }

  /* ---------- the panel: one finding, or many ---------- */

  const day = (n) => new Date(Date.now() + n * DAY).toISOString().slice(0, 10);

  /** A fresh form for these rows: what they share, else a blank one. */
  function draftFor(id, rows) {
    const ds = rows.flatMap((r) => r.items.map((i) => i.d)).filter(Boolean);
    const one = rows.length === 1 && ds.length && new Set(ds.map((d) => d.id)).size === 1 ? ds[0] : null;
    const status = rows.length === 1 ? rows[0].status : 'under_investigation';
    return {
      for: id,
      // Undecided: "Will fix" when an upgrade exists, else "Investigating".
      status: ['new', 'mixed', 'expired'].includes(status) ? (one?.status ?? (rows.length === 1 && fixFor(rows[0].f, rows[0].versions) ? 'affected' : 'under_investigation')) : status,
      just: one?.justification ?? 'vulnerable_code_not_in_execute_path',
      note: one?.note ?? '',
      exp: one?.expiresAt && !one.expired ? one.expiresAt.slice(0, 10) : day(90),
      scope: one && one.project !== ALL_PROJECTS ? 'each' : 'all',
    };
  }

  function renderPanel(rows) {
    const panel = $('ff-panel');
    const before = panel.dataset.for;
    const keep = panel.contains(document.activeElement) ? document.activeElement.dataset.field : null;
    let body = null;
    if (picked.size) {
      const chosen = rows.filter((r) => picked.has(r.f.key));
      const id = `many:${[...picked].sort().join(',')}`;
      if (panelDraft?.for !== id) panelDraft = { ...draftFor(id, chosen), status: panelDraft?.status && panelDraft.for.startsWith('many:') ? panelDraft.status : 'under_investigation' };
      body = manyPanel(chosen);
    } else if (state.focus && state.fstatus !== 'resolved') {
      const row = rowFor(state.focus, rows);
      if (row) {
        const id = `one:${row.f.key}`;
        if (panelDraft?.for !== id) panelDraft = draftFor(id, [row]);
        body = onePanel(row);
      }
    }
    panel.hidden = !body;
    $('ff-split').classList.toggle('has-panel', Boolean(body));
    document.body.classList.toggle('fx-drawer-open', Boolean(body));
    if (!body) {
      delete panel.dataset.for;
      return panel.replaceChildren();
    }
    panel.replaceChildren(...body);
    panel.dataset.for = panelDraft.for;
    // Keep the cursor where it was, but only while it is the same form.
    if (keep && before === panelDraft.for) panel.querySelector(`[data-field="${keep}"]`)?.focus();
  }

  function iconButton(label, text, onClick) {
    const b = el('button', 'fx-icon', text);
    b.type = 'button';
    b.setAttribute('aria-label', label);
    b.title = label;
    b.addEventListener('click', onClick);
    return b;
  }

  function onePanel(row) {
    const f = row.f;
    const head = el('div', 'fx-p-head');
    const link = advisoryLink(f.id);
    link.textContent = `${f.id} ↗`;
    link.classList.add('mono');
    const at = visible.indexOf(f.key);
    const prev = iconButton('Previous finding (K)', '↑', () => move(-1));
    const next = iconButton('Next finding (J)', '↓', () => move(1));
    prev.disabled = at <= 0;
    next.disabled = at === -1 || at >= visible.length - 1;
    head.append(link, el('span', 'spacer'), prev, next, iconButton('Close (Esc)', '✕', closePanel));

    const title = el('div');
    const h = el('h2', 'fx-p-title mono', f.package);
    if (row.versions.length) h.append(el('span', 'faint', `@${row.versions.join(', ')}`));
    title.append(h);
    if (f.summary) title.append(el('p', 'fx-p-sum', f.summary));

    const pills = el('div', 'fx-p-pills');
    pills.append(sevCvss(f));
    const x = exploitOf(f);
    pills.append(el('span', `pill sm pill-${x === 'none' ? 'quiet' : X_TONE[x]}`, X_LABEL[x]));
    if (f.knownExploited) pills.append(el('span', 'pill sm pill-crit', 'In CISA KEV'));

    const fv = fixFor(f, row.versions);
    const facts = el('div', 'fx-p-facts');
    const fact = (label, value, cls) => {
      const d = el('div', 'fx-fact');
      d.append(el('span', null, label), el('strong', cls, value));
      return d;
    };
    facts.append(
      fact('Installed', row.versions.join(', ') || '?', 'mono t-high'),
      fact('Fixed in', fv ?? 'No fix yet', fv ? 'mono t-low' : 'faint'),
      fact('Open for', duration(Date.now() - row.first), ''),
    );
    if (f.fixedIn?.length > 1) facts.lastChild.previousSibling.title = `Fixed in ${f.fixedIn.join(', ')}`;

    const why = el('section', 'fx-p-sec');
    const reasons = reasonsOf([f]);
    if (!fv) reasons.push(['No fixed version yet', 'med']);
    if (reasons.length) why.append(el('div', 'lbl', 'Why it ranks here'), reasonChips(reasons));

    let fixBox = null;
    if (fv) {
      fixBox = el('section', 'fx-p-sec fx-fixbox');
      const cmd = fixCommand(f.ecosystem, f.package, fv, { direct: f.direct });
      const top = el('div', 'fx-fixbox-top');
      top.append(el('div', 'lbl', 'The fix'));
      const copy = el('button', 'btn2 sm', 'Copy fix');
      copy.type = 'button';
      copy.addEventListener('click', () => copyFrom(copy, cmd, 'Copy fix'));
      top.append(copy);
      fixBox.append(top, el('pre', 'fx-p-code mono', cmd));
      if (f.direct === false) fixBox.append(el('p', 'fx-p-help', `${f.via ? `${f.via} pulls it in` : 'It is a transitive dependency'}. If the update leaves it below ${fv}, upgrade ${f.via ?? 'the package that needs it'} or pin it with an override.`));
      else fixBox.append(el('p', 'fx-p-help', 'The next scan moves it to Resolved by itself.'));
    }

    const projects = [...new Set(row.items.map((i) => i.project))];
    const form = decisionForm([row], {
      scopeLabels: projects.length === 1 ? [`Only ${projects[0]}`, 'Every project, and new ones'] : [`These ${projects.length} projects only`, 'Every project, and new ones'],
      primary: 'Save and next',
      secondary: 'Save',
    });

    const where = el('section', 'fx-p-sec');
    where.append(el('div', 'lbl', `In ${plural(projects.length, 'project')}`));
    for (const i of [...row.items].sort((a, b) => a.first - b.first)) {
      const line = el('div', 'fx-where');
      const name = el('span', 'fx-where-name');
      name.append(fileLink(i.project, `/scans/${i.scanId}`));
      line.append(name, el('span', 'mono faint', `@${i.version || '?'}`), el('span', 'faint', `since ${shortDate(i.first)}`));
      if (row.items.length > 1) line.append(statusButton(row, [i]));
      where.append(line);
    }

    const hist = el('section', 'fx-p-sec fx-hist');
    hist.append(el('div', 'lbl', 'History'));
    const list = el('div', 'fx-hist-list');
    hist.append(list);
    const seen = row.items.map((i) => ({ t: i.first, text: `Found in ${i.project}` }));
    const paint = (events) => {
      const mine = events.filter((e) => e.package === f.package && (e.ecosystem ?? '') === (f.ecosystem ?? ''));
      const all = [
        ...seen,
        ...mine.map((e) => ({
          t: Date.parse(e.at),
          text: `${e.status ? `Marked ${(TRI_LABEL[e.status] ?? e.status).toLowerCase()}` : 'Decision cleared'}${e.project === ALL_PROJECTS ? ' for every project' : e.project ? ` in ${e.project}` : ''}${e.expires_at ? `, review by ${dueDate(e.expires_at)}` : ''}`,
          note: e.note,
        })),
      ].sort((a, b) => b.t - a.t);
      list.replaceChildren(
        ...all.slice(0, 12).map((e) => {
          const d = el('div', 'fx-hist-item');
          d.append(el('span', 'fx-hist-when', shortDate(e.t)), el('span', null, e.text));
          if (e.note) d.append(el('span', 'fx-hist-note', e.note));
          return d;
        }),
      );
    };
    paint([]);
    loadHistory(f.id).then((events) => {
      if (list.isConnected) paint(events);
    });

    return [head, title, pills, facts, ...(why.childElementCount ? [why] : []), ...(fixBox ? [fixBox] : []), form, where, hist];
  }

  function manyPanel(rows) {
    const head = el('div', 'fx-p-head');
    head.append(el('h2', 'fx-p-title', `${plural(rows.length, 'finding')} selected`), el('span', 'spacer'), iconButton('Clear the selection (Esc)', '✕', closePanel));
    const list = el('div', 'fx-p-picked');
    for (const r of rows.slice(0, 8)) {
      const line = el('div', 'fx-p-pick');
      line.append(el('span', 'mono fx-id', r.f.id), el('span', 'mono faint', r.f.package), el('span', 'spacer'), el('span', `t-${SEV_TONE[sevOf(r.f)]}`, SEV_LABEL[sevOf(r.f)]));
      list.append(line);
    }
    if (rows.length > 8) list.append(el('div', 'faint small', `and ${rows.length - 8} more`));
    const form = decisionForm(rows, {
      scopeLabels: ['Only the projects they are in now', 'Every project, and new ones'],
      primary: `Apply to ${rows.length}`,
    });
    const out = [head, list, form];

    // The upgrades that would close them, one per package.
    const ups = new Map();
    for (const r of rows) {
      const fv = fixFor(r.f, r.versions);
      if (!fv) continue;
      const k = `${r.f.ecosystem}:${r.f.package}`;
      const was = ups.get(k);
      if (!was || cmpVer(fv, was.to) > 0) ups.set(k, { name: r.f.package, to: fv, n: (was?.n ?? 0) + 1 });
      else was.n += 1;
    }
    if (ups.size) {
      const sec = el('section', 'fx-p-sec');
      const lines = [...ups.values()].map((u) => `${u.name} → ${u.to}`);
      const closesAll = [...ups.values()].reduce((n, u) => n + u.n, 0) === rows.length;
      sec.append(
        el('div', 'lbl', 'Or fix them'),
        el('p', 'fx-p-help', `${plural(ups.size, 'upgrade')} ${closesAll ? `close${ups.size === 1 ? 's' : ''} all ${rows.length}` : `close${ups.size === 1 ? 's' : ''} some of them`}. The next scan moves them to Resolved by itself.`),
        el('pre', 'fx-p-code mono', lines.join('\n')),
      );
      const copy = el('button', 'btn2 sm', 'Copy upgrade list');
      copy.type = 'button';
      copy.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(lines.join('\n'));
          copy.textContent = 'Copied';
        } catch {
          copy.textContent = 'Copy failed';
        }
        setTimeout(() => (copy.textContent = 'Copy upgrade list'), 1600);
      });
      sec.append(copy);
      out.push(sec);
    }
    return out;
  }

  /** The decision form, for one finding or many: status, the fields it needs, where it applies, save. */
  function decisionForm(rows, { scopeLabels, primary, secondary }) {
    const draft = panelDraft;
    const sec = el('form', 'fx-p-sec fx-decide');
    sec.noValidate = true;
    const top = el('div', 'fx-decide-top');
    top.append(el('div', 'lbl', rows.length > 1 ? `Decision for all ${rows.length}` : 'Your decision'));
    if (rows.length === 1 && rows[0].status !== 'new') {
      const now = el('span', 'fx-now');
      now.append('Now: ', el('span', `fx-st-text is-${rows[0].status}`, TRI_LABEL[rows[0].status]));
      top.append(now);
    }
    sec.append(top);

    const grid = el('div', 'fx-opts');
    grid.setAttribute('role', 'radiogroup');
    grid.setAttribute('aria-label', 'Status');
    for (const [v, label, help, key] of OPTIONS) {
      if (v === 'new' && rows.every((r) => r.status === 'new')) continue;
      const b = el('button', 'fx-opt');
      b.type = 'button';
      b.setAttribute('role', 'radio');
      b.setAttribute('aria-checked', String(draft.status === v));
      b.dataset.field = `opt-${v}`;
      const t = el('b');
      t.append(el('i', `fx-dot is-${v}`), document.createTextNode(label), el('kbd', null, key));
      b.append(t, el('span', null, help));
      b.addEventListener('click', () => {
        draft.status = v;
        renderPanel(findingRows());
      });
      grid.append(b);
    }
    sec.append(grid);

    const field = (label, control, hint) => {
      const w = el('label', 'fx-field');
      w.append(el('span', null, label), control);
      if (hint) w.append(el('span', 'fx-hint', hint));
      return w;
    };
    if (draft.status === 'not_affected') {
      const sel = el('select', 'in');
      sel.dataset.field = 'just';
      for (const [v, label] of JUSTIFICATIONS) sel.append(Object.assign(el('option', null, label), { value: v }));
      sel.value = draft.just;
      sel.addEventListener('change', () => (draft.just = sel.value));
      sec.append(field('Why it does not affect you', sel));
    }
    if (draft.status !== 'new') {
      const note = el('textarea', 'in');
      note.rows = 2;
      note.maxLength = 2000;
      note.dataset.field = 'note';
      note.value = draft.note;
      note.placeholder = draft.status === 'risk_accepted' ? 'What makes this acceptable for now' : 'What you checked';
      note.addEventListener('input', () => (draft.note = note.value));
      sec.append(field(draft.status === 'risk_accepted' ? 'Why is the risk acceptable?' : 'Note (optional)', note));
    }
    if (draft.status === 'risk_accepted') {
      const row = el('div', 'fx-row2');
      const date = Object.assign(el('input', 'in mono'), { type: 'date', value: draft.exp, min: day(1), max: day(365) });
      date.dataset.field = 'exp';
      date.addEventListener('change', () => {
        draft.exp = date.value;
        renderPanel(findingRows());
      });
      const quick = el('div', 'fx-quick');
      for (const [n, label] of [[30, '30 d'], [90, '90 d'], [365, '1 yr']]) {
        const b = el('button', `fx-chip${draft.exp === day(n) ? ' is-on' : ''}`, label);
        b.type = 'button';
        b.addEventListener('click', () => {
          draft.exp = day(n);
          renderPanel(findingRows());
        });
        quick.append(b);
      }
      row.append(field('Review again by', date), field('Quick pick', quick));
      sec.append(row);
      if (draft.exp) sec.append(el('p', 'fx-p-help fx-box', `${rows.length > 1 ? 'They come' : 'It comes'} back to Needs action on ${dueDate(`${draft.exp}T23:59:59Z`)}. Enterprise alerts flag sooner any that are added to CISA KEV or get a public exploit.`));
    }
    if (draft.status !== 'new') {
      const scope = el('fieldset', 'fx-scope');
      scope.append(el('legend', null, 'Applies to'));
      for (const [v, label] of [['each', scopeLabels[0]], ['all', scopeLabels[1]]]) {
        const l = el('label');
        const r = Object.assign(document.createElement('input'), { type: 'radio', name: 'fx-scope', checked: draft.scope === v });
        r.addEventListener('change', () => (draft.scope = v));
        l.append(r, document.createTextNode(label));
        scope.append(l);
      }
      sec.append(scope);
    } else sec.append(el('p', 'fx-p-help', rows.length > 1 ? 'Clears every decision on them: they all need triage again.' : 'Clears the decision: it needs triage again.'));

    const msg = el('p', 'fx-msg', '');
    msg.setAttribute('role', 'status');
    const acts = el('div', 'fx-acts');
    const go1 = el('button', 'btn sm fx-primary', draft.status === 'new' ? (rows.length > 1 ? `Clear ${rows.length}` : 'Clear and next') : primary);
    go1.type = 'submit';
    go1.dataset.save = 'primary';
    acts.append(go1);
    let goNext = true;
    if (secondary) {
      const go2 = el('button', 'btn2 sm', draft.status === 'new' ? 'Clear' : secondary);
      go2.type = 'button';
      go2.addEventListener('click', () => {
        goNext = false;
        sec.requestSubmit();
      });
      acts.append(go2);
    }
    acts.append(el('span', 'spacer'), el('span', 'fx-keys', ''));
    acts.lastChild.append(el('kbd', null, '⌘'), ' ', el('kbd', null, '↵'));
    sec.append(acts, msg);

    sec.addEventListener('submit', async (event) => {
      event.preventDefault();
      const next = goNext && rows.length === 1;
      goNext = true;
      if (draft.status === 'risk_accepted' && !draft.note.trim()) {
        msg.textContent = 'Say why the risk is acceptable.';
        sec.querySelector('[data-field="note"]')?.focus();
        return;
      }
      if (draft.status === 'risk_accepted' && !draft.exp) {
        msg.textContent = 'Pick a date to review it again.';
        return;
      }
      for (const b of acts.querySelectorAll('button')) b.disabled = true;
      msg.textContent = 'Saving…';
      const at = rows.length === 1 ? visible.indexOf(rows[0].f.key) : -1;
      const after = at === -1 ? null : visible[at + 1] ?? visible[at - 1] ?? null;
      const r = await applyDecision(rows, { ...draft });
      if (r.failed) {
        for (const b of acts.querySelectorAll('button')) b.disabled = false;
        msg.textContent = r.error ?? 'It could not be saved.';
        if (r.done) await refreshDecisions();
        return;
      }
      const what = draft.status === 'new' ? 'need triage again' : `${rows.length > 1 ? 'are' : 'is'} ${TRI_LABEL[draft.status].toLowerCase()}`;
      notice(rows.length > 1 ? `${rows.length} findings ${what}.` : `${rows[0].f.id} in ${rows[0].f.package} ${draft.status === 'new' ? 'needs triage again' : what}.`, 'info');
      picked.clear();
      panelDraft = null;
      if (rows.length > 1) state.focus = '';
      else if (next && after) state.focus = after;
      await refreshDecisions();
      history.replaceState(null, '', url());
    });
    return sec;
  }

  /** Saves one decision on many rows: clears first, so one made for every project is not shadowed by an old one for one. */
  async function applyDecision(rows, draft) {
    const clears = [];
    const posts = [];
    for (const r of rows) {
      if (!r.f.ecosystem) continue;
      const ds = [...new Map(r.items.filter((i) => i.d?.id).map((i) => [i.d.id, i.d])).values()];
      if (draft.status === 'new') {
        clears.push(...ds.map((d) => d.id));
        continue;
      }
      const base = {
        advisory: r.f.id,
        ecosystem: r.f.ecosystem,
        package: r.f.package,
        status: draft.status,
        ...(draft.status === 'not_affected' ? { justification: draft.just } : {}),
        ...(draft.status === 'risk_accepted' ? { expiresAt: `${draft.exp}T23:59:59Z` } : {}),
        ...(draft.note.trim() ? { note: draft.note.trim() } : {}),
      };
      if (draft.scope === 'all') {
        clears.push(...ds.filter((d) => d.project !== ALL_PROJECTS).map((d) => d.id));
        posts.push({ project: ALL_PROJECTS, ...base });
      } else for (const p of new Set(r.items.map((i) => i.project))) posts.push({ project: p, ...base });
      historyCache.delete(r.f.id);
    }
    for (const r of rows) historyCache.delete(r.f.id);
    let done = 0;
    let error = null;
    const run = async (jobs, call) => {
      const queue = [...jobs];
      await Promise.all(
        Array.from({ length: Math.min(4, queue.length) }, async () => {
          while (queue.length && !error) {
            const r = await call(queue.shift());
            if (r.ok) done += 1;
            else error = r.payload?.error ?? 'It could not be saved.';
          }
        }),
      );
    };
    await run([...new Set(clears)], (id) => api(`/decisions/${encodeURIComponent(id)}`, { method: 'DELETE' }));
    if (!error) await run(posts, (body) => api('/decisions', { method: 'POST', body: JSON.stringify(body) }));
    return { done, failed: Boolean(error), error };
  }

  function loadHistory(advisory) {
    if (!historyCache.has(advisory)) {
      historyCache.set(
        advisory,
        api(`/decisions/history?advisory=${encodeURIComponent(advisory)}`).then((r) => (r.ok ? r.payload.events ?? [] : [])),
      );
    }
    return historyCache.get(advisory);
  }

  /* ---------- the status menu on a row ---------- */

  function closeMenu() {
    const menu = $('ff-rowmenu');
    if (menu.hidden) return;
    menu.hidden = true;
    menu.replaceChildren();
    menu.anchor?.focus();
    menu.anchor = null;
  }

  function openRowMenu(anchor, row, items) {
    const menu = $('ff-rowmenu');
    if (!menu.hidden && menu.anchor === anchor) return closeMenu();
    const current = items === row.items ? row.status : rowStatus(items);
    menu.replaceChildren(
      ...OPTIONS.filter(([v]) => v !== 'new' || current !== 'new').map(([v, label, , key]) => {
        const b = el('button', `fx-mi${current === v ? ' is-on' : ''}`);
        b.type = 'button';
        b.setAttribute('role', 'menuitem');
        b.append(el('i', `fx-dot is-${v}`), document.createTextNode(v === 'new' ? 'Clear the decision' : label), el('kbd', null, key));
        b.addEventListener('click', () => {
          closeMenu();
          pickFromMenu(row, items, v);
        });
        return b;
      }),
    );
    const box = anchor.getBoundingClientRect();
    menu.hidden = false;
    menu.anchor = anchor;
    const h = menu.offsetHeight;
    menu.style.left = `${Math.min(box.left, window.innerWidth - menu.offsetWidth - 8)}px`;
    menu.style.top = `${box.bottom + 4 + h > window.innerHeight ? box.top - h - 4 : box.bottom + 4}px`;
    menu.querySelector('button')?.focus();
  }

  /** From the row menu: a status that needs nothing more is saved at once; one that needs a reason opens the panel. */
  async function pickFromMenu(row, items, status) {
    const partial = items !== row.items;
    if (status === 'not_affected' || status === 'risk_accepted') {
      picked.clear();
      state.focus = row.f.key;
      panelDraft = { ...draftFor(`one:${row.f.key}`, [row]), status, ...(partial ? { scope: 'each' } : {}) };
      history.replaceState(null, '', url());
      renderFindings();
      $('ff-panel').querySelector(status === 'not_affected' ? '[data-field="just"]' : '[data-field="note"]')?.focus();
      return;
    }
    const d = items.find((i) => i.d)?.d;
    const scope = partial ? 'each' : d && d.project !== ALL_PROJECTS ? 'each' : 'all';
    const r = await applyDecision([{ ...row, items }], { status, just: '', note: '', exp: '', scope });
    if (r.failed) notice(r.error, 'warn');
    else notice(`${row.f.id} in ${row.f.package}${partial ? ` (${items[0].project})` : ''}: ${status === 'new' ? 'needs triage again' : TRI_LABEL[status].toLowerCase()}.`, 'info');
    panelDraft = null;
    await refreshDecisions();
  }

  /** The bar under a selection: quick statuses save at once, the two that need a reason go to the panel. */
  async function bulkQuick(status) {
    const rows = findingRows().filter((r) => picked.has(r.f.key));
    if (!rows.length) return;
    if (status === 'not_affected' || status === 'risk_accepted') {
      panelDraft.status = status;
      renderPanel(findingRows());
      $('ff-panel').querySelector(status === 'not_affected' ? '[data-field="just"]' : '[data-field="note"]')?.focus();
      return;
    }
    const r = await applyDecision(rows, { status, just: '', note: '', exp: '', scope: 'all' });
    if (r.failed) notice(r.error, 'warn');
    else notice(`${plural(rows.length, 'finding')} ${rows.length > 1 ? 'are' : 'is'} ${TRI_LABEL[status].toLowerCase()}.`, 'info');
    picked.clear();
    panelDraft = null;
    await refreshDecisions();
  }

  function findingsExport() {
    const iso = (t) => new Date(t).toISOString();
    if (state.fstatus === 'resolved') {
      return findingRows().map((x) => ({
        advisory: x.f.id, package: x.f.package, ecosystem: x.f.ecosystem ?? '', version: x.version, severity: sevOf(x.f), cvss: x.f.cvss ?? '',
        exploit: X_LABEL[exploitOf(x.f)], project: x.project, first_seen: iso(x.first), resolved_at: iso(x.at), days_to_fix: ((x.at - x.first) / DAY).toFixed(1),
        scan_url: `${location.origin}/scans/${x.scanId}`,
      }));
    }
    return findingRows().flatMap((g) =>
      g.items.map((i) => ({
        advisory: g.f.id, package: g.f.package, ecosystem: g.f.ecosystem ?? '', version: i.version, severity: sevOf(g.f), cvss: g.f.cvss ?? '',
        exploit: X_LABEL[exploitOf(g.f)], fixed_in: fixFor(g.f, [i.version]) ?? '', project: i.project, first_seen: iso(i.first),
        status: TRI_LABEL[statusOf(i.d)], justification: i.d?.justification ?? '', note: i.d?.note ?? '',
        decided_for: i.d ? (i.d.project === ALL_PROJECTS ? 'every project' : 'this project') : '', review_by: i.d?.expiresAt ?? '', decided_at: i.d?.updatedAt ?? '',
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
        if (state.pstatus === 'watched') return watchOf(p).length > 0;
        if (state.pstatus === 'unwatched') return watchOf(p).length === 0;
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

        const ways = watchOf(p);
        const watch = el('td', 'c-watch');
        if (W) {
          watch.append(el('span', `gh2-dot ${ways.length ? 'is-ok' : 'is-quiet'}`), el('span', ways.length ? null : 'faint', watchText(ways)));
          watch.title = ways.length ? 'Checked without anyone opening it' : 'Checked only when it is scanned again';
        } else watch.append(el('span', 'faint', '—'));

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
          watch,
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
    renderMonitoring();
    if (wantMonitoring && W && !renderProjects.scrolled) {
      renderProjects.scrolled = true;
      $('monitoring').scrollIntoView({ block: 'start' });
    }
    return list;
  }

  /** What checks the projects between scans, each with where to change it. */
  function renderMonitoring() {
    const box = $('pp-mon-rows');
    const panel = $('monitoring');
    panel.hidden = !W;
    if (!W) return;
    const plan = $('pp-mon-plan');
    plan.textContent = W.plan === 'enterprise' ? 'Enterprise' : 'Free plan';
    plan.className = `pill sm ${W.plan === 'enterprise' ? 'pill-ai' : 'pill-quiet'}`;
    const row = (on, title, text, href, linkText) => {
      const r = el('div', 'pp-mon-row');
      const dot = el('span', `gh2-dot ${on === true ? 'is-ok' : on === 'warn' ? 'is-warn' : 'is-quiet'}`);
      const body = el('div', 'pp-mon-body');
      body.append(el('strong', null, title), el('span', null, text));
      r.append(dot, body);
      if (href) {
        const a = el('a', 'btn2 sm', linkText);
        a.href = href;
        r.append(a);
      }
      return r;
    };
    const h = W.hourly ?? {};
    const rows = [];
    if (h.on) {
      const covered = A.projects.filter((p) => watchOf(p).includes('hourly')).length;
      const when = h.lastAt ? `Last run ${ago(h.lastAt).toLowerCase()}${h.nextAt ? `, next in about ${Math.max(1, Math.round((Date.parse(h.nextAt) - Date.now()) / 60000))} min` : ', and none since: the hourly job may have stopped'}.` : 'Waiting for its first run.';
      rows.push(row(h.lastAt && !h.nextAt ? 'warn' : true, 'Match new advisories every hour', `${plural(covered, 'project')} with a kept package list. ${when}`, '/scans/inventory', 'Inventory'));
    } else if (h.enterprise) rows.push(row(false, 'Match new advisories every hour', 'Off: it needs the dependency inventory, the package list each check keeps.', '/scans/inventory', 'Turn on'));
    else rows.push(row(false, 'Match new advisories every hour', 'On Enterprise, every project is matched against newly published advisories hourly, without a rescan.', '/pricing', 'See Enterprise'));
    if (W.push?.configured) {
      const n = W.push.repos.length;
      rows.push(row(n > 0 && !W.push.suspended ? true : n ? 'warn' : false, 'Rescan GitHub repositories on push', n ? `${plural(n, 'repository', 'repositories')}: a push that changes a lockfile on the default branch is scanned again.${W.push.suspended ? ' An install is suspended on GitHub.' : ''}` : 'No repositories imported yet.', '/scans/github', n ? 'Repositories' : 'Import'));
    }
    const ci = A.projects.filter((p) => watchOf(p).includes('every CI run')).length;
    rows.push(row(ci > 0, 'Check on every CI run', ci ? `${plural(ci, 'project')} reported from CI in the last ${STALE_DAYS} days.` : 'No project reports from CI. Add one step to your pipeline to check every build.', '/scans/new#github', ci ? 'Set up more' : 'Set up'));
    const ch = W.alerts?.channels ?? 0;
    rows.push(row(ch > 0, 'Alert on new exploited or critical findings', ch ? `Sent to ${plural(ch, 'channel')}.` : W.plan === 'enterprise' ? 'No channel yet: add Slack, Teams, email or a webhook.' : 'Alerts to Slack, Teams, email or a webhook come with Enterprise.', '/account/alerts', ch ? 'Channels' : 'Add a channel'));
    box.replaceChildren(...rows);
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
    facetList($('f-source'), ['web', 'cli', 'action', 'app', 'api'].filter((v) => scans.some((s) => s.source === v)), state.source, count('source', (s) => [s.source]), (v) => SOURCE_LABEL[v], null, rerender);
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
    A = analyse(scans, index, decisionFor);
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
    picked.clear();
    panelDraft = null;
    render();
  });

  for (const b of $('ws-period').querySelectorAll('button')) {
    b.addEventListener('click', () => {
      state.period = Number(b.dataset.period);
      render();
    });
  }
  /* ---------- findings: tabs, menus, keys ---------- */

  for (const b of $('ff-status').querySelectorAll('button')) {
    b.addEventListener('click', () => {
      if (state.fstatus !== b.dataset.status) Object.assign(state, { fstatus: b.dataset.status, fpage: 1, ftri: new Set() });
      picked.clear();
      panelDraft = null;
      render();
    });
  }
  $('ff-group').addEventListener('change', () => {
    Object.assign(state, { fgroup: $('ff-group').value, fpage: 1 });
    render();
  });
  $('ff-sort').addEventListener('change', () => {
    Object.assign(state, { fsort: $('ff-sort').value, fpage: 1 });
    render();
  });
  $('ff-bulk-clear').addEventListener('click', () => {
    picked.clear();
    panelDraft = null;
    renderFindings();
  });
  // One filter menu open at a time; a click elsewhere closes it, and the row menu.
  const menus = [...document.querySelectorAll('#view-findings details.fx-menu')];
  for (const m of menus) {
    m.addEventListener('toggle', () => {
      if (m.open) for (const o of menus) if (o !== m) o.open = false;
    });
  }
  document.addEventListener('click', (event) => {
    for (const m of menus) if (m.open && !m.contains(event.target)) m.open = false;
    if (!$('ff-rowmenu').hidden && !$('ff-rowmenu').contains(event.target) && !event.target.closest('.fx-st')) closeMenu();
  });
  window.addEventListener('scroll', closeMenu, { passive: true });
  window.addEventListener('resize', closeMenu);

  $('ff-rowmenu').addEventListener('keydown', (event) => {
    const items = [...$('ff-rowmenu').querySelectorAll('button')];
    const at = items.indexOf(document.activeElement);
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      items[(at + (event.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length]?.focus();
    } else if (/^[1-6]$/.test(event.key)) {
      event.preventDefault();
      const v = OPTIONS[Number(event.key) - 1][0];
      $('ff-rowmenu').querySelector(`.fx-dot.is-${v}`)?.closest('button')?.click();
    }
  });

  // Triage by keyboard: J and K move, X selects, 1 to 6 pick a status, Cmd+Enter saves.
  document.addEventListener('keydown', (event) => {
    if (state.view !== 'findings') return;
    const target = event.target;
    const inField = Boolean(target.closest?.('input, textarea, select, [contenteditable="true"]'));
    if (event.key === 'Escape') {
      if (!$('ff-rowmenu').hidden) closeMenu();
      else if (menus.some((m) => m.open)) for (const m of menus) m.open = false;
      else if (inField) target.blur();
      else if (picked.size || state.focus) closePanel();
      return;
    }
    if ((event.metaKey || event.ctrlKey) && event.key === 'Enter') {
      const form = $('ff-panel').querySelector('form.fx-decide');
      if (form && !$('ff-panel').hidden) {
        event.preventDefault();
        form.requestSubmit();
      }
      return;
    }
    if (inField || event.metaKey || event.ctrlKey || event.altKey || !$('ff-rowmenu').hidden) return;
    if (event.key === '/') {
      event.preventDefault();
      $('ff-q').focus();
      return;
    }
    if (state.fstatus === 'resolved' || state.fstatus === 'fix') return;
    const key = event.key.toLowerCase();
    if (key === 'j' || key === 'k') {
      event.preventDefault();
      move(key === 'j' ? 1 : -1);
    } else if (key === 'x' && state.focus && visible.includes(state.focus)) {
      event.preventDefault();
      const k = state.focus;
      togglePick([k], !picked.has(k));
    } else if (/^[1-6]$/.test(key) && panelDraft && !$('ff-panel').hidden) {
      const v = OPTIONS[Number(key) - 1][0];
      if (!$('ff-panel').querySelector(`[data-field="opt-${v}"]`)) return;
      event.preventDefault();
      panelDraft.status = v;
      renderPanel(findingRows());
      $('ff-panel').querySelector(`[data-field="opt-${v}"]`)?.focus();
    }
  });

  $('ff-vex').addEventListener('click', async (event) => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      const response = await fetch('/account/api/decisions/export', { headers: { Authorization: `Bearer ${token()}` } });
      if (!response.ok) throw new Error((await response.json().catch(() => ({}))).error ?? 'The export failed.');
      download('cvefeed.openvex.json', 'application/json', await response.text());
    } catch (error) {
      notice(error.message, 'warn');
    } finally {
      button.disabled = false;
    }
  });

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
      if (b.dataset.reset === 'ff') Object.assign(state, { fq: '', fsev: new Set(), fx: new Set(), feco: new Set(), fproj: new Set(), ftri: new Set(), fpage: 1 });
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
      if (state.view === 'findings') exportRows(state.fstatus === 'action' ? 'findings' : `${state.fstatus}-findings`, findingsExport(), format);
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
