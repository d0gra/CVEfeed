/*
 * The triage page: every record ranked by evidence that someone can exploit
 * it, then by the date someone will ask about it.
 *
 * State lives in the URL so a filtered view can be shared or bookmarked; the
 * table is rendered from /api/feed and each row links to the record's own
 * page, where the detail lives.
 */

const SEVERITIES = [
  { id: 'critical', label: 'Critical', color: 'var(--crit)' },
  { id: 'high', label: 'High', color: 'var(--high)' },
  { id: 'medium', label: 'Medium', color: 'var(--med)' },
  { id: 'low', label: 'Low', color: 'var(--low)' },
  { id: 'none', label: 'Unscored', color: 'var(--none)' },
];

const SOURCES = [
  { id: 'nvd', label: 'NVD', short: 'NVD' },
  { id: 'euvd', label: 'ENISA EUVD', short: 'EUVD' },
  { id: 'github', label: 'GitHub Advisories', short: 'GHSA' },
  { id: 'kev', label: 'CISA KEV', short: 'KEV' },
  { id: 'cisa', label: 'CISA advisories', short: 'CISA' },
];
const SOURCE_SHORT = { ...Object.fromEntries(SOURCES.map((s) => [s.id, s.short])), osv: 'OSV' };

// Ordered by how directly each answers "could someone exploit this today".
const EXPLOIT_SIGNALS = [
  { id: 'observed', label: 'In the wild', key: 'observed', color: 'var(--crit)', title: 'Exploitation observed, per CISA KEV' },
  { id: 'metasploit', label: 'Metasploit module', key: 'weaponized', color: 'var(--high)', title: 'A Metasploit module exists, so exploitation is point-and-click' },
  { id: 'exploitdb', label: 'Exploit-DB', key: 'publicExploit', color: 'var(--high)', title: 'An exploit is archived and downloadable' },
  { id: 'poc', label: 'Public PoC', key: 'publicPoc', color: 'var(--med)', title: 'Proof-of-concept code is published on GitHub' },
  { id: 'nuclei', label: 'Nuclei template', key: 'scannable', color: 'var(--faint)', title: 'A detection template exists, so it is scanned for at scale' },
];

const TABS = {
  priority: { sort: 'priority', exploited: false, note: 'Exploited first, newest on CISA KEV first, then score, then date' },
  kev: { sort: 'kevAdded', exploited: true, note: 'Exploited in the wild, newest on CISA KEV first' },
  newest: { sort: 'newest', exploited: false, note: 'Newest first' },
  updated: { sort: 'updated', exploited: false, note: 'Most recently changed first' },
  epss: { sort: 'epss', exploited: false, note: 'Highest chance of exploitation in the next 30 days first' },
};

const SORT_TO_TAB = { priority: 'priority', kevAdded: 'kev', newest: 'newest', updated: 'updated', epss: 'epss' };

const DEFAULTS = { sort: 'priority', days: 7 };
const STACK_VISIBLE = 3;

const el = (id) => document.getElementById(id);

const dom = {
  copyApi: el('copy-api'),
  feed: el('feed'),
  empty: el('empty'),
  emptyDeps: el('empty-deps'),
  emptyTerm: el('empty-term'),
  depOffer: el('dep-offer'),
  depOfferTerm: el('dep-offer-term'),
  depOfferEco: el('dep-offer-eco'),
  depOfferLink: el('dep-offer-link'),
  matchNote: el('match-note'),
  matchAll: el('match-all'),
  notices: el('notices'),
  pager: el('pager'),
  results: el('results'),
  tabs: el('tabs'),
  days: el('days'),
  chips: el('chips'),
  orderNote: el('order-note'),
  exportBtn: el('export'),
  checkAll: el('check-all'),
  fExploit: el('f-exploit'),
  fSeverity: el('f-severity'),
  fStack: el('f-stack'),
  gStack: el('g-stack'),
  stackMore: el('stack-more'),
  exploitNote: el('exploit-note'),
  aiNote: el('ai-note'),
  aiNoteText: el('ai-note-text'),
  aiNoteMore: el('ai-note-more'),
  reset: el('reset'),
  stats: el('stats'),
  scope: el('feed-scope'),
  scopeMineN: el('scope-mine-n'),
  mineBar: el('mine-bar'),
  mineProject: el('mine-project'),
  mineRel: el('mine-rel'),
  mineDecided: el('mine-decided'),
  mineDecidedN: el('mine-decided-n'),
  decide: el('decide'),
  mineAsof: el('mine-asof'),
  mineGate: el('mine-gate'),
  mineGateTitle: el('mine-gate-title'),
  mineGateText: el('mine-gate-text'),
  mineGateActions: el('mine-gate-actions'),
  tableWrap: document.querySelector('#results .tablewrap'),
};
const EMPTY_HTML = dom.empty.innerHTML;

const state = {
  q: '',
  // Which matching stage to force. Empty means the server cascades from an
  // exact name match down to prose; 'words' skips straight to the text search.
  match: '',
  sort: DEFAULTS.sort,
  days: DEFAULTS.days,
  exploited: false,
  severity: new Set(),
  source: new Set(),
  stack: new Set(),
  stackOnly: false,
  exploit: new Set(),
  page: 1,
  limit: 50,
  // My dependencies: the feed narrowed to what affects the account's own
  // packages, from the dependency inventory.
  mine: false,
  project: '',
  rel: '',
  // Triage view: '' open findings, 'closed' decided ones, 'all' both.
  decided: '',
};

let lastPayload = null;
let inFlight = null;
let revalidateTimer = null;
let stackCategories = [];
let stackExpanded = false;
const selected = new Set();

/* ---------- utilities ---------- */

const escapeHtml = (value) =>
  String(value ?? '').replace(/[&<>"']/g, (ch) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[ch]);

const fmt = (n) => (Number.isFinite(n) ? n.toLocaleString('en-US') : '–');

function relativeTime(iso) {
  const then = Date.parse(iso ?? '');
  if (!Number.isFinite(then)) return 'at an unknown time';
  const minutes = Math.round((Date.now() - then) / 60000);
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} hour${hours === 1 ? '' : 's'} ago`;
  const days = Math.round(hours / 24);
  return `${days} days ago`;
}

const shortDate = (iso) => {
  const t = Date.parse(iso ?? '');
  if (!Number.isFinite(t)) return '–';
  const d = new Date(t);
  const sameYear = d.getFullYear() === new Date().getFullYear();
  return d.toLocaleDateString('en-US', sameYear ? { month: 'short', day: 'numeric' } : { month: 'short', day: 'numeric', year: 'numeric' });
};

const startOfDay = (t) => {
  const d = new Date(t);
  d.setHours(0, 0, 0, 0);
  return d.getTime();
};

/** Whole days from today to a date: 0 today, 1 tomorrow, -3 three days ago. */
function daysUntil(iso) {
  const t = Date.parse(iso ?? '');
  if (!Number.isFinite(t)) return null;
  // KEV due dates are calendar dates; read them as local days.
  const [y, m, d] = String(iso).slice(0, 10).split('-').map(Number);
  const due = new Date(y, m - 1, d).getTime();
  return Math.round((due - startOfDay(Date.now())) / 86_400_000);
}

/** The federal deadline as a word, in the risk colours. */
export function deadlineHtml(item) {
  const due = item.kev?.dueDate;
  if (!due) return '<span class="due due-none">No deadline</span>';
  const n = daysUntil(due);
  if (n === null) return '<span class="due due-none">No deadline</span>';
  if (n === 0) return '<span class="due due-crit"><span class="dot"></span>Due today</span>';
  if (n === 1) return '<span class="due due-high"><span class="dot"></span>Due tomorrow</span>';
  if (n > 1 && n <= 7) return `<span class="due due-high"><span class="dot"></span>Due in ${n} days</span>`;
  if (n > 7) return `<span class="due due-past"><span class="dot"></span>Due ${escapeHtml(shortDate(due))}</span>`;
  if (n >= -30) return `<span class="due due-crit"><span class="dot"></span>${-n} day${n === -1 ? '' : 's'} overdue</span>`;
  return `<span class="due due-past"><span class="dot"></span>Past deadline</span>`;
}

/** Exploit evidence as at most two pills: the strongest, then what adds to it. */
function exploitPills(item) {
  const x = item.exploitation ?? {};
  const pills = [];
  if (item.exploited) pills.push('<span class="pill pill-crit"><span class="dot dot-crit"></span>In the wild</span>');
  if (item.kev?.ransomware) pills.push('<span class="pill pill-crit">Ransomware use</span>');
  if (x.weaponized) pills.push('<span class="pill pill-high"><span class="dot dot-high"></span>Metasploit</span>');
  else if (x.publicExploit) pills.push('<span class="pill pill-high">Public exploit</span>');
  else if (x.publicPoc) pills.push('<span class="pill pill-med">Proof of concept</span>');
  if (x.scannable) pills.push('<span class="pill">Nuclei template</span>');
  if (!pills.length) return '<span class="pill pill-quiet">None known</span>';
  return pills.slice(0, 2).join('');
}

const epssText = (item) => (Number.isFinite(item.epss) && item.epss > 0 ? `EPSS ${item.epss >= 10 ? item.epss.toFixed(1) : item.epss.toFixed(2)}%` : '');

/* ---------- URL state ---------- */

/** What an advisory affecting your packages is worth does not age out in a week. */
const defaultDays = () => (state.q || state.mine ? 0 : DEFAULTS.days);

function readUrl() {
  const p = new URLSearchParams(location.search);
  state.q = p.get('q') ?? '';
  state.match = p.get('match') === 'words' ? 'words' : '';
  state.sort = p.get('sort') ?? DEFAULTS.sort;
  state.mine = p.get('mine') === '1';
  state.project = state.mine ? (p.get('project') ?? '') : '';
  state.rel = state.mine && ['direct', 'transitive'].includes(p.get('rel')) ? p.get('rel') : '';
  state.decided = state.mine && ['closed', 'all'].includes(p.get('decided')) ? p.get('decided') : '';
  const days = p.get('days');
  state.days = days === null ? defaultDays() : Number.parseInt(days, 10) || 0;
  state.exploited = p.get('exploited') === '1';
  state.page = Math.max(Number.parseInt(p.get('page') ?? '1', 10) || 1, 1);
  state.severity = new Set((p.get('severity') ?? '').split(',').filter(Boolean));
  state.source = new Set((p.get('source') ?? '').split(',').filter(Boolean));
  const stack = (p.get('stack') ?? '').split(',').filter(Boolean);
  state.stackOnly = stack.includes('any');
  state.stack = new Set(stack.filter((v) => v !== 'any'));
  state.exploit = new Set((p.get('exploit') ?? '').split(',').filter(Boolean));
}

/** Categories are more specific than "anything in the AI stack", so they win. */
function stackParam() {
  if (state.stack.size) return [...state.stack].join(',');
  return state.stackOnly ? 'any' : '';
}

function params({ forApi = false } = {}) {
  const p = new URLSearchParams();
  if (state.mine && !forApi) p.set('mine', '1');
  if (state.mine && state.project) p.set('project', state.project);
  if (state.mine && state.rel) p.set('rel', state.rel);
  if (state.mine && state.decided) p.set('decided', state.decided);
  if (state.q) p.set('q', state.q);
  if (state.match) p.set('match', state.match);
  if (forApi || state.sort !== DEFAULTS.sort) p.set('sort', state.sort);
  if (forApi ? state.days : state.days !== defaultDays()) p.set('days', String(state.days));
  if (state.exploited) p.set('exploited', '1');
  if (state.severity.size) p.set('severity', [...state.severity].join(','));
  if (state.source.size) p.set('source', [...state.source].join(','));
  const stack = stackParam();
  if (stack) p.set('stack', stack);
  if (state.exploit.size) p.set('exploit', [...state.exploit].join(','));
  if (forApi || state.page > 1) p.set('page', String(state.page));
  if (forApi) p.set('limit', String(state.limit));
  return p;
}

function writeUrl() {
  const qs = params().toString();
  history.replaceState(null, '', qs ? `?${qs}` : location.pathname);
}

/* ---------- the sidebar ---------- */

function checkRow({ group, value, label, count, checked, swatch, title }) {
  return `<label class="chk" data-empty="${count === 0}"${title ? ` title="${escapeHtml(title)}"` : ''}>
    <span><input type="checkbox" data-group="${group}" value="${escapeHtml(value)}"${checked ? ' checked' : ''}>${
      swatch ? `<span class="swatch" style="background:${swatch}"></span>` : ''
    }${escapeHtml(label)}</span><span>${fmt(count)}</span></label>`;
}

function renderFilters(stats) {
  const byExploit = stats?.byExploit ?? {};
  dom.fExploit.innerHTML = EXPLOIT_SIGNALS.map((sig) =>
    checkRow({ group: 'exploit', value: sig.id, label: sig.label, count: byExploit[sig.key] ?? 0, checked: state.exploit.has(sig.id), swatch: sig.color, title: sig.title }),
  ).join('');

  // A signal whose source did not answer is missing, not negative.
  const down = (lastPayload?.exploitSources ?? []).filter((h) => !h.ok && h.id !== 'vulncheck');
  dom.exploitNote.hidden = !down.length;
  dom.exploitNote.textContent = down.length ? `${down.map((h) => h.name).join(', ')} unavailable: those signals are missing, not absent.` : '';

  dom.fSeverity.innerHTML = SEVERITIES.map((sev) =>
    checkRow({ group: 'severity', value: sev.id, label: sev.label, count: stats?.bySeverity?.[sev.id] ?? 0, checked: state.severity.has(sev.id), swatch: sev.color }),
  ).join('');

  if (stackCategories.length) {
    dom.gStack.hidden = false;
    const ordered = [...stackCategories].sort((a, b) => (stats?.byStack?.[b.id] ?? 0) - (stats?.byStack?.[a.id] ?? 0));
    const shown = stackExpanded ? ordered : ordered.filter((c, i) => i < STACK_VISIBLE || state.stack.has(c.id));
    dom.fStack.innerHTML =
      checkRow({ group: 'stack-any', value: 'any', label: 'Anything in the AI stack', count: stats?.inStack ?? 0, checked: state.stackOnly && !state.stack.size }) +
      shown.map((cat) =>
        checkRow({ group: 'stack', value: cat.id, label: cat.name, count: stats?.byStack?.[cat.id] ?? 0, checked: state.stack.has(cat.id), title: cat.blurb }),
      ).join('');
    const hidden = ordered.length - shown.length;
    dom.stackMore.hidden = !hidden && !stackExpanded;
    dom.stackMore.textContent = stackExpanded ? 'Fewer categories' : `${hidden} more ${hidden === 1 ? 'category' : 'categories'}`;
  }

  renderFilterCount();

  const stackExploited = stats?.stackExploited ?? 0;
  dom.aiNote.hidden = !stackExploited;
  if (stackExploited) {
    dom.aiNoteText.textContent = `${stackExploited} ${stackExploited === 1 ? 'record' : 'records'} in the AI and agent stack ${stackExploited === 1 ? 'is' : 'are'} on CISA's list of exploited vulnerabilities.`;
    dom.aiNoteMore.textContent = `See ${stackExploited === 1 ? 'it' : `all ${stackExploited}`} →`;
    dom.aiNote.href = '/feed?stack=any&exploit=observed';
  }
}

/* ---------- the summary cards ---------- */

/** On a phone the filters fold into one row; it says how many are on. */
function renderFilterCount() {
  const on = state.exploit.size + state.severity.size + state.source.size + state.stack.size + (state.stackOnly && !state.stack.size ? 1 : 0);
  el('filters-count').textContent = on ? ` · ${on} on` : '';
}

el('filters-toggle').addEventListener('click', () => {
  const panel = el('filters');
  const open = !panel.classList.contains('open');
  panel.classList.toggle('open', open);
  el('filters-toggle').setAttribute('aria-expanded', String(open));
});

function setStat(id, value, note) {
  el(id).textContent = value;
  el(`${id}-note`).textContent = note || ' ';
}

function renderStats(stats) {
  const x = stats?.byExploit ?? {};
  setStat('st-exploited', fmt(x.observed ?? stats?.exploited ?? 0), state.days ? `published in the last ${state.days === 1 ? '24 hours' : `${state.days} days`}` : 'in the records shown');
  setStat('st-code', fmt(x.publicPoc ?? 0), [
    x.weaponized ? `${fmt(x.weaponized)} Metasploit` : null,
    x.publicExploit ? `${fmt(x.publicExploit)} Exploit-DB` : null,
    x.scannable ? `${fmt(x.scannable)} Nuclei` : null,
  ].filter(Boolean).join(' · '));
  setStat('st-new', fmt(stats?.last24h ?? 0), `of ${fmt(stats?.total ?? 0)} shown`);
  setStat('st-ai', fmt(stats?.inStack ?? 0), `${fmt(stats?.stackExploited ?? 0)} exploited in the wild`);
}

/**
 * The deadline card asks a different question from the table - what is due
 * this week whatever the filters say - so it has its own small query: the
 * newest KEV additions, whose deadlines are the ones still ahead.
 */
async function loadDeadlines() {
  try {
    const response = await fetch('/api/feed?exploited=1&sort=kevAdded&limit=100');
    if (!response.ok) return;
    const { items = [] } = await response.json();
    const due = items
      .map((item) => ({ item, n: daysUntil(item.kev?.dueDate) }))
      .filter(({ n }) => n !== null && n >= 0 && n <= 7)
      .sort((a, b) => a.n - b.n);
    const today = due.filter(({ n }) => n === 0);
    const name = ({ item }) => item.product || item.vendor || item.cveId || item.id;
    const note = today.length
      ? `${today.length} due today: ${today.slice(0, 2).map(name).join(', ')}`
      : due.length
        ? `Next: ${name(due[0])}, ${due[0].n === 1 ? 'tomorrow' : `in ${due[0].n} days`}`
        : 'Nothing due in the next 7 days';
    setStat('st-due', fmt(due.length), note);
  } catch {
    setStat('st-due', '–', 'Could not load deadlines');
  }
}

/* ---------- the table ---------- */

const idOf = (item) => item.cveId ?? item.ghsaId ?? item.advisoryId ?? item.id;

const DECISION_LABEL = {
  not_affected: 'Not affected',
  risk_accepted: 'Risk accepted',
  under_investigation: 'Investigating',
  affected: 'Affected',
  fixed: 'Fixed',
};

/** Where an advisory lands in your projects: project, package@version, and how it gets there. */
function affectsHtml(item) {
  const list = item.affects ?? [];
  if (!list.length) return '';
  const shown = list.slice(0, 2).map((a) => {
    const how = a.rel === 'direct'
      ? '<span class="aff-rel is-direct">Direct</span>'
      : a.rel === 'transitive'
        ? `<span class="aff-rel is-transitive" title="${escapeHtml(a.via?.length ? `Pulled in by ${a.via.join(' › ')}` : 'Pulled in by another package')}">Transitive${a.via?.length ? ` <span class="aff-via">via ${escapeHtml(a.via.join(' › '))}</span>` : ''}</span>`
        : '';
    const fix = a.fixedBy ? `<span class="aff-fix">Fix: ${escapeHtml(a.fixedBy)}</span>` : '';
    const d = a.decision;
    const chip = d
      ? `<span class="aff-dec is-${escapeHtml(d.status)}${d.expired ? ' is-expired' : ''}" title="${escapeHtml(d.expiresAt ? `${d.expired ? 'Expired' : 'Until'} ${shortDate(d.expiresAt)}` : '')}">${escapeHtml(DECISION_LABEL[d.status] ?? d.status)}${d.expired ? ' · expired' : ''}${d.allProjects ? ' · all projects' : ''}</span>`
      : '';
    const decide = `<button type="button" class="aff-decide" data-decide="${escapeHtml(JSON.stringify({ advisory: idOf(item), project: a.project, ecosystem: a.ecosystem, package: a.package, version: a.version, decision: d ?? null }))}">${d ? 'Change' : 'Decide'}</button>`;
    return `<div class="aff">
      <a class="aff-proj" href="/scans/${encodeURIComponent(a.scanId)}" title="${escapeHtml(a.project)}">${escapeHtml(a.project)}</a>
      <span class="aff-pkg mono">${escapeHtml(a.package)}@${escapeHtml(a.version)}</span>${how}${fix}${chip}${decide}
    </div>`;
  });
  const more = list.length > 2
    ? `<div class="aff-more" title="${escapeHtml(list.slice(2).map((a) => `${a.project}: ${a.package}@${a.version}`).join('\n'))}">+${list.length - 2} more in ${escapeHtml([...new Set(list.slice(2).map((a) => a.project))].length === 1 ? 'one other place' : 'other places')}</div>`
    : '';
  return `<div class="affects">${shown.join('')}${more}</div>`;
}

function rowHtml(item) {
  const id = idOf(item);
  const sev = item.severity ?? 'none';
  const score = item.score != null ? Number(item.score).toFixed(1) : '–';
  const name = [item.vendor, item.product].filter(Boolean).join(' ') || item.stack?.subjects?.join(', ') || '';
  const stack = item.stack?.categories?.length
    ? `<span class="pill pill-ai sm" style="margin-left:6px" title="${escapeHtml((item.stack.categoryNames ?? []).join(', '))}">AI · ${escapeHtml((item.stack.labels ?? item.stack.subjects ?? []).slice(0, 1).join(''))}</span>`
    : '';
  const epss = epssText(item);
  const flags = [item.kind === 'advisory' ? 'Advisory' : null, item.outsideWindow ? 'Looked up at the source' : null].filter(Boolean);

  const affects = affectsHtml(item);
  return `<tr data-key="${escapeHtml(item.key ?? id)}"${affects ? ' class="has-aff"' : ''}>
    <td class="c-check"><input type="checkbox" data-select="${escapeHtml(item.key ?? id)}" aria-label="Select ${escapeHtml(id)}"${selected.has(item.key ?? id) ? ' checked' : ''}></td>
    <td class="c-score"><span class="score s-${escapeHtml(sev)}">${escapeHtml(score)}</span></td>
    <td>
      ${item.href
        ? `<a class="vid" href="${escapeHtml(item.href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(id)}</a>`
        : `<a class="vid" href="/cve/${encodeURIComponent(id)}">${escapeHtml(id)}</a>`}
      ${name ? `<div class="vname">${escapeHtml(name)}${stack}</div>` : stack ? `<div class="vname">${stack}</div>` : ''}
      <div class="vdesc clip">${escapeHtml(item.title || item.description || '')}</div>
      ${flags.length ? `<div class="cell-note">${escapeHtml(flags.join(' · '))}</div>` : ''}
    </td>
    <td class="c-exploit">${exploitPills(item)}</td>
    <td class="c-deadline">${deadlineHtml(item)}${epss ? `<div class="cell-note">${escapeHtml(epss)}</div>` : ''}</td>
    <td class="c-date"><span title="${escapeHtml(item.published ?? '')}">${escapeHtml(shortDate(item.published))}</span><div class="cell-note">${escapeHtml((item.sourceIds ?? []).map((s) => SOURCE_SHORT[s] ?? s).join(' · '))}</div></td>
  </tr>${affects ? `<tr class="aff-row"><td class="c-check"></td><td colspan="5">${affects}</td></tr>` : ''}`;
}

function skeletonRows(n = 8) {
  return Array.from({ length: n }, () =>
    '<tr class="skel-row"><td class="c-check"></td><td><div class="skel" style="width:28px"></div></td><td><div class="skel" style="width:40%"></div><div class="skel w60"></div></td><td><div class="skel" style="width:90px"></div></td><td class="c-deadline"><div class="skel" style="width:70px"></div></td><td class="c-date"><div class="skel" style="width:50px"></div></td></tr>',
  ).join('');
}

/* ---------- chips, tabs, notices ---------- */

/* ---------- the search field ---------- */

// Runs on Enter or the button, never per keystroke: a search that finds
// nothing goes on to ask the upstream registers, and those share one budget
// across every visitor. Typing "fortinet" must not spend eight lookups.
const search = { form: el('feed-search'), input: el('feed-q'), clear: el('feed-q-clear') };

function syncSearch() {
  if (!search.input) return;
  if (document.activeElement !== search.input) search.input.value = state.q;
  search.clear.hidden = !search.input.value;
}

function runSearch(term) {
  const q = String(term ?? '').replace(/\s+/g, ' ').trim().slice(0, 200);
  if (q === state.q) return;
  const was = Boolean(state.q);
  state.q = q;
  state.match = '';
  // A search looks across everything by default, as a ?q= link does; leaving
  // it puts the usual window back.
  if (q && !was && state.days === DEFAULTS.days) state.days = 0;
  if (!q && was && state.days === 0) state.days = DEFAULTS.days;
  apply();
}

if (search.form) {
  search.form.addEventListener('submit', (event) => {
    event.preventDefault();
    runSearch(search.input.value);
    search.input.blur();
  });
  search.input.addEventListener('input', () => {
    search.clear.hidden = !search.input.value;
  });
  search.input.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    if (search.input.value) {
      search.input.value = '';
      search.clear.hidden = true;
    } else {
      search.input.blur();
    }
  });
  search.clear.addEventListener('click', () => {
    search.input.value = '';
    search.clear.hidden = true;
    runSearch('');
    search.input.focus();
  });
  search.form.querySelector('.feed-search-hints')?.addEventListener('click', (event) => {
    const b = event.target.closest('[data-try]');
    if (!b) return;
    search.input.value = b.dataset.try;
    runSearch(b.dataset.try);
  });
}

function renderControls() {
  syncSearch();
  const tab = state.exploited && state.sort === 'kevAdded' ? 'kev' : SORT_TO_TAB[state.sort] ?? '';
  dom.tabs.querySelectorAll('[data-tab]').forEach((b) => {
    b.setAttribute('aria-selected', String(b.dataset.tab === tab));
  });
  dom.days.querySelectorAll('[data-days]').forEach((b) => {
    b.setAttribute('aria-pressed', String(Number(b.dataset.days) === state.days));
  });
  dom.orderNote.textContent = TABS[tab]?.note ?? `Ordered by ${state.sort}`;

  const chips = [];
  const chip = (label, value, clear) =>
    chips.push(`<span class="chip">${escapeHtml(label)} <b>${escapeHtml(value)}</b><button type="button" data-clear="${clear}" aria-label="Remove ${escapeHtml(label)} filter">×</button></span>`);

  if (state.q) chip('Search', state.q, 'q');
  if (state.exploit.size) chip('Exploit', EXPLOIT_SIGNALS.filter((s) => state.exploit.has(s.id)).map((s) => s.label).join(', '), 'exploit');
  if (state.severity.size) chip('Severity', SEVERITIES.filter((s) => state.severity.has(s.id)).map((s) => s.label).join(', '), 'severity');
  if (state.stack.size) chip('AI stack', stackCategories.filter((c) => state.stack.has(c.id)).map((c) => c.name).join(', ') || [...state.stack].join(', '), 'stack');
  else if (state.stackOnly) chip('AI stack', 'Any', 'stack');
  if (state.source.size) chip('Source', SOURCES.filter((s) => state.source.has(s.id)).map((s) => s.short).join(', '), 'source');
  if (state.exploited && state.sort !== 'kevAdded') chip('Exploited', 'Yes', 'exploited');
  if (state.days) chip('Published', state.days === 1 ? 'last 24 hours' : `last ${state.days} days`, 'days');

  dom.chips.innerHTML = chips.length
    ? `${chips.join(' ')} <button type="button" class="link" data-clear="all" style="background:none;border:0;color:var(--link);cursor:pointer;font-size:12px">Clear all</button>`
    : '<span>everything</span>';
  dom.chips.style.display = 'inline-flex';
  dom.chips.style.flexWrap = 'wrap';
  dom.chips.style.gap = '8px';
  dom.chips.style.alignItems = 'center';
}

/**
 * An upstream error, short enough for a one-line notice: the first clause,
 * without the URL.
 */
function sourceReason(error) {
  if (!error) return 'unknown error';
  const withoutUrl = String(error).replace(/\s+for\s+https?:\/\/\S+/g, '');
  return withoutUrl.split(' - ').slice(0, 2).join(': ').trim().slice(0, 120);
}

function renderNotices(meta) {
  const notes = [];
  if (meta?.lookup?.sources) {
    const answered = meta.lookup.sources.filter((s) => s.ok && s.count > 0).map((s) => s.name);
    notes.push({ kind: 'found', text: answered.length ? `Outside the current window, so looked up at ${answered.join(', ')}.` : 'Outside the current window, so looked up at the source.' });
  } else if (meta?.lookup?.error) {
    notes.push({ kind: 'error', text: `Direct lookup failed: ${meta.lookup.error}` });
  }
  if (meta?.revalidating) {
    notes.push({ kind: 'warn', text: `Showing the snapshot from ${relativeTime(meta.generatedAt)} while a refresh runs.` });
  } else if (meta?.stale) {
    notes.push({ kind: 'error', text: 'Showing the last good snapshot: refreshing from upstream failed.' });
  }
  if (meta?.mine) {
    if (meta.stale) notes.push({ kind: 'warn', text: `Showing the match from ${relativeTime(meta.asOf)}: OSV.dev is busy, so it could not be refreshed just now.` });
    else if (meta.osvError) notes.push({ kind: 'warn', text: `Only part of your dependencies could be checked: ${meta.osvError}` });
    if (meta.osvNote) notes.push({ kind: 'warn', text: meta.osvNote });
    if (meta.capped) notes.push({ kind: 'warn', text: `${fmt(meta.capped)} packages past the first ${fmt(meta.checked)} were not checked.` });
  }
  const offline = (lastPayload?.sources ?? []).filter((s) => !s.ok);
  if (offline.length) {
    notes.push({ kind: 'warn', text: `Unavailable: ${offline.map((s) => `${s.name} (${sourceReason(s.error)})`).join('; ')}.` });
  }
  dom.notices.innerHTML = notes.map((n) => `<div class="notice" data-kind="${n.kind}">${escapeHtml(n.text)}</div>`).join('');
}

function renderPager(meta) {
  const from = meta.total ? (meta.page - 1) * meta.limit + 1 : 0;
  const to = Math.min((meta.page - 1) * meta.limit + (lastPayload?.items?.length ?? 0), meta.total);
  const match = meta.matchedBy === 'exact' ? ' · exact name match' : meta.matchedBy === 'substring' ? ' · partial-word match' : '';
  const summary = meta.total
    ? `Showing ${fmt(from)}–${fmt(to)} of ${fmt(meta.total)}${meta.mine ? ' affecting your dependencies' : ''}${match}`
    : meta.mine
      ? `Nothing matching, of ${fmt(meta.totalUnfiltered ?? 0)} affecting your dependencies`
      : `Nothing matching, of ${fmt(meta.totalUnfiltered ?? 0)} in the window`;
  dom.pager.innerHTML = `<span>${summary}</span>${
    meta.pages > 1
      ? `<div class="row" style="gap:6px"><button type="button" class="btn2 sm" data-page="${meta.page - 1}"${meta.page <= 1 ? ' disabled' : ''}>Previous</button><span class="mono" style="padding:0 6px">${meta.page} / ${meta.pages}</span><button type="button" class="btn2 sm" data-page="${meta.page + 1}"${meta.page >= meta.pages ? ' disabled' : ''}>Next</button></div>`
      : ''
  }`;
}

function renderFeed(payload) {
  const { items, meta, stats } = payload;

  renderStats(stats);
  renderFilters(stats);
  renderControls();
  renderNotices(meta);

  dom.feed.innerHTML = items.map(rowHtml).join('');
  dom.empty.hidden = items.length > 0;
  if (meta.mine && !items.length) {
    dom.empty.classList.toggle('is-good', !meta.totalUnfiltered);
    dom.empty.innerHTML = meta.totalUnfiltered
      ? '<strong>Nothing matches these filters</strong><p>Widen the time window or clear a filter: other advisories do affect your dependencies.</p>'
      : `<strong>Nothing known affects your dependencies</strong><p>No advisory matches the exact versions of the ${fmt(meta.checked ?? 0)} packages in your projects' newest checks. New advisories show up here within hours of being published.</p>`;
  } else {
    dom.empty.classList.remove('is-good');
    if (dom.empty.innerHTML !== EMPTY_HTML && !meta.mine) dom.empty.innerHTML = EMPTY_HTML;
  }
  dom.checkAll.checked = items.length > 0 && items.every((i) => selected.has(i.key ?? idOf(i)));

  const term = (meta.q ?? state.q ?? '').trim();

  // The server decided whether this term names a package, because that is
  // where the vocabulary lives.
  const hint = meta.packageHint;
  dom.depOffer.hidden = !hint;
  if (hint) {
    dom.depOfferTerm.textContent = hint.term;
    dom.depOfferEco.textContent = hint.ecosystems?.length ? ` on ${hint.ecosystems.join(' and ')}` : '';
    const p = new URLSearchParams({ pkg: hint.term });
    if (hint.ecosystems?.length === 1) p.set('eco', hint.ecosystems[0]);
    dom.depOfferLink.href = `/dependencies?${p}`;
  }

  // An exact name match hides the wider text results; say so.
  dom.matchNote.hidden = meta.matchedBy !== 'exact';

  const looksLikePackage = term.length > 1 && /^[@a-z0-9][a-z0-9._/@-]*$/i.test(term) && !/^(CVE|GHSA|EUVD)-/i.test(term);
  const showDeps = items.length === 0 && looksLikePackage && !hint;
  dom.emptyDeps.hidden = !showDeps;
  if (showDeps) dom.emptyTerm.textContent = term;

  renderPager(meta);
  dom.results.setAttribute('aria-busy', 'false');

  // A background refresh lands in well under a minute; check back.
  clearTimeout(revalidateTimer);
  if (meta.revalidating) {
    revalidateTimer = setTimeout(() => {
      if (document.visibilityState === 'visible' && !inFlight) load();
    }, 20_000);
  }
}

/* ---------- data ---------- */

/* ---------- my dependencies ---------- */

/** The signed-in session, as the header reads it. */
function sessionToken() {
  try {
    const s = JSON.parse(localStorage.getItem('cvefeed.sb.token') || sessionStorage.getItem('cvefeed.sb.token') || 'null');
    return s?.token && (!s.expiresAt || Date.now() < s.expiresAt - 60_000) ? s.token : null;
  } catch {
    return null;
  }
}

/** Show the scope, its bar, or the card that stands in for the table. */
function showMine(gate) {
  dom.scope.querySelectorAll('[data-scope]').forEach((b) => b.setAttribute('aria-selected', String((b.dataset.scope === 'mine') === state.mine)));
  dom.stats.classList.toggle('is-mine', state.mine);
  // The header's Feed and My dependencies tabs are one page; mark whichever is showing.
  const feedTab = document.querySelector('#site-nav a[href="/feed"]');
  const mineTab = document.querySelector('#site-nav [data-nav-mine]');
  const mark = (tab, on) => { if (tab) { if (on) tab.setAttribute('aria-current', 'page'); else tab.removeAttribute('aria-current'); } };
  mark(feedTab, !state.mine);
  mark(mineTab, state.mine);
  dom.copyApi.hidden = state.mine;
  dom.mineGate.hidden = !gate;
  dom.mineBar.hidden = !state.mine || Boolean(gate);
  dom.tableWrap.hidden = Boolean(gate);
  if (gate) {
    dom.empty.hidden = true;
    dom.pager.innerHTML = '';
    dom.feed.innerHTML = '';
    dom.mineGateTitle.textContent = gate.title;
    dom.mineGateText.textContent = gate.text;
    dom.mineGateActions.innerHTML = gate.actions;
    dom.results.setAttribute('aria-busy', 'false');
  }
}

const GATES = {
  out: {
    title: 'See only what affects your projects',
    text: 'Sign in, add your projects from CI or a lockfile, and this feed narrows to the advisories that hit the exact versions you run, direct and transitive, with the project each one lands in.',
    actions: `<a class="btn sm" href="/signin?next=${encodeURIComponent('/feed?mine=1')}">Sign in</a>`,
  },
  off: {
    title: 'Turn on the dependency inventory',
    text: 'This view matches advisories against every package your projects use, which needs each check to keep its package list: name and version only, never the lockfile, visible only to you. It fills in from your next check.',
    actions: '<button type="button" class="btn sm" data-mine-enable>Turn on the inventory</button><a class="btn2 sm" href="/scans/inventory">What is kept</a><span class="small faint" data-mine-msg role="status"></span>',
  },
  empty: {
    title: 'Waiting for your first check',
    text: 'The inventory is on. Each project appears here after its next check: a CI run, the CLI, or an upload in the browser.',
    actions: '<a class="btn sm" href="/scans/new#github">Set up CI</a><a class="btn2 sm" href="/scans/new#upload">Check a lockfile now</a>',
  },
};

function renderMineBar(payload) {
  const projects = payload.projects ?? [];
  dom.scopeMineN.textContent = projects.length ? String(projects.length) : '';
  dom.scopeMineN.title = projects.length ? `${projects.length} project${projects.length === 1 ? '' : 's'}` : '';
  const keep = state.project;
  dom.mineProject.innerHTML = '<option value="">All projects</option>' +
    projects.map((p) => `<option value="${escapeHtml(p.name)}">${escapeHtml(p.name)}</option>`).join('');
  dom.mineProject.value = projects.some((p) => p.name === keep) ? keep : '';
  dom.mineRel.querySelectorAll('[data-rel]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.rel === state.rel)));
  dom.mineDecided.querySelectorAll('[data-decided]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.decided === (state.decided ?? ''))));
  const closed = payload.meta?.decided?.closed ?? 0;
  dom.mineDecidedN.textContent = closed ? `(${fmt(closed)})` : '';
  const asOf = payload.meta?.asOf;
  dom.mineAsof.textContent = asOf ? `Matched ${relativeTime(asOf)} against ${fmt(payload.meta.checked ?? 0)} packages` : '';
}

/** Load the personal feed. False when a card stands in for the table. */
async function loadMine(controller) {
  const token = sessionToken();
  if (!token) {
    showMine(GATES.out);
    return false;
  }
  const p = params({ forApi: true });
  if (state.project) p.set('project', state.project);
  if (state.rel) p.set('rel', state.rel);
  if (state.decided) p.set('decided', state.decided);
  const response = await fetch(`/account/api/feed/mine?${p}`, { signal: controller.signal, headers: { Authorization: `Bearer ${token}` } });
  if (response.status === 401) {
    showMine(GATES.out);
    return false;
  }
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.error ?? `Request failed (${response.status})`);
  if (body.keepInventory === false) {
    showMine(GATES.off);
    return false;
  }
  if (!(body.projects ?? []).length) {
    dom.scopeMineN.textContent = '';
    showMine(GATES.empty);
    return false;
  }
  showMine(null);
  lastPayload = body;
  renderMineBar(body);
  renderFeed(body);
  return true;
}

dom.scope.addEventListener('click', (event) => {
  const button = event.target.closest('[data-scope]');
  if (!button) return;
  const mine = button.dataset.scope === 'mine';
  if (mine === state.mine) return;
  state.mine = mine;
  state.project = '';
  state.rel = '';
  state.decided = '';
  state.days = defaultDays();
  selected.clear();
  dom.exportBtn.textContent = 'Export CSV';
  apply();
});

dom.mineProject.addEventListener('change', () => {
  state.project = dom.mineProject.value;
  apply();
});

dom.mineRel.addEventListener('click', (event) => {
  const button = event.target.closest('[data-rel]');
  if (!button) return;
  state.rel = button.dataset.rel;
  apply();
});

dom.mineDecided.addEventListener('click', (event) => {
  const button = event.target.closest('[data-decided]');
  if (!button) return;
  state.decided = button.dataset.decided;
  apply();
});

/* ---------- triage decisions ---------- */

const decideEl = (id) => document.getElementById(id);
let deciding = null;

function syncDecideForm() {
  const status = decideEl('decide-status').value;
  decideEl('decide-just-wrap').hidden = status !== 'not_affected';
  decideEl('decide-exp-wrap').hidden = status !== 'risk_accepted';
  decideEl('decide-note-req').textContent = status === 'risk_accepted' ? '(required)' : '(optional)';
}

function openDecide(target) {
  deciding = target;
  const d = target.decision;
  const in90 = new Date(Date.now() + 90 * 86_400_000).toISOString().slice(0, 10);
  decideEl('decide-what').textContent = `${target.advisory} · ${target.package}@${target.version} · ${target.project}`;
  decideEl('decide-status').value = d?.status ?? 'not_affected';
  decideEl('decide-just').value = d?.justification ?? 'vulnerable_code_not_in_execute_path';
  decideEl('decide-exp').value = d?.expiresAt && !d.expired ? d.expiresAt.slice(0, 10) : in90;
  decideEl('decide-exp').min = new Date(Date.now() + 86_400_000).toISOString().slice(0, 10);
  decideEl('decide-exp').max = new Date(Date.now() + 365 * 86_400_000).toISOString().slice(0, 10);
  decideEl('decide-note').value = '';
  decideEl('decide-all').checked = Boolean(d?.allProjects);
  decideEl('decide-clear').hidden = !d?.id;
  decideEl('decide-msg').textContent = '';
  syncDecideForm();
  dom.decide.showModal();
}

async function decisionRequest(url, init) {
  const response = await fetch(url, {
    ...init,
    headers: { Authorization: `Bearer ${sessionToken()}`, 'Content-Type': 'application/json' },
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.error ?? `Request failed (${response.status})`);
  return body;
}

dom.feed.addEventListener('click', (event) => {
  const button = event.target.closest('[data-decide]');
  if (!button) return;
  try {
    openDecide(JSON.parse(button.dataset.decide));
  } catch {
    /* a malformed attribute is not worth an error */
  }
});
decideEl('decide-status').addEventListener('change', syncDecideForm);
document.getElementById('mine-vex')?.addEventListener('click', async (event) => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    const response = await fetch('/account/api/decisions/export', { headers: { Authorization: `Bearer ${sessionToken()}` } });
    if (!response.ok) throw new Error((await response.json().catch(() => ({}))).error ?? 'Export failed');
    const url = URL.createObjectURL(await response.blob());
    const a = Object.assign(document.createElement('a'), { href: url, download: 'cvefeed.openvex.json' });
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (error) {
    button.title = error.message;
  } finally {
    button.disabled = false;
  }
});
decideEl('decide-cancel').addEventListener('click', () => dom.decide.close());
decideEl('decide-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  if (!deciding) return;
  const status = decideEl('decide-status').value;
  const note = decideEl('decide-note').value.trim();
  const body = {
    project: decideEl('decide-all').checked ? '*' : deciding.project,
    advisory: deciding.advisory,
    ecosystem: deciding.ecosystem,
    package: deciding.package,
    status,
    ...(status === 'not_affected' ? { justification: decideEl('decide-just').value } : {}),
    ...(status === 'risk_accepted' ? { expiresAt: `${decideEl('decide-exp').value}T23:59:59Z` } : {}),
    ...(note ? { note } : {}),
  };
  const msg = decideEl('decide-msg');
  msg.textContent = 'Saving…';
  try {
    // Moving a decision between one project and all of them replaces it.
    if (deciding.decision?.id && Boolean(deciding.decision.allProjects) !== decideEl('decide-all').checked) {
      await decisionRequest(`/account/api/decisions/${encodeURIComponent(deciding.decision.id)}`, { method: 'DELETE' });
    }
    await decisionRequest('/account/api/decisions', { method: 'POST', body: JSON.stringify(body) });
    dom.decide.close();
    load();
  } catch (error) {
    msg.textContent = error.message;
  }
});
decideEl('decide-clear').addEventListener('click', async () => {
  if (!deciding?.decision?.id) return;
  const msg = decideEl('decide-msg');
  msg.textContent = 'Reopening…';
  try {
    await decisionRequest(`/account/api/decisions/${encodeURIComponent(deciding.decision.id)}`, { method: 'DELETE' });
    dom.decide.close();
    load();
  } catch (error) {
    msg.textContent = error.message;
  }
});

dom.mineGate.addEventListener('click', async (event) => {
  const button = event.target.closest('[data-mine-enable]');
  if (!button) return;
  const msg = dom.mineGate.querySelector('[data-mine-msg]');
  button.disabled = true;
  if (msg) msg.textContent = 'Turning it on…';
  try {
    const response = await fetch('/account/api/inventory/settings', {
      method: 'PUT',
      headers: { Authorization: `Bearer ${sessionToken()}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ keepInventory: true }),
    });
    if (!response.ok) throw new Error((await response.json().catch(() => ({}))).error ?? 'It could not be turned on.');
    load({ showSkeletons: true });
  } catch (error) {
    button.disabled = false;
    if (msg) msg.textContent = error.message;
  }
});

async function load({ showSkeletons = false } = {}) {
  if (inFlight) inFlight.abort();
  const controller = new AbortController();
  inFlight = controller;

  dom.results.setAttribute('aria-busy', 'true');
  // A filter or page change keeps the old rows up until the new ones land;
  // dim them and run a bar along the top so it is plain they are stale.
  if (lastPayload) dom.results.classList.add('is-refreshing');
  renderControls();
  if (showSkeletons) {
    dom.feed.innerHTML = skeletonRows();
    dom.empty.hidden = true;
  }

  try {
    if (state.mine) {
      const done = await loadMine(controller);
      if (!done) return;
    } else {
      showMine(null);
      const response = await fetch(`/api/feed?${params({ forApi: true })}`, { signal: controller.signal });
      if (!response.ok) {
        const body = await response.json().catch(() => ({}));
        throw new Error(body.detail ?? body.error ?? `Request failed (${response.status})`);
      }
      lastPayload = await response.json();
      renderFeed(lastPayload);
    }
  } catch (error) {
    if (error.name === 'AbortError') return;
    // Rows the server sent are real; a failed refresh is no reason to blank them.
    if (!dom.feed.querySelector('[data-server-row]')) dom.feed.innerHTML = '';
    dom.empty.hidden = true;
    dom.pager.innerHTML = '';
    dom.notices.innerHTML = `<div class="notice" data-kind="error">${escapeHtml(error.message)}. The upstream registers may be rate-limiting; it will retry.</div>`;
  } finally {
    if (inFlight === controller) {
      inFlight = null;
      dom.results.classList.remove('is-refreshing');
    }
  }
}

/* ---------- interaction ---------- */

function apply({ resetPage = true } = {}) {
  if (resetPage) state.page = 1;
  writeUrl();
  load();
}

function toggle(set, value, on) {
  if (on) set.add(value);
  else set.delete(value);
}

document.querySelector('.side').addEventListener('change', (event) => {
  const box = event.target.closest('input[data-group]');
  if (!box) return;
  const { group } = box.dataset;
  if (group === 'exploit') toggle(state.exploit, box.value, box.checked);
  else if (group === 'severity') toggle(state.severity, box.value, box.checked);
  else if (group === 'stack') {
    state.stackOnly = false;
    toggle(state.stack, box.value, box.checked);
  } else if (group === 'stack-any') {
    state.stackOnly = box.checked;
    if (box.checked) state.stack.clear();
  }
  apply();
});

dom.stackMore.addEventListener('click', () => {
  stackExpanded = !stackExpanded;
  renderFilters(lastPayload?.stats);
});

dom.tabs.addEventListener('click', (event) => {
  const button = event.target.closest('[data-tab]');
  if (!button) return;
  const tab = TABS[button.dataset.tab];
  state.sort = tab.sort;
  state.exploited = tab.exploited;
  apply();
});

dom.days.addEventListener('click', (event) => {
  const button = event.target.closest('[data-days]');
  if (!button) return;
  state.days = Number(button.dataset.days);
  apply();
});

dom.chips.addEventListener('click', (event) => {
  const button = event.target.closest('[data-clear]');
  if (!button) return;
  const what = button.dataset.clear;
  if (what === 'q' || what === 'all') { state.q = ''; state.match = ''; }
  if (what === 'exploit' || what === 'all') state.exploit.clear();
  if (what === 'severity' || what === 'all') state.severity.clear();
  if (what === 'stack' || what === 'all') { state.stack.clear(); state.stackOnly = false; }
  if (what === 'source' || what === 'all') state.source.clear();
  if (what === 'exploited' || what === 'all') state.exploited = false;
  if (what === 'days') state.days = 0;
  if (what === 'all') state.days = defaultDays();
  apply();
});

dom.matchAll.addEventListener('click', (event) => {
  event.preventDefault();
  state.match = 'words';
  apply();
});

dom.reset.addEventListener('click', () => {
  Object.assign(state, { q: '', match: '', sort: DEFAULTS.sort, exploited: false, stackOnly: false, project: '', rel: '' });
  state.days = defaultDays();
  state.severity.clear();
  state.source.clear();
  state.stack.clear();
  state.exploit.clear();
  apply();
});

dom.pager.addEventListener('click', (event) => {
  const button = event.target.closest('[data-page]');
  if (!button || button.disabled) return;
  state.page = Number(button.dataset.page);
  writeUrl();
  load({ showSkeletons: true });
  dom.results.scrollIntoView({ behavior: 'smooth', block: 'start' });
});

dom.feed.addEventListener('change', (event) => {
  const box = event.target.closest('[data-select]');
  if (!box) return;
  toggle(selected, box.dataset.select, box.checked);
  dom.exportBtn.textContent = selected.size ? `Export ${selected.size} as CSV` : 'Export CSV';
});

dom.checkAll.addEventListener('change', () => {
  for (const item of lastPayload?.items ?? []) toggle(selected, item.key ?? idOf(item), dom.checkAll.checked);
  dom.feed.querySelectorAll('[data-select]').forEach((b) => { b.checked = dom.checkAll.checked; });
  dom.exportBtn.textContent = selected.size ? `Export ${selected.size} as CSV` : 'Export CSV';
});

/** The rows on screen, or the ones ticked, as a CSV a spreadsheet will open. */
dom.exportBtn.addEventListener('click', () => {
  const items = (lastPayload?.items ?? []).filter((i) => !selected.size || selected.has(i.key ?? idOf(i)));
  const cell = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const header = ['id', 'score', 'severity', 'vendor', 'product', 'title', 'exploited', 'ransomware', 'exploit_maturity', 'kev_due', 'epss_percent', 'published', 'sources', 'url'];
  if (state.mine) header.push('affects');
  const rows = items.map((i) => [
    idOf(i), i.score, i.severity, i.vendor, i.product, i.title, i.exploited ? 'yes' : 'no', i.kev?.ransomware ? 'yes' : 'no',
    i.exploitation?.maturity ?? 'none', i.kev?.dueDate ?? '', Number.isFinite(i.epss) ? i.epss : '', i.published ?? '',
    (i.sourceIds ?? []).join(' '), i.href ?? `${location.origin}/cve/${encodeURIComponent(idOf(i))}`,
    ...(state.mine
      ? [(i.affects ?? []).map((a) => `${a.project}: ${a.package}@${a.version} (${a.rel === 'direct' ? 'direct' : a.rel === 'transitive' ? `via ${(a.via ?? []).join(' > ') || 'another package'}` : 'unknown'}${a.fixedBy ? `, fix ${a.fixedBy}` : ''})`).join('; ')]
      : []),
  ].map(cell).join(','));
  const blob = new Blob([[header.join(','), ...rows].join('\n')], { type: 'text/csv' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = `cvefeed-${state.mine ? 'my-dependencies-' : ''}${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
});

dom.copyApi.addEventListener('click', async () => {
  const p = params({ forApi: true });
  p.delete('page');
  const command = `curl "${location.origin}/api/feed?${p}"`;
  const shell = window.CvefeedShell;
  const ok = shell ? await shell.copyText(command) : false;
  if (ok) shell.toast('API query copied');
  dom.copyApi.dataset.copied = ok ? 'yes' : 'failed';
  setTimeout(() => delete dom.copyApi.dataset.copied, 1400);
});

/* ---------- boot ---------- */

// The facet definitions come from the server, so the page never hardcodes
// the taxonomy.
async function loadStackFacets() {
  try {
    const response = await fetch('/api/stack');
    if (!response.ok) return;
    stackCategories = (await response.json()).categories ?? [];
  } catch {
    stackCategories = [];
  }
}

readUrl();
renderControls();
// The bare feed arrives with its rows already in the page; keep them up until
// the live ones land.
const hasServerRows = Boolean(dom.feed.querySelector('[data-server-row]'));
if (!hasServerRows) dom.feed.innerHTML = skeletonRows();
await loadStackFacets();
renderFilters(null);
load({ showSkeletons: !hasServerRows });
loadDeadlines();

setInterval(() => {
  if (document.visibilityState !== 'visible' || inFlight) return;
  load();
  loadDeadlines();
}, 5 * 60_000);
