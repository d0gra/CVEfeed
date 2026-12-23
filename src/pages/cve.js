/**
 * One page per vulnerability.
 *
 * This is the part of the site worth indexing: people search for a CVE number,
 * and a page that merges what five registers say about it - with exploitation
 * status, EPSS and the AI-stack classification - is worth more than any of them
 * alone. Rendered on the server so it is readable without JavaScript.
 *
 * The order follows the question a reader brings: is this being used against
 * people (the callout), what exists to do it (exploits), am I running it
 * (affected), and where can I read more (references).
 */
import { breadcrumbJsonLd, escapeHtml, ICON_COPY, ICON_OUT, layout, truncate } from './layout.js';
import { pocSection } from './pocSection.js';
import { slugFor } from './hubs.js';

const SOURCE_LABELS = {
  nvd: 'NVD',
  kev: 'CISA KEV',
  github: 'GitHub Advisories',
  euvd: 'ENISA EUVD',
  cisa: 'CISA advisories',
};

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

const parseDate = (value) => {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
};

const fullDate = (value) => {
  const date = parseDate(value);
  return date ? `${MONTHS[date.getUTCMonth()]} ${date.getUTCDate()}, ${date.getUTCFullYear()}` : null;
};

const shortDate = (value) => {
  const date = parseDate(value);
  return date ? `${MONTHS[date.getUTCMonth()]} ${date.getUTCDate()}` : null;
};

/** Whole days from today (UTC) to a calendar date: 0 today, -2 two days ago. */
function daysUntil(value) {
  const date = parseDate(value);
  if (!date) return null;
  const today = new Date();
  const a = Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate());
  const b = Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate());
  return Math.round((b - a) / 86_400_000);
}

const severityWord = (item) => (item.severity === 'none' || !item.severity ? 'Unscored' : item.severity.replace(/^./, (c) => c.toUpperCase()));

const SEV_PILL = { critical: 'pill-crit', high: 'pill-high', medium: 'pill-med', low: 'pill-low' };

const outLink = (url, label, cls = '') =>
  `<a${cls ? ` class="${cls}"` : ''} href="${escapeHtml(url)}" rel="noopener nofollow" target="_blank">${label} ${ICON_OUT}</a>`;

/** A one-line summary that works as a meta description and as a page lede. */
export function cveSummary(item, id) {
  const bits = [];
  bits.push(item.score != null ? `CVSS ${item.score} ${severityWord(item).toLowerCase()}` : 'Unscored');
  if (item.exploited) bits.push('known exploited');
  else if (item.exploitation?.weaponized) bits.push('Metasploit module available');
  else if (item.exploitation?.publicExploit) bits.push('public exploit available');
  else if (item.exploitation?.publicPoc) bits.push('public PoC available');
  if (item.stack?.subjects?.length) bits.push(`affects ${item.stack.subjects.join(', ')}`);
  const head = `${id}: ${bits.join(', ')}.`;
  return truncate(`${head} ${item.description || item.title || ''}`, 158);
}

/* ---------- CVSS ---------- */

const CVSS_NAMES = {
  AV: ['Attack vector', { N: 'Network', A: 'Adjacent', L: 'Local', P: 'Physical' }],
  AC: ['Attack complexity', { L: 'Low', H: 'High', M: 'Medium' }],
  AT: ['Attack requirements', { N: 'None', P: 'Present' }],
  PR: ['Privileges required', { N: 'None', L: 'Low', H: 'High' }],
  Au: ['Authentication', { N: 'None', S: 'Single', M: 'Multiple' }],
  UI: ['User interaction', { N: 'None', R: 'Required', P: 'Passive', A: 'Active' }],
  S: ['Scope', { U: 'Unchanged', C: 'Changed' }],
  C: ['Confidentiality', { H: 'High', L: 'Low', N: 'None', C: 'Complete', P: 'Partial' }],
  I: ['Integrity', { H: 'High', L: 'Low', N: 'None', C: 'Complete', P: 'Partial' }],
  A: ['Availability', { H: 'High', L: 'Low', N: 'None', C: 'Complete', P: 'Partial' }],
  VC: ['Confidentiality', { H: 'High', L: 'Low', N: 'None' }],
  VI: ['Integrity', { H: 'High', L: 'Low', N: 'None' }],
  VA: ['Availability', { H: 'High', L: 'Low', N: 'None' }],
  SC: ['Downstream confidentiality', { H: 'High', L: 'Low', N: 'None' }],
  SI: ['Downstream integrity', { H: 'High', L: 'Low', N: 'None' }],
  SA: ['Downstream availability', { H: 'High', L: 'Low', N: 'None' }],
};

/** The base metrics of a CVSS vector, in plain words. Temporal parts are left out. */
function parseVector(vector) {
  if (!vector) return {};
  const out = {};
  for (const part of String(vector).split('/')) {
    const [k, v] = part.split(':');
    if (CVSS_NAMES[k] && CVSS_NAMES[k][1][v] && !out[k]) out[k] = CVSS_NAMES[k][1][v];
  }
  return out;
}

function reachLine(metrics) {
  const where = { Network: 'Network', Adjacent: 'Adjacent network', Local: 'Local access', Physical: 'Physical access' }[metrics.AV];
  if (!where) return null;
  const parts = [where];
  if (metrics.PR === 'None' || metrics.Au === 'None') parts.push('no privileges');
  else if (metrics.PR) parts.push(`${metrics.PR.toLowerCase()} privileges`);
  if (metrics.UI === 'None') parts.push('no user action');
  else if (metrics.UI) parts.push('needs a user to act');
  return parts.join(', ');
}

function cvssSection(item) {
  if (!item.vector && item.score == null) return '';
  const metrics = parseVector(item.vector);
  const cells = Object.entries(metrics)
    .map(([k, v]) => {
      const bad = ['High', 'Network', 'None', 'Low', 'Changed', 'Complete'].includes(v) &&
        ((['C', 'I', 'A', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA'].includes(k) && (v === 'High' || v === 'Complete')) ||
          (k === 'AV' && v === 'Network') || (['PR', 'UI', 'Au', 'AT'].includes(k) && v === 'None') || (k === 'AC' && v === 'Low') || (k === 'S' && v === 'Changed'));
      return `<div class="cvss-cell"><div class="cvss-k">${escapeHtml(CVSS_NAMES[k][0])}</div><div class="cvss-v${bad ? ' bad' : ''}">${escapeHtml(v)}</div></div>`;
    })
    .join('');
  return `<section class="sec" id="cvss">
    <div class="sec-head"><h2 class="sec-title">CVSS${item.scoreVersion ? ` ${escapeHtml(item.scoreVersion)}` : ''} · ${item.score != null ? escapeHtml(Number(item.score).toFixed(1)) : 'unscored'}</h2>${
      item.assigner ? `<span class="sec-note">Scored by ${escapeHtml(item.assigner)}</span>` : ''
    }</div>
    ${cells ? `<div class="cvss-grid">${cells}</div>` : ''}
    ${item.vector ? `<div class="cvss-vector mono">${escapeHtml(item.vector)}</div>` : ''}
  </section>`;
}

/* ---------- exploits ---------- */

const KIND_PILL = {
  metasploit: ['Metasploit', 'pill-high', 'Weaponised'],
  exploitdb: ['Exploit-DB', 'pill-high', 'Exploit code'],
  'poc-index': ['PoC index', 'pill-med', 'Listing'],
  nuclei: ['Nuclei template', '', 'Detects'],
  poc: ['Public PoC', 'pill-med', 'Exploit code'],
};

function exploitRows(x, pocRepos = []) {
  const rows = [];
  for (const link of x?.links ?? []) {
    // The index listing is redundant once the repositories themselves are here.
    if (link.kind === 'poc-index' && pocRepos.length) continue;
    const key = /metasploit/i.test(link.source) ? 'metasploit'
      : /exploit-?db/i.test(link.source) ? 'exploitdb'
        : /nuclei/i.test(link.source) ? 'nuclei'
          : link.kind === 'poc-index' ? 'poc-index' : 'poc';
    const [label, cls, maturity] = KIND_PILL[key];
    rows.push({ label, cls, maturity, url: link.url, text: link.label ?? link.url, stars: null, mono: false });
  }
  for (const repo of pocRepos) {
    rows.push({ label: 'Public PoC', cls: 'pill-med', maturity: 'Exploit code', url: repo.url, text: repo.label, stars: repo.stars ?? null, mono: true });
  }
  return rows;
}

function exploitsSection(item, rows, { canSubmit = false } = {}) {
  const body = rows.length
    ? `<div class="tablewrap scroll"><table class="t">
        <thead><tr><th>Kind</th><th>What exists</th><th>Maturity</th><th class="r">Stars</th></tr></thead>
        <tbody>${rows
          .map(
            (r, i) => `<tr${i >= 8 ? ' class="more-row" hidden' : ''}>
              <td><span class="pill ${r.cls}">${escapeHtml(r.label)}</span></td>
              <td><a${r.mono ? ' class="mono small"' : ''} href="${escapeHtml(r.url)}" rel="noopener nofollow" target="_blank">${escapeHtml(r.text)}</a></td>
              <td class="muted">${escapeHtml(r.maturity)}</td>
              <td class="r">${r.stars ? `<span class="mono small muted">★ ${Number(r.stars).toLocaleString('en-US')}</span>` : '<span class="ghost">–</span>'}</td>
            </tr>`,
          )
          .join('')}</tbody></table></div>
        ${rows.length > 8 ? `<button type="button" class="link-btn" data-show-more="#ex">Show ${rows.length - 8} more</button>` : ''}`
    : `<div class="empty-box"><strong>No public exploit found</strong><p>Nothing in Exploit-DB, Metasploit, Nuclei or public proof-of-concept repositories. That is an absence of evidence, not proof that none exists.</p></div>`;

  return `<section class="sec" id="ex">
    <div class="sec-head"><h2 class="sec-title">Exploits available</h2><span class="sec-note">Links are listed, never fetched</span></div>
    ${body}
    ${
      canSubmit
        ? `<div class="poc-cta"><span><strong>Know of one that is not listed?</strong> Share a proof of concept for defenders.</span><a class="btn2 sm" href="#poc-submit">Submit a PoC</a></div>`
        : ''
    }
  </section>`;
}

/* ---------- affected ---------- */

/**
 * The affected software, linked to its own page where one exists.
 *
 * This is the internal linking that makes thousands of CVE pages crawlable:
 * without it they are reachable only from a sitemap and a client-rendered
 * dashboard, which is a poor structure however good each page is.
 */
function affectedRows(item) {
  const rows = [];
  const vendors = item.vendors ?? [];
  const products = item.products ?? [];
  for (const product of products.slice(0, 12)) {
    rows.push({
      a: vendors.length === 1 ? `<a href="/vendor/${slugFor(vendors[0])}">${escapeHtml(vendors[0])}</a>` : '<span class="ghost">–</span>',
      b: `<a href="/product/${slugFor(product)}">${escapeHtml(product)}</a>`,
      c: 'Product',
    });
  }
  if (!products.length) {
    for (const vendor of vendors) rows.push({ a: `<a href="/vendor/${slugFor(vendor)}">${escapeHtml(vendor)}</a>`, b: '<span class="ghost">–</span>', c: 'Vendor' });
  }
  for (const pkg of (item.packages ?? []).slice(0, 12)) {
    rows.push({
      a: escapeHtml(pkg.ecosystem ?? 'Package'),
      b: `<a class="mono small" href="/package/${slugFor(pkg.name)}">${escapeHtml(pkg.name)}</a>`,
      c: `<a href="/dependencies?pkg=${encodeURIComponent(pkg.name)}${pkg.ecosystem ? `&amp;eco=${encodeURIComponent(pkg.ecosystem)}` : ''}">Check your version</a>`,
    });
  }
  // Older records predate the structured names and only have the joined
  // strings; they still deserve a line, just without links.
  if (!rows.length && (item.vendor || item.product)) {
    rows.push({ a: escapeHtml(item.vendor ?? '–'), b: escapeHtml(item.product ?? '–'), c: 'From the advisory' });
  }
  return rows;
}

function affectedSection(rows) {
  if (!rows.length) return '';
  const hasPackages = rows.some((r) => r.c.includes('Check your version'));
  return `<section class="sec" id="af">
    <div class="sec-head"><h2 class="sec-title">Affected</h2><span class="sec-note">${hasPackages ? 'Packages from GitHub Advisories' : 'From NVD and the advisory'}</span></div>
    <div class="tablewrap scroll"><table class="t">
      <thead><tr><th>${hasPackages ? 'Vendor or ecosystem' : 'Vendor'}</th><th>${hasPackages ? 'Product or package' : 'Product'}</th><th></th></tr></thead>
      <tbody>${rows.map((r) => `<tr><td>${r.a}</td><td>${r.b}</td><td class="muted">${r.c}</td></tr>`).join('')}</tbody>
    </table></div>
  </section>`;
}

/* ---------- references ---------- */

const hostOf = (url) => {
  try {
    return new URL(url).hostname.replace(/^www\./, '');
  } catch {
    return null;
  }
};

function refType(ref, item) {
  const tags = (ref.tags ?? []).join(' ').toLowerCase();
  const host = hostOf(ref.url) ?? '';
  if (/exploit/.test(tags) || /exploit-db|packetstorm|metasploit/.test(host)) return ['Exploit', 'pill-high'];
  if (/vendor advisory|patch|release notes/.test(tags)) return ['Vendor', ''];
  if (/government|\.gov$|cert\./.test(tags + ' ' + host)) return ['Government', ''];
  if (/github\.com/.test(host)) return ['Code', ''];
  if ((item.vendors ?? []).some((v) => host.includes(String(v).toLowerCase().split(/\s+/)[0]))) return ['Vendor', ''];
  if (/third party/.test(tags)) return ['Advisory', ''];
  return ['Reference', 'pill-quiet'];
}

function referencesSection(item, refs) {
  if (!refs.length) return '';
  const hosts = new Set(refs.map((r) => hostOf(r.url)).filter(Boolean));
  return `<section class="sec" id="ref">
    <div class="sec-head"><h2 class="sec-title">References</h2><span class="sec-note">${refs.length} link${refs.length === 1 ? '' : 's'} · ${hosts.size} host${hosts.size === 1 ? '' : 's'}</span></div>
    <div class="tablewrap scroll"><table class="t">
      <thead><tr><th>Type</th><th>Host</th><th>Link</th></tr></thead>
      <tbody>${refs
        .map((r) => {
          const [type, cls] = refType(r, item);
          const host = hostOf(r.url) ?? r.url;
          let path = '';
          try {
            const u = new URL(r.url);
            path = `${u.pathname}${u.search}`.replace(/^\/$/, '');
          } catch { /* shown as the host */ }
          return `<tr><td><span class="pill ${cls}">${escapeHtml(type)}</span></td><td>${outLink(r.url, escapeHtml(host))}</td><td class="muted ref-path">${escapeHtml(truncate(path, 70))}</td></tr>`;
        })
        .join('')}</tbody>
    </table></div>
  </section>`;
}

/* ---------- the callout and the timeline ---------- */

function deadlineSentence(dueDate) {
  const n = daysUntil(dueDate);
  if (n === null) return null;
  if (n === 0) return "CISA's remediation deadline for federal agencies is today.";
  if (n === 1) return "CISA's remediation deadline for federal agencies is tomorrow.";
  if (n > 1) return `CISA's remediation deadline for federal agencies is ${fullDate(dueDate)}, in ${n} days.`;
  return `CISA's remediation deadline for federal agencies passed on ${fullDate(dueDate)}.`;
}

function vendorAdvisory(item) {
  const ref = (item.references ?? []).find((r) => /vendor advisory|patch/i.test((r.tags ?? []).join(' ')));
  return ref?.url ?? null;
}

function evidenceCards(item, rows, metrics) {
  const cards = [];
  if (item.kev) {
    cards.push(['Evidence', item.kev.dateAdded ? `Listed in CISA KEV on ${shortDate(item.kev.dateAdded)}` : 'Listed in CISA KEV', item.kev.ransomware ? 'Known ransomware use' : 'No known ransomware use']);
  }
  const repos = rows.filter((r) => r.label === 'Public PoC').length;
  const kinds = [...new Set(rows.filter((r) => r.label !== 'Public PoC').map((r) => r.label))];
  const code = [...kinds, repos ? `${repos} PoC ${repos === 1 ? 'repository' : 'repositories'}` : null].filter(Boolean).join(', ');
  const topStars = Math.max(0, ...rows.map((r) => r.stars ?? 0));
  cards.push(['Exploit code', code || 'None found', topStars ? `Most starred: ${topStars.toLocaleString('en-US')}` : 'Exploit-DB, Metasploit, Nuclei, GitHub']);
  const reach = reachLine(metrics);
  cards.push(['Reach', reach ?? 'Not scored', item.stack?.subjects?.length ? `AI stack: ${item.stack.subjects.slice(0, 3).join(', ')}` : (item.vector ? 'From the CVSS vector' : 'No CVSS vector yet')]);
  return `<div class="callout-cards">${cards
    .map(([k, v, note]) => `<div class="callout-card"><div class="lbl">${escapeHtml(k)}</div><div class="callout-card-v">${escapeHtml(v)}</div><div class="callout-card-n">${escapeHtml(note)}</div></div>`)
    .join('')}</div>`;
}

function callout(item, rows, metrics) {
  const x = item.exploitation ?? {};
  const advisory = vendorAdvisory(item);
  const actions = [
    advisory ? outLink(advisory, 'Vendor advisory', 'btn') : '',
    item.kev?.requiredAction
      ? `<button type="button" class="btn2" data-copy="${escapeHtml(item.kev.requiredAction)}" data-copy-toast="Required action copied">Copy required action</button>`
      : '',
  ].join('');

  if (item.exploited || item.kev) {
    const since = item.kev?.dateAdded ? `Exploited since at least ${fullDate(item.kev.dateAdded)}` : 'Exploitation has been observed in the wild';
    const extra = [
      item.kev?.ransomware ? 'used in ransomware campaigns' : null,
    ].filter(Boolean);
    const code = rows.length
      ? ` Public exploit material exists (${[...new Set(rows.map((r) => r.label))].join(', ').toLowerCase()}), so attempting this costs an attacker little.`
      : '';
    return `<div class="callout callout-crit">
      <div class="callout-top">
        <div>
          <div class="callout-tag"><span class="dot dot-crit"></span>Patch now</div>
          <div class="callout-head">${escapeHtml(deadlineSentence(item.kev?.dueDate) ?? 'This is on CISA’s list of known exploited vulnerabilities.')}</div>
          <div class="callout-body">${escapeHtml(`${since}${extra.length ? ` and ${extra.join(', ')}` : ''}.${code}`)}</div>
        </div>
        ${actions ? `<div class="row" style="gap:8px">${actions}</div>` : ''}
      </div>
      ${evidenceCards(item, rows, metrics)}
    </div>`;
  }

  if (x.weaponized || x.publicExploit || x.publicPoc) {
    const head = x.weaponized
      ? 'A ready-made Metasploit module exists.'
      : x.publicExploit
        ? 'A public exploit is archived and downloadable.'
        : 'Proof-of-concept code is published.';
    return `<div class="callout callout-high">
      <div class="callout-top">
        <div>
          <div class="callout-tag"><span class="dot dot-high"></span>Exploit code is public</div>
          <div class="callout-head">${escapeHtml(head)}</div>
          <div class="callout-body">Not on CISA's list of exploited vulnerabilities, but anyone can try it.${x.scannable ? ' A Nuclei template means it is scanned for at internet scale.' : ''}</div>
        </div>
        ${actions ? `<div class="row" style="gap:8px">${actions}</div>` : ''}
      </div>
      ${evidenceCards(item, rows, metrics)}
    </div>`;
  }
  return '';
}

function timeline(item) {
  const events = [
    [item.published, 'Published', (item.sourceIds ?? []).filter((s) => s !== 'kev').map((s) => SOURCE_LABELS[s] ?? s).slice(0, 2).join(' and ') || 'First record', 'var(--faint)'],
    [item.kev?.dateAdded, 'Seen exploited', 'Added to CISA KEV', 'var(--crit)'],
    [item.modified && item.modified !== item.published ? item.modified : null, 'Last updated', 'Latest change at a source', 'var(--faint)'],
    [item.kev?.dueDate, 'Federal deadline', (() => {
      const n = daysUntil(item.kev?.dueDate);
      return n === null ? '' : n === 0 ? 'Today' : n > 0 ? `In ${n} day${n === 1 ? '' : 's'}` : `${-n} day${n === -1 ? '' : 's'} ago`;
    })(), 'var(--crit)'],
  ]
    .filter(([date]) => parseDate(date))
    .sort((a, b) => parseDate(a[0]) - parseDate(b[0]));
  if (events.length < 2) return '';
  return `<div class="timeline" style="--n:${events.length}">${events
    .map(
      ([date, what, note, color]) => `<div class="tl-step"><span class="tl-dot" style="border-color:${color}"></span><div class="mono tl-date">${escapeHtml(shortDate(date))}</div><div class="tl-what">${escapeHtml(what)}</div><div class="tl-note">${escapeHtml(note)}</div></div>`,
    )
    .join('')}</div>`;
}

/* ---------- the side column ---------- */

/** 99.12 -> "99th"; percentiles are shown rounded down, never up. */
function ordinalPercentile(value) {
  const n = Math.floor(Number(value));
  const tens = n % 100;
  const suffix = tens >= 11 && tens <= 13 ? 'th' : ({ 1: 'st', 2: 'nd', 3: 'rd' }[n % 10] ?? 'th');
  return `${n}${suffix}`;
}

/**
 * CISA's three SSVC decision points, as chips. Exploitation "active" and
 * Technical Impact "total" are the ones that change a decision, so they
 * carry the warning colours.
 */
function ssvcHtml(ssvc) {
  if (!ssvc || (!ssvc.exploitation && !ssvc.automatable && !ssvc.technicalImpact)) return null;
  const tone = { active: 'pill-crit', poc: 'pill-high', none: 'pill-quiet', yes: 'pill-high', no: 'pill-quiet', total: 'pill-crit', partial: 'pill-med' };
  const chip = (label, value) =>
    value ? `<span class="pill ${tone[value] ?? 'pill-quiet'}" title="${escapeHtml(label)}: ${escapeHtml(value)}">${escapeHtml(label)}: ${escapeHtml(value)}</span>` : '';
  return `<span class="ssvc">${[
    chip('Exploitation', ssvc.exploitation),
    chip('Automatable', ssvc.automatable),
    chip('Impact', ssvc.technicalImpact),
  ].join(' ')}</span>`;
}

function aside(item, id, origin, { canSubmit = false } = {}) {
  const n = daysUntil(item.kev?.dueDate);
  const kv = [
    ['CVSS', item.score != null ? `<span class="mono">${escapeHtml(Number(item.score).toFixed(1))}</span>${item.scoreVersion ? ` v${escapeHtml(item.scoreVersion)}` : ''}` : 'Not yet scored'],
    ['EPSS', Number.isFinite(item.epss)
      ? `<span class="mono">${escapeHtml(item.epss)}%</span> in 30 days` +
        (Number.isFinite(item.epssPercentile) ? ` · <span class="mono">${escapeHtml(ordinalPercentile(item.epssPercentile))}</span> percentile` : '') +
        (item.epssDate ? `<span class="muted small"> · FIRST, ${escapeHtml(shortDate(item.epssDate))}</span>` : '')
      : null],
    ['CISA SSVC', ssvcHtml(item.ssvc)],
    ['Known exploited', item.exploited ? `Yes${item.kev?.dateAdded ? ` · ${escapeHtml(shortDate(item.kev.dateAdded))}` : ''}` : 'Not in CISA KEV'],
    ['Ransomware', item.kev ? (item.kev.ransomware ? 'Known use' : 'None known') : null],
    ['Deadline', item.kev?.dueDate ? `${escapeHtml(shortDate(item.kev.dueDate))}${n === 0 ? ' · today' : n < 0 ? ' · passed' : ''}` : null],
    ['Published', escapeHtml(fullDate(item.published) ?? '') || null],
    ['Updated', escapeHtml(fullDate(item.modified) ?? '') || null],
    ['Weakness', item.cwes?.length ? item.cwes.slice(0, 3).map((c) => {
      const num = String(c).match(/CWE-(\d+)/)?.[1];
      return num ? `<a href="https://cwe.mitre.org/data/definitions/${num}.html" rel="noopener nofollow" target="_blank">${escapeHtml(c)}</a>` : escapeHtml(c);
    }).join(', ') : null],
    ['Assigner', (item.assigner || item.cna?.assigner) ? escapeHtml(item.assigner || item.cna.assigner) : null],
    ['CVE.org', item.cna?.state === 'REJECTED'
      ? '<span class="pill pill-crit">Rejected by the CNA</span>'
      : item.cna ? `<a href="https://www.cve.org/CVERecord?id=${encodeURIComponent(item.cveId ?? id)}" rel="noopener nofollow" target="_blank">CNA record</a>${item.cna.updated ? `<span class="muted small"> · updated ${escapeHtml(shortDate(item.cna.updated))}</span>` : ''}` : null],
    ['AI stack', item.stack?.categories?.length
      ? item.stack.categories.map((c, i) => `<a href="/ai-stack/${encodeURIComponent(c)}">${escapeHtml(item.stack.categoryNames?.[i] ?? c)}</a>`).join(', ')
      : null],
  ].filter(([, v]) => v);

  const links = Object.entries(item.links ?? {}).filter(([, url]) => url);
  const vendor = (item.vendors ?? [])[0] ?? null;

  return `<aside class="side right cve-side">
    <div class="card card-pad"><div class="lbl">At a glance</div><div style="margin-top:6px">${kv.map(([k, v]) => `<div class="kv"><span>${escapeHtml(k)}</span><span>${v}</span></div>`).join('')}</div></div>
    ${
      links.length
        ? `<div class="card card-pad"><div class="lbl">Original advisories</div><div class="src-list">${links
            .map(([sid, url]) => `<a class="row between" href="${escapeHtml(url)}" rel="noopener nofollow" target="_blank"><span>${escapeHtml(SOURCE_LABELS[sid] ?? sid)}</span>${ICON_OUT}</a>`)
            .join('')}</div></div>`
        : ''
    }
    ${
      canSubmit
        ? `<div class="card card-pad"><div class="lbl">Contribute</div>
            <p class="small muted" style="margin:8px 0 12px">Have a proof of concept for ${escapeHtml(id)}? Share it, reviewed before it appears.</p>
            <a class="btn2 sm" href="#poc-submit">Submit a PoC</a></div>`
        : ''
    }
    <div class="card card-pad"><div class="lbl">Use it in code</div>
      <pre class="code wrap" style="margin-top:10px">curl ${escapeHtml(origin)}/api/cve/${escapeHtml(id)}</pre>
      <div class="small faint" style="margin:10px 0 6px">Or from an agent</div>
      <pre class="code wrap">get_cve { "id": "${escapeHtml(id)}" }</pre>
      <a class="small" style="display:inline-block;margin-top:10px" href="/mcp">Connect your agent →</a>
    </div>
    ${
      vendor
        ? `<div class="card card-pad"><div class="lbl">More from ${escapeHtml(vendor)}</div><div class="src-list">
            <a class="row between" href="/vendor/${slugFor(vendor)}"><span>All records</span><span>→</span></a>
            <a class="row between" href="/feed?q=${encodeURIComponent(vendor)}&amp;exploit=observed&amp;days=0"><span>Exploited in the wild</span><span>→</span></a>
          </div></div>`
        : ''
    }
  </aside>`;
}

/**
 * What the record affects, short enough for a title: people search for the
 * product as often as for the ID. '' when no source names one, or the name is
 * too long to leave room for the rest.
 */
function subjectOf(item) {
  const clean = (v) => {
    const s = String(v ?? '').replace(/\s+/g, ' ').trim();
    return /^(n\/?a|unknown|unspecified|\*|-|multiple [a-z]+)$/i.test(s) ? '' : s;
  };
  const vendor = clean(item.vendor ?? item.vendors?.[0]);
  const product = clean(item.product ?? item.products?.[0]);
  const first = (s) => s.toLowerCase().split(/[\s_-]/)[0];
  // "FlowiseAI Flowise" and "Apache Software Foundation Apache Syncope" say it twice.
  const repeats = vendor && product && (vendor.toLowerCase().startsWith(first(product)) || first(vendor) === first(product));
  const names = [
    product && vendor && !repeats ? `${vendor} ${product}` : '',
    product,
    clean(item.packages?.[0]?.name),
    clean(item.stack?.subjects?.[0]),
    vendor,
  ];
  return names.find((n) => n && n.length <= 32) ?? '';
}

/**
 * The headline, chosen by what the page can actually answer.
 *
 * "CVE-X exploit" and "CVE-X PoC" are what people type, and a page carrying a
 * Metasploit module and three PoC repositories genuinely deserves those
 * words. Putting them on the other nine records in ten would be the
 * mass-produced, promises-nothing page that search engines demote whole
 * domains for - and it would be a lie besides, which is the better reason.
 *
 * So the claim follows the evidence, strongest first. The reward for being
 * accurate is that the pages which do rank are the ones that answer the
 * query.
 */
export function headlineFor(item, id) {
  const name = subjectOf(item);
  const lead = name ? `${id} ${name}` : id;
  const x = item.exploitation;
  const has = (kind) => x?.[kind] === true;

  if (item.exploited) return `${lead} — actively exploited in the wild`;
  if (has('weaponized')) return `${lead} — Metasploit module and public exploit`;
  if (has('publicExploit')) return `${lead} — public exploit available`;
  if (has('publicPoc')) return `${lead} — proof of concept and exploit details`;
  if (has('scannable')) return `${lead} — detection template and advisory`;
  if (item.score != null) return `${lead} — CVSS ${item.score} ${severityWord(item).toLowerCase()} advisory`;
  return `${lead} — advisory, affected versions and detection`;
}

/**
 * Questions this page can answer, as structured data.
 *
 * Only ever questions with a real answer on the page - "is there a public
 * exploit" is worth marking up precisely because the answer is sometimes no,
 * and a confident no is a useful result.
 */
function faqFor(item, id, pocRepos, communityPocs) {
  const x = item.exploitation;
  const qa = [];

  const exploitAnswer = item.exploited
    ? `Yes. ${id} is listed in the CISA Known Exploited Vulnerabilities catalog, meaning exploitation has been observed in the wild.`
    : x?.weaponized
      ? `Yes. A Metasploit module exists for ${id}, so a working exploit is available in a standard testing framework.`
      : x?.publicExploit
        ? `Yes. An exploit for ${id} is archived and downloadable from Exploit-DB.`
        : x?.publicPoc
          ? `Yes. Proof-of-concept code for ${id} has been published publicly.`
          : `No public exploit for ${id} was found in Exploit-DB, Metasploit, Nuclei templates or public proof-of-concept repositories. That is an absence of evidence rather than proof that none exists.`;

  qa.push([`Is there a public exploit for ${id}?`, exploitAnswer]);

  const pocCount = (pocRepos?.length ?? 0) + (communityPocs?.length ?? 0);
  if (pocCount) {
    qa.push([
      `Is there a proof of concept for ${id}?`,
      `Yes — ${pocCount} proof-of-concept ${pocCount === 1 ? 'entry is' : 'entries are'} linked on this page, from public repositories and community submissions. They are listed for authorised testing only.`,
    ]);
  }

  if (item.score != null) {
    qa.push([
      `How severe is ${id}?`,
      `${id} scores CVSS ${item.score}${item.scoreVersion ? ` (v${item.scoreVersion})` : ''}, rated ${severityWord(item).toLowerCase()}.` +
        (Number.isFinite(item.epss) ? ` EPSS puts the chance of exploitation in the next 30 days at ${item.epss}%.` : ''),
    ]);
  }

  if (item.vendor || item.product) {
    qa.push([
      `What does ${id} affect?`,
      `${id} affects ${[item.vendor, item.product].filter(Boolean).join(' ')}.` +
        (item.stack?.subjects?.length ? ` It is part of the AI and agent stack (${item.stack.subjects.join(', ')}).` : ''),
    ]);
  }

  return {
    '@context': 'https://schema.org',
    '@type': 'FAQPage',
    mainEntity: qa.map(([question, answer]) => ({
      '@type': 'Question',
      name: question,
      acceptedAnswer: { '@type': 'Answer', text: answer },
    })),
  };
}

const CWE_NAMES = {
  'CWE-20': 'Improper input validation', 'CWE-22': 'Path traversal', 'CWE-77': 'Command injection', 'CWE-78': 'OS command injection',
  'CWE-79': 'Cross-site scripting', 'CWE-89': 'SQL injection', 'CWE-94': 'Code injection', 'CWE-119': 'Memory corruption',
  'CWE-125': 'Out-of-bounds read', 'CWE-200': 'Information exposure', 'CWE-287': 'Improper authentication', 'CWE-306': 'Missing authentication',
  'CWE-352': 'CSRF', 'CWE-400': 'Resource exhaustion', 'CWE-416': 'Use after free', 'CWE-434': 'Unrestricted upload',
  'CWE-476': 'NULL dereference', 'CWE-502': 'Unsafe deserialisation', 'CWE-787': 'Out-of-bounds write', 'CWE-798': 'Hard-coded credentials',
  'CWE-862': 'Missing authorisation', 'CWE-863': 'Incorrect authorisation', 'CWE-918': 'SSRF', 'CWE-1321': 'Prototype pollution',
};

export function cvePage({ item, id, origin, canonical, lookedUp, assetVersion, pocRepos = [], communityPocs = [], captcha }) {
  // Search results cut titles near 60 characters, and these advisories carry
  // long machine-written ones, so the headline leads with what the page
  // answers and the full advisory title stays as the <h1>.
  const title = headlineFor(item, id);
  const description = cveSummary(item, id);

  const refs = (item.references ?? []).filter((r) => r.url).slice(0, 15);
  const rows = exploitRows(item.exploitation, pocRepos);
  const affected = affectedRows(item);
  const metrics = parseVector(item.vector);
  const sev = item.severity ?? 'none';

  const vendor = (item.vendors ?? [])[0];
  const product = (item.products ?? [])[0];
  const cwe = item.cwes?.[0];

  const pills = [
    `<span class="pill ${SEV_PILL[sev] ?? 'pill-quiet'}">${item.score != null ? `${escapeHtml(Number(item.score).toFixed(1))} ` : ''}${escapeHtml(severityWord(item))}</span>`,
    item.exploited ? '<span class="pill pill-crit"><span class="dot dot-crit"></span>In the wild</span>' : '',
    item.kev?.ransomware ? '<span class="pill pill-crit">Ransomware use</span>' : '',
    !item.exploited && item.exploitation?.weaponized ? '<span class="pill pill-high"><span class="dot dot-high"></span>Metasploit</span>' : '',
    !item.exploited && !item.exploitation?.weaponized && item.exploitation?.publicExploit ? '<span class="pill pill-high">Public exploit</span>' : '',
    !item.exploited && !item.exploitation?.weaponized && !item.exploitation?.publicExploit && item.exploitation?.publicPoc ? '<span class="pill pill-med">Proof of concept</span>' : '',
    item.stack?.subjects?.length ? `<span class="pill pill-ai">AI stack · ${escapeHtml(item.stack.subjects[0])}</span>` : '',
    cwe ? `<span class="pill">${escapeHtml(cwe)}${CWE_NAMES[cwe] ? ` · ${escapeHtml(CWE_NAMES[cwe])}` : ''}</span>` : '',
    Number.isFinite(item.epss) ? `<span class="pill">EPSS ${escapeHtml(item.epss)}%</span>` : '',
  ].join('');

  const tabs = [
    ['#overview', 'Overview', null],
    ['#ex', 'Exploits', rows.length],
    affected.length ? ['#af', 'Affected', affected.length] : null,
    refs.length ? ['#ref', 'References', refs.length] : null,
    captcha ? ['#poc', 'Proofs of concept', communityPocs.length] : null,
  ].filter(Boolean);

  const body = `
  <nav class="crumbs" aria-label="Breadcrumb"><a href="/feed">Feed</a><span>/</span>${
    vendor ? `<a href="/vendor/${slugFor(vendor)}">${escapeHtml(vendor)}</a><span>/</span>` : ''
  }${product ? `<a href="/product/${slugFor(product)}">${escapeHtml(truncate(product, 40))}</a><span>/</span>` : ''}<span>${escapeHtml(id)}</span></nav>

  <div class="row between wrap">
    <div class="row" style="gap:8px"><span class="mono cve-id">${escapeHtml(id)}</span><button type="button" class="btn2 sm btn-icon" data-copy="${escapeHtml(id)}" data-copy-toast="ID copied" aria-label="Copy ID">${ICON_COPY}</button></div>
    <div class="row" style="gap:8px"><button type="button" class="btn2 sm" data-copy="@href" data-copy-toast="Link copied">${ICON_COPY} Copy link</button><a class="btn2 sm" href="/api/cve/${encodeURIComponent(id)}">View JSON</a></div>
  </div>
  <h1 class="page-title cve-title">${escapeHtml(item.title || id)}</h1>
  <div class="pills" style="margin-top:14px">${pills}</div>

  <div class="split wide-gap" style="margin-top:0">
    <div class="main-col">
      ${callout(item, rows, metrics)}
      ${timeline(item)}

      <div class="tabs sticky-tabs">${tabs
        .map(([href, label, n], i) => `<a href="${href}"${i === 0 ? ' class="on"' : ''}>${escapeHtml(label)}${n != null ? ` <span class="n">${n}</span>` : ''}</a>`)
        .join('')}</div>

      <div id="overview"></div>
      ${exploitsSection(item, rows, { canSubmit: Boolean(captcha) })}

      <section class="sec">
        <div class="sec-head"><h2 class="sec-title">Description</h2></div>
        <p class="prose">${escapeHtml(item.description || item.title || 'No description has been published yet.')}</p>
        ${
          item.kev?.requiredAction
            ? `<div class="required"><div class="lbl">Required action from CISA</div><p>${escapeHtml(item.kev.requiredAction)}</p></div>`
            : ''
        }
        ${
          lookedUp
            ? `<p class="small faint" style="margin-top:12px">Outside the current feed window, so resolved directly from ${escapeHtml(lookedUp.join(', '))} when you asked for it.</p>`
            : ''
        }
      </section>

      ${affectedSection(affected)}
      ${cvssSection(item)}
      ${referencesSection(item, refs)}

      ${captcha ? `<section class="sec" id="poc">${pocSection({ id, pocs: communityPocs, captcha })}</section>` : ''}
    </div>
    ${aside(item, id, origin, { canSubmit: Boolean(captcha) })}
  </div>
  <script>
  document.addEventListener('click', function (e) {
    var b = e.target.closest('[data-show-more]');
    if (!b) return;
    document.querySelectorAll(b.dataset.showMore + ' .more-row').forEach(function (r) { r.hidden = false; });
    b.remove();
  });
  </script>`;

  // There is no schema.org type for a vulnerability advisory, and inventing
  // ratings or authors to fit one would be dishonest. TechArticle describes
  // what this page actually is.
  const article = {
    '@context': 'https://schema.org',
    '@type': 'TechArticle',
    headline: title,
    description,
    url: canonical,
    mainEntityOfPage: canonical,
    ...(item.published ? { datePublished: item.published } : {}),
    ...(item.modified ? { dateModified: item.modified } : {}),
    about: { '@type': 'Thing', name: id, identifier: id },
    isAccessibleForFree: true,
    publisher: { '@type': 'Organization', name: 'cvefeed', url: `${origin}/` },
    ...(item.sourceIds?.length
      ? { citation: item.sourceIds.map((sid) => SOURCE_LABELS[sid] ?? sid) }
      : {}),
  };

  return layout({
    title: `${title} | cvefeed`,
    description,
    canonical,
    body,
    current: '/feed',
    assetVersion,
    article: { published: item.published, modified: item.modified },
    jsonLd: [
      article,
      faqFor(item, id, pocRepos, communityPocs),
      breadcrumbJsonLd(origin, [['Feed', '/feed'], [id, `/cve/${encodeURIComponent(id)}`]]),
    ],
  });
}

const ID_SHAPES = [
  ['CVE', /^CVE-\d{4}-\d{4,}$/i, 'CVE-2026-12345'],
  ['GHSA', /^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/i, 'GHSA-xxxx-xxxx-xxxx'],
  ['EUVD', /^EUVD-\d{4}-\d+$/i, 'EUVD-2026-12345'],
];

/** A record that does not exist anywhere we can see, or an ID that cannot. */
export function notFoundPage({ id, origin, canonical, assetVersion }) {
  const shape = ID_SHAPES.find(([, re]) => re.test(id));
  const reason = shape
    ? 'It may be reserved but not yet published, rejected, or withheld by the assigner.'
    : `That does not look like a CVE, GHSA or EUVD identifier. A CVE looks like ${ID_SHAPES[0][2]}.`;

  return layout({
    title: `${id} not found | cvefeed`,
    description: `${id} was not found in the current feed window or at NVD, CISA KEV, GitHub Advisories or EUVD.`,
    canonical,
    noindex: true,
    assetVersion,
    current: '/feed',
    width: 'narrow',
    body: `<div class="lost">
      <div class="lbl">Not found</div>
      <h1 class="page-title" style="margin-top:10px">No record for <span class="mono">${escapeHtml(id)}</span></h1>
      <p class="page-sub">Nothing came back from NVD, CISA KEV, GitHub Advisories or EUVD for this identifier. ${escapeHtml(reason)}</p>
      <div class="card lost-checks">
        ${['NVD', 'CISA KEV', 'GitHub Advisories', 'ENISA EUVD']
          .map((s) => `<div class="kv"><span>${escapeHtml(s)}</span><span class="faint">No record</span></div>`)
          .join('')}
      </div>
      <div class="row" style="gap:10px;margin-top:20px;flex-wrap:wrap">
        <a class="btn" href="/feed?q=${encodeURIComponent(id)}&amp;days=0">Search for it</a>
        <a class="btn2" href="https://www.cve.org/CVERecord?id=${encodeURIComponent(id)}" rel="noopener nofollow" target="_blank">Check cve.org ${ICON_OUT}</a>
        <a class="btn2" href="/feed">Back to the feed</a>
      </div>
    </div>`,
  });
}
