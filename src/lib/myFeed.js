/**
 * "My dependencies": the feed, narrowed to what affects an account's own
 * packages.
 *
 * Built from the dependency inventory - the package list each project's
 * newest check kept - so it covers transitive dependencies as well as direct
 * ones, and says which is which. Matching is exact, per installed version,
 * through the same sweep the dependency check uses (OSV.dev, behind the
 * shared 6-hour cache, the service-wide budget and the breaker): an advisory
 * published after a project's last check still shows here once OSV has it.
 *
 * Feed records carry package names but not affected version ranges, so
 * matching them by name alone would flag lodash@4.17.21 for every old lodash
 * advisory. That is why this goes through the sweep instead.
 */
import config from '../config.js';
import { sweepDependencies } from '../deps.js';
import { comparators, getFeed } from '../aggregate.js';
import { applyFilters, int, summarize } from '../query.js';
import { findFeedRecords } from '../store/cveStore.js';
import { normalizeSeverity, severityRank } from './severity.js';
import { readLists } from './scanHistory.js';
import { MATURITY } from '../exploits.js';
import { getDepSettings, listDecisions, scanPackages, scansWithPackages } from './supabaseAdmin.js';
import { applyToFeed, closes, decisionIndex } from './decisions.js';

/** Unique packages checked for one account, at most. */
export const MAX_COORDINATES = 10_000;
/** How long one account's matched set is reused before it is rebuilt. */
export const CACHE_MS = 30 * 60_000;

const cache = new Map(); // owner -> { fingerprint, at, built }
const building = new Map(); // owner -> Promise
export const resetMyFeedCache = () => {
  cache.clear();
  building.clear();
};
/**
 * Decisions are applied on every read, not cached with the match, so this
 * only exists for callers that want the next read rebuilt from scratch.
 */
export const forgetMyFeed = (owner) => cache.delete(owner);

/** The newest kept list of each project, with its packages. */
export async function latestLists(owner) {
  const kept = await scansWithPackages(owner, { limit: 100 });
  const newest = new Map();
  for (const row of kept) {
    const name = row.label || row.manifest_format || 'Pasted manifest';
    if (!newest.has(name)) newest.set(name, row.id);
  }
  const ids = [...newest.values()];
  const rows = [];
  // A few at a time: each list can hold thousands of packages.
  for (let i = 0; i < ids.length; i += 10) rows.push(...(await scanPackages(owner, ids.slice(i, i + 10))));
  rows.sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
  return rows;
}

const CVE = /^CVE-\d{4}-\d{4,}$/i;
const GHSA = /^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/i;

/**
 * The sweep's exploit evidence (source names) as the feed row's flags, so an
 * advisory this feed does not hold still shows the Metasploit module or PoC
 * the dependency check found for it.
 */
function exploitFlags(vuln) {
  const evidence = new Set(vuln.exploitation?.evidence ?? []);
  const observed = Boolean(vuln.knownExploited) || evidence.has('CISA KEV') || evidence.has('VulnCheck KEV');
  const flags = {
    ...(observed ? { observed: true } : {}),
    ...(evidence.has('Metasploit') ? { weaponized: true } : {}),
    ...(evidence.has('Exploit-DB') ? { publicExploit: true } : {}),
    ...(evidence.has('Public PoC') ? { publicPoc: true } : {}),
    ...(evidence.has('Nuclei template') || vuln.exploitation?.scannedForAtScale ? { scannable: true } : {}),
  };
  if (!Object.keys(flags).length && !vuln.exploitation) return undefined;
  const maturity = vuln.exploitation?.maturity ?? (observed ? 'observed' : 'none');
  const rank = MATURITY.indexOf(maturity);
  return { ...flags, maturity, maturityRank: rank === -1 ? MATURITY.length : rank, evidence: [...evidence] };
}

/** A row for an advisory this feed does not hold: what OSV said, in the feed's shape. */
function minimalItem(id, vuln, pkg) {
  const severity = normalizeSeverity(vuln.severity, vuln.cvss ?? null);
  const exploitation = exploitFlags(vuln);
  return {
    key: `osv:${id}`,
    id,
    ...(CVE.test(id) ? { cveId: id.toUpperCase() } : {}),
    ...(GHSA.test(id) ? { ghsaId: id } : {}),
    advisoryId: id,
    kind: 'advisory',
    title: vuln.summary ?? id,
    description: vuln.summary ?? '',
    severity,
    severityRank: severityRank(severity),
    score: Number.isFinite(vuln.cvss) ? vuln.cvss : null,
    epss: Number.isFinite(vuln.epssPercent) ? vuln.epssPercent : null,
    exploited: Boolean(exploitation?.observed),
    ...(exploitation ? { exploitation } : {}),
    published: vuln.published ?? null,
    modified: vuln.published ?? null,
    url: vuln.advisory,
    href: CVE.test(id) || GHSA.test(id) ? undefined : vuln.advisory,
    sourceIds: ['osv'],
    packages: [{ name: pkg.package, ecosystem: pkg.ecosystem }],
    cwes: Array.isArray(vuln.cwes) ? vuln.cwes : [],
    tags: [],
    vendor: null,
    product: pkg.package,
  };
}

/** Records for these ids: from the store, or the in-memory feed when it is down. */
async function recordsFor(ids) {
  const upper = (found) => new Map([...found].map(([k, v]) => [String(k).toUpperCase(), v]));
  try {
    const found = await findFeedRecords(ids);
    if (found) return upper(found);
  } catch {
    /* fall through to memory */
  }
  const out = new Map();
  try {
    const feed = await getFeed();
    const wanted = new Set(ids.map((id) => String(id).toUpperCase()));
    for (const item of feed.value.items ?? []) {
      for (const id of [item.cveId, item.ghsaId]) if (id && wanted.has(String(id).toUpperCase())) out.set(String(id).toUpperCase(), item);
    }
  } catch {
    /* no records: OSV's own description still answers */
  }
  return out;
}

/**
 * Match one account's packages against every known advisory.
 *
 * @returns {Promise<{ items: object[], projects: object[], checked: number, capped: number, osv: object, asOf: string }>}
 *   items carry `affects`: every project and version the advisory touches,
 *   and how the project gets the package.
 */
async function build(rows) {
  const { projects, uses } = readLists(rows);

  const coordinates = [];
  for (const key of uses.keys()) {
    const [ecosystem, name, version] = key.split('\u0000');
    const approximate = uses.get(key).some((u) => u.approximate);
    coordinates.push({ ecosystem, name, version, ...(approximate ? { approximate: true } : {}) });
  }
  const capped = Math.max(coordinates.length - MAX_COORDINATES, 0);
  const wanted = coordinates.slice(0, MAX_COORDINATES);

  const vulnerable = [];
  let osv = { ok: true };
  const chunk = Math.max(config.depsMaxPackages, 1);
  for (let i = 0; i < wanted.length; i += chunk) {
    const sweep = await sweepDependencies({ packages: wanted.slice(i, i + chunk) });
    if (sweep.error) {
      osv = { ok: false, error: sweep.error };
      break;
    }
    vulnerable.push(...(sweep.packages ?? []));
    if (sweep.osv?.ok === false) osv = { ok: false, error: sweep.osv.error };
    else if (sweep.osv?.note) osv = { ...osv, note: sweep.osv.note };
  }

  // One row per advisory, with everywhere it lands.
  const byId = new Map();
  for (const pkg of vulnerable) {
    const key = `${pkg.ecosystem}\u0000${pkg.package}\u0000${pkg.version}`;
    for (const vuln of pkg.vulnerabilities ?? []) {
      let entry = byId.get(vuln.id);
      if (!entry) {
        entry = { id: vuln.id, vuln, pkg, affects: [] };
        byId.set(vuln.id, entry);
      }
      for (const use of uses.get(key) ?? []) {
        entry.affects.push({
          p: use.p,
          project: projects[use.p].name,
          scanId: projects[use.p].scanId,
          ecosystem: pkg.ecosystem,
          package: pkg.package,
          version: pkg.version,
          rel: use.rel,
          ...(use.via.length ? { via: use.via } : {}),
          ...(vuln.fixedBy ? { fixedBy: vuln.fixedBy } : {}),
          ...(use.approximate ? { approximate: true } : {}),
        });
      }
    }
  }

  const records = await recordsFor([...byId.keys()]);
  const items = [];
  for (const [id, entry] of byId) {
    const record = records.get(String(id).toUpperCase());
    const base = record ? { ...record } : minimalItem(id, entry.vuln, entry.pkg);
    // Direct first, then the shortest path: the one someone can act on.
    entry.affects.sort((a, b) => (a.rel === 'direct' ? 0 : 1) - (b.rel === 'direct' ? 0 : 1) || (a.via?.length ?? 9) - (b.via?.length ?? 9));
    items.push({ ...base, affects: entry.affects });
  }

  return {
    items,
    projects: projects.map(({ name, scanId, at, count }) => ({ name, scanId, at, count })),
    checked: wanted.length,
    capped,
    osv,
    asOf: new Date().toISOString(),
  };
}

/** The matched set for an account: cached, rebuilt when a new check lands or it ages. */
async function matched(owner, rows) {
  const fingerprint = rows.map((r) => r.id).join(',');
  const hit = cache.get(owner);
  if (hit && hit.fingerprint === fingerprint && Date.now() - hit.at < CACHE_MS) return hit.built;

  // One build per account at a time; a second tab waits for the first.
  if (!building.has(owner)) {
    building.set(
      owner,
      build(rows)
        .then((built) => {
          // A half-answered sweep is not kept as if it were the truth; the
          // last full answer stays, marked as stale, until OSV is back.
          if (built.osv.ok) cache.set(owner, { fingerprint, at: Date.now(), built });
          if (!built.osv.ok && hit) return { ...hit.built, stale: true, osv: built.osv };
          return built;
        })
        .finally(() => building.delete(owner)),
    );
  }
  return building.get(owner);
}

/**
 * Every row affecting an account, with its decisions applied, unpaged - for
 * the background refresher and alerts. Always rebuilt (never the 30-minute
 * cache), so the sweep re-asks OSV.dev for any coordinate whose shared cache
 * entry has aged out. Null when the account keeps no inventory.
 */
export async function matchedForOwner(owner) {
  const { keepInventory } = await getDepSettings(owner);
  if (!keepInventory) return null;
  const rows = await latestLists(owner);
  if (!rows.length) return { items: [], projects: [], checked: 0, osv: { ok: true } };
  const [built, decided] = await Promise.all([build(rows), listDecisions(owner)]);
  if (built.osv.ok) cache.set(owner, { fingerprint: rows.map((r) => r.id).join(','), at: Date.now(), built });
  return { ...built, items: applyToFeed(built.items, decisionIndex(decided)) };
}

/**
 * The page of the personal feed a query asks for, in /api/feed's shape, plus
 * `projects` for the project filter.
 *
 * Accepts the feed's own filters (severity, exploited, exploit, days, q,
 * sort, page, limit), and `project` (a project name) and `rel` (direct or
 * transitive).
 */
export async function myFeed(owner, query = {}) {
  const { keepInventory } = await getDepSettings(owner);
  if (!keepInventory) return { keepInventory: false };

  const rows = await latestLists(owner);
  if (!rows.length) {
    return { keepInventory: true, projects: [], items: [], stats: summarize([]), sources: [], meta: { total: 0, totalUnfiltered: 0, page: 1, pages: 1, limit: 50, mine: true } };
  }

  const [built, decided] = await Promise.all([matched(owner, rows), listDecisions(owner)]);
  // Decisions are read fresh each time, so marking a finding takes effect on
  // the next page load rather than when the 30-minute match expires.
  const { source, kind, project, rel, decided: _decided, ...rest } = query;
  let scoped = applyToFeed(built.items, decisionIndex(decided));
  // A project or relationship filter narrows where each row lands, and
  // whether a row is closed is then judged only on those places.
  if (project || rel === 'direct' || rel === 'transitive') {
    scoped = scoped
      .map((item) => {
        const affects = item.affects.filter((a) => (!project || a.project === project) && (!rel || rel === 'all' || a.rel === rel));
        if (!affects.length) return null;
        const open = affects.filter((a) => !closes(a.decision)).length;
        return { ...item, affects, openAffects: open, closed: open === 0 };
      })
      .filter(Boolean);
  }
  const closedCount = scoped.filter((i) => i.closed).length;
  // decided=open (default) hides findings closed by a decision everywhere
  // they land; decided=closed shows only those; decided=all shows both.
  const view = query.decided === 'all' ? 'all' : ['closed', '1'].includes(query.decided) ? 'closed' : 'open';
  const visible = view === 'all' ? scoped : scoped.filter((i) => (view === 'closed' ? i.closed : !i.closed));
  // The feed's own filters, by the feed's own code. Source and kind make no
  // sense here, and are not passed on.
  const items = applyFilters(visible, rest);

  const sortKey = comparators[query.sort] ? query.sort : 'priority';
  items.sort(comparators[sortKey]);
  const limit = Math.min(Math.max(int(query.limit, 50), 1), 200);
  const pages = Math.max(Math.ceil(items.length / limit), 1);
  const page = Math.min(Math.max(int(query.page, 1), 1), pages);

  return {
    keepInventory: true,
    projects: built.projects,
    meta: {
      mine: true,
      sort: sortKey,
      total: items.length,
      totalUnfiltered: built.items.length,
      decided: { view, closed: closedCount, open: scoped.length - closedCount },
      page,
      limit,
      pages,
      asOf: built.asOf,
      checked: built.checked,
      ...(built.capped ? { capped: built.capped } : {}),
      ...(built.stale ? { stale: true } : {}),
      ...(built.osv.ok ? {} : { osvError: built.osv.error }),
      ...(built.osv.note ? { osvNote: built.osv.note } : {}),
      ...(String(query.q ?? '').trim() ? { q: String(query.q).trim() } : {}),
    },
    stats: summarize(items),
    sources: [],
    items: items.slice((page - 1) * limit, page * limit),
  };
}

export default { myFeed, matchedForOwner, latestLists, resetMyFeedCache, forgetMyFeed, MAX_COORDINATES, CACHE_MS };
