/**
 * The vulnerability records themselves, in Atlas.
 *
 * Previously the whole feed was a JavaScript array held for the life of the
 * process, and every request filtered, sorted and counted it by scanning. That
 * is what a database does, and doing it in the host's memory was a consequence
 * of not having one.
 *
 * Two things follow from moving it. The host holds nothing between requests,
 * and the feed stops being a rolling window that forgets: records accumulate,
 * so a CVE that drops out of the seven-day fetch still has a page.
 */
import { getDb } from '../lib/mongo.js';
import { SEVERITY_ORDER } from '../lib/severity.js';
import { STACK_CATEGORY_IDS } from '../stack.js';
import { normalizeTerm } from '../lib/terms.js';
import { normalizeEcosystem } from '../lib/manifests.js';
import { significantTerms, termPattern, textSearchString } from '../lib/queryTerms.js';
import { cached } from '../lib/cache.js';
import config from '../config.js';

const COLLECTION = 'cves';
// Scoped to the database. The cache is written to disk and outlives the
// process, so a key naming only the data would be shared by every database
// this code is ever pointed at - which is how a test against a throwaway
// database came back holding the production vocabulary.
const hubNamesKey = () => `hub-names-${config.mongoDb}`;
const HUB_NAMES_TTL_MS = 60 * 60 * 1000;

let indexesReady = null;

/**
 * Index problems, kept rather than swallowed.
 *
 * Every createIndex used to sit inside one `Promise.all([...]).catch(() => null)`,
 * which meant a single failure aborted the rest and reported nothing at all -
 * the app booted green on whatever indexes happened to already exist. Each one
 * now fails on its own and says so, and /healthz surfaces the list.
 */
const indexWarnings = [];
export const storeIndexWarnings = () => [...indexWarnings];

const ensureIndex = (col, keys, options = {}) =>
  col.createIndex(keys, options).catch((error) => {
    const name = options.name ?? Object.keys(keys).join('_');
    indexWarnings.push({ index: name, error: error.message });
    console.warn(`[cvefeed] index ${name} was not created: ${error.message}`);
    return null;
  });

/**
 * The text index, checked but never rewritten.
 *
 * MongoDB allows one text index per collection, so changing this one's keys or
 * weights means dropping it first - and between the drop and the create every
 * $text query errors, which is the dashboard's main search path. Worse, the
 * conflict error is exactly the kind that used to be swallowed, so a changed
 * spec would silently keep the old behaviour.
 *
 * So this only looks, and says what it sees. To actually change the spec, do
 * it deliberately against the cluster during a quiet moment:
 *
 *   db.cves.dropIndex('search')
 *   db.cves.createIndex({ ... }, { name: 'search', weights: { ... } })
 */
async function verifyTextIndex(col) {
  try {
    const live = (await col.indexes()).find((i) => i.name === TEXT_INDEX.name);
    if (!live) return;
    const liveWeights = live.weights ?? {};
    const same =
      Object.keys(TEXT_INDEX.weights).length === Object.keys(liveWeights).length &&
      Object.entries(TEXT_INDEX.weights).every(([field, weight]) => liveWeights[field] === weight);
    if (same) return;
    const message =
      `the "${TEXT_INDEX.name}" index on the cluster does not match the spec in cveStore.js ` +
      `(live: ${Object.keys(liveWeights).join(', ')}); it was NOT changed - recreate it by hand`;
    indexWarnings.push({ index: TEXT_INDEX.name, error: message });
    console.warn(`[cvefeed] ${message}`);
  } catch {
    /* a cluster that cannot list indexes has bigger problems than this check */
  }
}

const TEXT_INDEX = {
  name: 'search',
  keys: { title: 'text', description: 'text', vendor: 'text', product: 'text' },
  weights: { title: 10, vendor: 4, product: 4, description: 1 },
};

async function collection() {
  const db = await getDb();
  if (!db) return null;
  const col = db.collection(COLLECTION);

  indexesReady ??= Promise.all([
    // Sorts and the recency filter.
    ensureIndex(col, { published: -1 }),
    ensureIndex(col, { modified: -1 }),
    // The default view: exploited, newest on KEV, then score, then recency.
    ensureIndex(col, { exploited: -1, kevAdded: -1, score: -1, published: -1 }),
    ensureIndex(col, { score: -1 }),
    ensureIndex(col, { epss: -1 }),
    ensureIndex(col, { kevAdded: -1 }, { sparse: true }),
    ensureIndex(col, { 'ssvc.exploitation': 1 }, { sparse: true }),
    // Facets.
    ensureIndex(col, { severity: 1 }),
    ensureIndex(col, { sourceIds: 1 }),
    ensureIndex(col, { kind: 1 }),
    ensureIndex(col, { 'stack.categories': 1 }),
    ensureIndex(col, { 'exploitation.maturityRank': 1 }),
    // Lookups by any identifier a visitor might paste.
    ensureIndex(col, { cveId: 1 }),
    ensureIndex(col, { ghsaId: 1 }, { sparse: true }),
    ensureIndex(col, { euvdId: 1 }, { sparse: true }),
    ensureIndex(col, { advisoryId: 1 }, { sparse: true }),
    // Free-text search. A text index matches words rather than substrings,
    // which is a real behaviour change from the old scan - but a substring
    // scan over a growing collection is not something to carry forward.
    // The names a record can be found by. Sparse because the field only
    // appears as records are re-ingested, so the index stays proportional to
    // how much of the corpus has actually been enriched.
    ensureIndex(col, { searchTerms: 1 }, { name: 'terms', sparse: true }),
    ensureIndex(col, { vendors: 1 }, { sparse: true }),
    ensureIndex(col, { 'packages.ecosystem': 1 }, { sparse: true }),
    ensureIndex(col, TEXT_INDEX.keys, { name: TEXT_INDEX.name, weights: TEXT_INDEX.weights }),
  ]).then(() => verifyTextIndex(col));

  await indexesReady;
  return col;
}

export async function storeReady() {
  return Boolean(await collection());
}

/*
 * How one incoming record is folded into the stored one.
 *
 * A refresh only ever describes what *this* run's sources said. A KEV entry
 * for a 2019 CVE arrives with no CVSS because NVD's window did not include it,
 * and replacing the stored document wholesale used to null the score a
 * lookup had found earlier - which is how 130 of 138 exploited records ended
 * up with severity "none". So the rule is: a source that does not know a
 * fact never erases it.
 *
 *   - Unknown scalars are left out of the update, not written as null. The
 *     score travels as a group with its vector, version and the severity
 *     derived from it, so they can never disagree.
 *   - Lists are unioned ($addToSet), because a name, package or CWE one
 *     source knows is not retracted by another source not mentioning it.
 *   - `exploited` is only ever raised. Nothing models a KEV removal today,
 *     and a source that lacks the flag is not evidence against it.
 *   - `outsideWindow: true` (a lookup, or old history) never pushes a record
 *     the dashboard already lists back out of it; it applies on insert only.
 *
 * `enrich: true` is for a sweep that adds facts to records it did not
 * discover (the KEV score sweep): it may add scores, dates and names, but the
 * prose and title stay as whoever first described the record wrote them.
 */
const SCORE_GROUP = ['score', 'scoreVersion', 'vector', 'severity', 'severityRank'];
const UNION_FIELDS = [
  'vendors', 'products', 'packages', 'ecosystems', 'searchTerms', 'cwes', 'tags',
  'relatedCves', 'sourceIds', 'sources',
];
const ENRICH_SET = new Set(['published', 'modified', 'cveId', 'kev', 'epss', 'exploitation', 'stack']);
/**
 * EPSS has one authority: FIRST's daily file, written by enrichExisting(). The
 * copies GitHub and EUVD carry only seed a new record until that file has
 * reached it, so a stale copy never overwrites a fresh score, and a score
 * that falls is allowed to fall (merging copies takes the maximum).
 */
const SEED_ONLY = new Set(['epss']);
const PLACEHOLDER_TITLE = /^(CVE|GHSA|EUVD)-/i;

const isUnknown = (value) =>
  value === null || value === undefined || value === '' || (Array.isArray(value) && value.length === 0);

export function upsertOp(item, now = new Date(), { enrich = false } = {}) {
  // The store's own bookkeeping is stripped before writing. A record read
  // back out of this collection carries firstSeen and lastSeen, and putting
  // firstSeen in $set alongside $setOnInsert is a path conflict the server
  // rejects - for the whole batch, not just the one record.
  const { key, _id, firstSeen, lastSeen, outsideWindow, links, ...rest } = item;

  const $set = { lastSeen: now };
  const $setOnInsert = { firstSeen: now };
  const $addToSet = {};

  const hasScore = !isUnknown(rest.score);
  for (const [field, value] of Object.entries(rest)) {
    if (SCORE_GROUP.includes(field)) {
      if (hasScore && !isUnknown(value)) $set[field] = value;
      else if (!hasScore && field === 'severity') $setOnInsert.severity = value ?? 'none';
      else if (!hasScore && field === 'severityRank') $setOnInsert.severityRank = value ?? 0;
      continue;
    }
    if (UNION_FIELDS.includes(field)) {
      if (Array.isArray(value) && value.length) $addToSet[field] = { $each: value };
      continue;
    }
    if (field === 'exploited') {
      if (value === true) $set.exploited = true;
      continue;
    }
    if (isUnknown(value)) continue;
    if (field === 'title' && PLACEHOLDER_TITLE.test(String(value))) {
      $setOnInsert.title = value;
      continue;
    }
    if (SEED_ONLY.has(field)) {
      $setOnInsert[field] = value;
      continue;
    }
    if (enrich && !ENRICH_SET.has(field)) {
      $setOnInsert[field] = value;
      continue;
    }
    $set[field] = value;
  }

  // Per-source links are merged key by key, so one source's URL never
  // removes another's.
  for (const [source, url] of Object.entries(links ?? {})) {
    if (url) $set[`links.${source}`] = url;
  }

  if (outsideWindow === true) $setOnInsert.outsideWindow = true;
  else $set.outsideWindow = false;

  // A field may sit in only one operator per update; $set wins, since it
  // carries the newer fact.
  for (const field of Object.keys($setOnInsert)) {
    if (field in $set || field in $addToSet) delete $setOnInsert[field];
  }

  const update = { $set, $setOnInsert };
  if (Object.keys($addToSet).length) update.$addToSet = $addToSet;
  return { updateOne: { filter: { _id: key }, update, upsert: true } };
}

/** Write a refresh's records. Chunked, unordered, and nothing kept after. */
export async function upsertRecords(items, { enrich = false } = {}) {
  const col = await collection();
  if (!col || !items?.length) return { written: 0, ok: Boolean(col) };

  const now = new Date();
  let written = 0;
  const CHUNK = 500;

  for (let i = 0; i < items.length; i += CHUNK) {
    const ops = items.slice(i, i + CHUNK).map((item) => upsertOp(item, now, { enrich }));

    const result = await col.bulkWrite(ops, { ordered: false });
    written += (result.upsertedCount ?? 0) + (result.modifiedCount ?? 0);
  }

  return { written, ok: true };
}

/**
 * Add facts to records the store already holds, and never create one.
 *
 * For the bulk enrichers (FIRST's EPSS file, CVE.org records): each update is
 * `{ cveId, set }`, and `set` holds dotted or plain field paths. Unlike
 * upsertRecords this has no upsert, so a CVE the feed does not list stays
 * absent rather than appearing as a document holding one number.
 */
export async function enrichExisting(updates, { chunk = 1000 } = {}) {
  const col = await collection();
  if (!col || !updates?.length) return { matched: 0, modified: 0, ok: Boolean(col) };
  let matched = 0;
  let modified = 0;
  for (let i = 0; i < updates.length; i += chunk) {
    const ops = updates.slice(i, i + chunk)
      .filter((u) => u?.cveId && u.set && Object.keys(u.set).length)
      .map((u) => ({ updateOne: { filter: { _id: `cve:${String(u.cveId).toUpperCase()}` }, update: { $set: u.set } } }));
    if (!ops.length) continue;
    const result = await col.bulkWrite(ops, { ordered: false });
    matched += result.matchedCount ?? 0;
    modified += result.modifiedCount ?? 0;
  }
  return { matched, modified, ok: true };
}

/** Every CVE id the store holds, as a Set. Ids only, so it stays small. */
export async function knownCveIds() {
  const col = await collection();
  const out = new Set();
  if (!col) return out;
  const cursor = col.find({ cveId: { $type: 'string' } }, { projection: { _id: 0, cveId: 1 } });
  for await (const { cveId } of cursor) out.add(String(cveId).toUpperCase());
  return out;
}

/** CVE ids the store holds whose `field` is not set yet, newest first. */
export async function cveIdsWithout(field, { limit = 5000 } = {}) {
  const col = await collection();
  if (!col) return [];
  const cursor = col
    .find({ cveId: { $type: 'string' }, [field]: { $exists: false } }, { projection: { _id: 0, cveId: 1 } })
    .sort({ published: -1 })
    .limit(limit);
  const out = [];
  for await (const { cveId } of cursor) out.push(String(cveId).toUpperCase());
  return out;
}

/* ---------- reading ---------- */

const int = (value, fallback) => {
  const n = Number.parseInt(value ?? '', 10);
  return Number.isFinite(n) ? n : fallback;
};

const asList = (value) =>
  String(value ?? '')
    .split(',')
    .map((v) => v.trim().toLowerCase())
    .filter(Boolean);

/** Translate the public query parameters into a Mongo filter. */
/**
 * Escape a user term for use inside a regular expression.
 *
 * Without this, a search for "c++" or "a|b" is a malformed pattern at best and
 * a pathological one at worst - the input comes straight off a query string.
 */
/** Anything that is already an exact identifier skips the matching stages. */
const IDENTIFIER = /^(CVE|GHSA|EUVD)-/i;

const escapeRegex = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * The fields worth scanning.
 *
 * This list matches what the old in-memory filter searched, which is the
 * reason the fallback exists at all: the text index covers title, description,
 * vendor and product, so moving the feed into the database quietly dropped
 * `stack.subjects` - the project and package names - and the tags and CWEs
 * along with them. Those are exactly the terms someone types into a search box.
 */
function substringClauses(term) {
  const pattern = new RegExp(escapeRegex(term), 'i');
  return [
    { title: pattern },
    { vendor: pattern },
    { product: pattern },
    { searchTerms: pattern },
    { 'stack.subjects': pattern },
    { 'stack.categoryNames': pattern },
    { tags: pattern },
    { cwes: pattern },
    { description: pattern },
  ];
}

/**
 * Whether a substring retry is worth doing for this term.
 *
 * Short terms match almost everything, and an identifier is already matched
 * exactly, so neither gains anything from a scan.
 */
export const canRetryAsSubstring = (query = {}) => {
  const term = String(query.q ?? '').trim();
  return term.length >= 3 && !IDENTIFIER.test(term);
};

/**
 * Which matching stage to try first.
 *
 * Shared, and exported, because two callers have to agree on it: queryRecords
 * runs the stages, and queryFromStore decides whether its optimistic facet
 * counts need recomputing. If they disagreed, the visitor would get counts
 * describing a different result set than the rows on screen.
 */
export function firstMode(query = {}) {
  const term = String(query.q ?? '').trim();
  if (!term || IDENTIFIER.test(term)) return 'words';
  // An explicit match=words is the escape hatch from exact-wins; see the note
  // in queryRecords.
  if (String(query.match ?? '') === 'words') return 'words';
  return normalizeTerm(term) ? 'exact' : 'words';
}

/** The stages to try, in order, stopping at the first that matches anything. */
export function stagesFor(query = {}) {
  const first = firstMode(query);
  const stages = first === 'exact' ? ['exact', 'words'] : ['words'];
  if (canRetryAsSubstring(query)) stages.push('substring');
  return stages;
}

export function buildFilter(query = {}, { substring = false, mode } = {}) {
  // `substring: true` predates `mode` and is still passed by callers and
  // tests; it means the same thing.
  const stage = mode ?? (substring ? 'substring' : 'words');
  const and = [];

  const severities = asList(query.severity).filter((s) => SEVERITY_ORDER.includes(s));
  if (severities.length) and.push({ severity: { $in: severities } });

  const sources = asList(query.source);
  if (sources.length) and.push({ sourceIds: { $in: sources } });

  const kinds = asList(query.kind);
  if (kinds.length) and.push({ kind: { $in: kinds } });

  const stackRaw = asList(query.stack);
  if (stackRaw.includes('any') || stackRaw.includes('all')) {
    and.push({ 'stack.categories': { $exists: true, $ne: [] } });
  } else {
    const stacks = stackRaw.filter((s) => STACK_CATEGORY_IDS.includes(s));
    if (stacks.length) and.push({ 'stack.categories': { $in: stacks } });
  }

  if (['1', 'true', 'yes'].includes(String(query.exploited ?? '').toLowerCase())) {
    and.push({ exploited: true });
  }

  const exploitSignals = asList(query.exploit);
  if (exploitSignals.length) {
    const fields = {
      any: 'exploitation',
      observed: 'exploitation.observed',
      weaponized: 'exploitation.weaponized',
      metasploit: 'exploitation.weaponized',
      exploit: 'exploitation.publicExploit',
      exploitdb: 'exploitation.publicExploit',
      poc: 'exploitation.publicPoc',
      scannable: 'exploitation.scannable',
      nuclei: 'exploitation.scannable',
    };
    const clauses = exploitSignals
      .map((s) => fields[s])
      .filter(Boolean)
      .map((field) => ({ [field]: { $exists: true, $ne: null } }));
    // An unrecognised signal matches nothing, so a typo looks wrong rather
    // than looking like no filter at all.
    and.push(clauses.length ? { $or: clauses } : { _id: null });
  }

  const maturity = String(query.maturity ?? '').trim().toLowerCase();
  const MATURITY = ['observed', 'weaponized', 'public-exploit', 'proof-of-concept', 'none'];
  const rank = MATURITY.indexOf(maturity);
  if (rank >= 0) and.push({ 'exploitation.maturityRank': { $lte: rank } });

  const minScore = Number.parseFloat(query.minScore);
  if (Number.isFinite(minScore)) and.push({ score: { $gte: minScore } });

  const days = int(query.days, 0);
  if (days > 0) {
    and.push({ published: { $gte: new Date(Date.now() - days * 86_400_000).toISOString() } });
  }

  // Absolute date ranges, because "Jenkins CVEs from 2024" cannot be said in
  // days-ago. ISO strings compare correctly as strings, which is how the
  // dates are stored.
  for (const [param, field, op] of DATE_FILTERS) {
    const iso = isoDate(query[param]);
    if (iso) and.push({ [field]: { [op]: iso } });
  }
  const kevDays = int(query.kevAddedDays, 0);
  if (kevDays > 0) {
    and.push({ kevAdded: { $gte: new Date(Date.now() - kevDays * 86_400_000).toISOString() } });
  }

  const ecosystems = asList(query.ecosystem).map((e) => normalizeEcosystem(e)).filter(Boolean);
  if (ecosystems.length) and.push({ 'packages.ecosystem': { $in: ecosystems } });

  const minEpss = Number.parseFloat(query.minEpss);
  if (Number.isFinite(minEpss)) and.push({ epss: { $gte: minEpss } });
  const minPct = Number.parseFloat(query.minEpssPercentile);
  if (Number.isFinite(minPct)) and.push({ epssPercentile: { $gte: minPct } });
  const ssvcExploitation = asList(query.ssvcExploitation).filter((v) => ['none', 'poc', 'active'].includes(v));
  if (ssvcExploitation.length) and.push({ 'ssvc.exploitation': { $in: ssvcExploitation } });
  const ssvcAutomatable = asList(query.ssvcAutomatable).filter((v) => ['yes', 'no'].includes(v));
  if (ssvcAutomatable.length) and.push({ 'ssvc.automatable': { $in: ssvcAutomatable } });

  const term = String(query.q ?? '').trim();
  if (term) {
    // An identifier is matched exactly; anything else goes to the text index.
    if (IDENTIFIER.test(term)) {
      const upper = term.toUpperCase();
      and.push({
        $or: [{ cveId: upper }, { ghsaId: upper }, { euvdId: upper }, { advisoryId: upper }, { _id: upper }],
      });
    } else if (stage === 'exact') {
      // One indexed equality against the names the record is known by. This
      // is the only stage that can answer "is there anything against THIS
      // software" without scanning.
      and.push({ searchTerms: normalizeTerm(term) });
    } else if (stage === 'substring') {
      // The fallback for what a text index cannot do: match inside words.
      // A package name is the case that matters - "lodash" is a whole word in
      // "Prototype Pollution in lodash" but not in "node-lodash", and "log4j"
      // is not a word in "Log4Shell" at all.
      //
      // This is a scan, which is what the rest of this file exists to avoid,
      // so it runs only after the indexed search has come back with nothing,
      // and only for terms long enough to be worth scanning for.
      and.push({ $or: substringClauses(term) });
    } else {
      // Every significant term must match somewhere a name or the prose
      // lives - AND, where $text alone would OR them. $text still runs, for
      // recall and for the relevance score the results are ranked by, but it
      // no longer decides what matches. Package-shaped terms like log4j-core
      // are kept away from it entirely: it would split them at the hyphen.
      const terms = significantTerms(term);
      const text = textSearchString(terms);
      if (text) and.push({ $text: { $search: text } });
      for (const t of terms) {
        const pattern = termPattern(t);
        and.push({ $or: TERM_FIELDS.map((field) => ({ [field]: pattern })) });
      }
      // Nothing but stopwords ("find the cve"): let $text have the original.
      if (!terms.length) and.push({ $text: { $search: term } });
    }
  }

  // Records resolved by a direct lookup are kept so they are never searched
  // upstream twice, but they are not part of the current window: they surface
  // only when asked for by id, never in the browsable listing or its counts.
  // Records resolved by a direct lookup are kept but held out of the
  // *browsable* listing - they are not part of the current window and would
  // turn "what shipped recently" into "everything anyone ever looked up".
  //
  // A search is a different act. Someone typing a product name is asking what
  // we know, not what is new, and excluding these there would mean a name
  // lookup could fetch records that the very next search could not see. So
  // the exclusion applies to browsing, not to searching.
  //
  // Browsing is opt-in now. The dashboard asks for `scope: 'window'`; every
  // other caller - the MCP tools, the API with a filter - gets the whole
  // corpus, so the same filter can no longer answer from two different data
  // sets depending on whether a word was typed. That split is how
  // list_exploited reported 138 exploited CVEs against CISA's 1,790.
  if (query.scope === 'window' && !term) and.push({ outsideWindow: { $ne: true } });

  return and.length ? { $and: and } : {};
}

/** Where a search term may match: the names a record is known by, and its prose. */
const TERM_FIELDS = [
  'title',
  'description',
  'vendor',
  'product',
  'searchTerms',
  'vendors',
  'products',
  'packages.name',
  'stack.subjects',
];

const usesText = (filter) => Array.isArray(filter?.$and) && filter.$and.some((clause) => clause.$text);

/** [query parameter, record field, comparison] for the absolute date filters. */
export const DATE_FILTERS = [
  ['publishedAfter', 'published', '$gte'],
  ['publishedBefore', 'published', '$lt'],
  ['kevAddedAfter', 'kevAdded', '$gte'],
  ['kevAddedBefore', 'kevAdded', '$lt'],
  ['modifiedAfter', 'modified', '$gte'],
];

/** A date parameter as a full ISO string, or null when it is not a date. */
export function isoDate(value) {
  if (value === undefined || value === null || value === '') return null;
  const t = Date.parse(String(value));
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}

const SORTS = {
  // Exploited first, and among those the newest on CISA KEV, whose federal
  // deadline is nearest. Score alone put a 10.0 whose deadline passed in
  // October above a 9.8 due today. aggregate.js orders the same way.
  priority: { exploited: -1, kevAdded: -1, score: -1, published: -1 },
  kevAdded: { kevAdded: -1, score: -1 },
  newest: { published: -1 },
  updated: { modified: -1 },
  score: { score: -1 },
  epss: { epss: -1 },
  severity: { severityRank: -1, score: -1 },
  exploitability: { 'exploitation.maturityRank': 1, epss: -1 },
};

/**
 * The fields a server-rendered list row actually shows.
 *
 * The exploited and AI-stack pages fetched two hundred whole documents each
 * to render seven fields per row. Descriptions and reference lists are half
 * of every document, and on a shared free cluster those bytes are throttled
 * network: the projection is the difference between a page that holds a
 * worker for 0.6 seconds and one that does not. The dashboard and the API
 * still get whole records, because their rows expand in place.
 */
const ROW_PROJECTION = {
  cveId: 1, ghsaId: 1, advisoryId: 1, id: 1, title: 1, severity: 1, score: 1,
  published: 1, exploited: 1, stack: 1, 'exploitation.maturity': 1,
  'exploitation.weaponized': 1, 'exploitation.publicExploit': 1, 'exploitation.publicPoc': 1,
  // The deadline, ransomware and EPSS columns of the exploited and AI-stack
  // tables, and the vendor line under each ID. Small scalars, so the
  // projection still leaves the heavy fields behind.
  'exploitation.scannable': 1, 'kev.dueDate': 1, 'kev.dateAdded': 1, 'kev.ransomware': 1,
  epss: 1, epssPercentile: 1, 'ssvc.exploitation': 1, vendor: 1, product: 1, vendors: 1, sourceIds: 1,
};

/**
 * The sort a query runs with.
 *
 * A search the caller did not ask to sort is ranked by relevance first, then
 * by the usual priority. The relevance key is named `relevance`, never
 * `score`: the CVSS field is called `score`, and spreading the priority sort
 * after `{ score: { $meta: 'textScore' } }` silently replaced relevance with
 * CVSS - "nginx" opened with a WordPress plugin. MongoDB ignores the key name
 * of a $meta sort, so the name only has to avoid colliding.
 */
export function sortFor(query = {}, filter = {}) {
  const sortKey = SORTS[query.sort] ? query.sort : 'priority';
  if (!SORTS[query.sort] && usesText(filter)) {
    return { relevance: { $meta: 'textScore' }, ...SORTS.priority };
  }
  return SORTS[sortKey];
}

/** One page of records, plus how many matched. */
export async function queryRecords(query = {}) {
  const col = await collection();
  if (!col) return null;

  const sortKey = SORTS[query.sort] ? query.sort : 'priority';
  const limit = Math.min(Math.max(int(query.limit, 50), 1), 500);
  const page = Math.max(int(query.page, 1), 1);

  // A search the caller did not ask to sort is ranked by relevance first, then
  // by the usual priority. Sorting a text search by severity alone is how
  // "apache struts rce" used to open with Log4j.
  const run = async (filter) => {
    const [rows, total] = await Promise.all([
      col
        .find(filter, query.fields === 'row' ? { projection: ROW_PROJECTION } : {})
        .sort(sortFor(query, filter))
        .skip((page - 1) * limit)
        .limit(limit)
        .toArray(),
      col.countDocuments(filter),
    ]);
    return { rows, total };
  };

  /**
   * Three stages, cheapest and most precise first, stopping at the first that
   * matches anything.
   *
   *   exact     - the term IS a package, vendor or product name. One indexed
   *               equality. This is the stage that makes "litellm" work.
   *   words     - the $text index, over advisory prose.
   *   substring - a scan, for a term inside a word ("log4j" in "Log4Shell").
   *
   * Exact-wins is the point, but it has a cost worth being explicit about: a
   * term with any exact match hides the text matches, so "chrome" stops
   * returning "Chromium sandbox escape". And because records only gain
   * searchTerms as they are re-ingested, a newly enriched record can hide
   * older ones that simply have not been touched yet. That is why `match`
   * exists as an escape hatch and why the dashboard surfaces it whenever this
   * returns 'exact' - without it the hiding would be invisible.
   */
  const stages = stagesFor(query);
  let matchedBy = stages[0];
  let rows = [];
  let total = 0;

  for (const stage of stages) {
    const result = await run(buildFilter(query, { mode: stage }));
    if (result.total > 0 || stage === stages[stages.length - 1]) {
      ({ rows, total } = result);
      matchedBy = stage;
      if (result.total > 0) break;
    }
  }

  // The record's key was stored as _id. Restore it as `key`, because the
  // dashboard matches a clicked row to its data by item.key - without it,
  // store-backed rows carry an empty data-key and never expand.
  const items = rows.map(({ _id, ...rest }) => ({ key: _id, ...rest }));

  return { items, total, page, limit, sort: sortKey, matchedBy };
}

/**
 * The facet counts, as one aggregation.
 *
 * Done in the database for the same reason as everything else here: counting
 * by scanning the collection into the host would put back exactly what moving
 * it was meant to remove.
 */
export async function aggregateStats(query = {}, { substring = false, mode } = {}) {
  const col = await collection();
  if (!col) return null;

  // The counts have to be computed over whichever filter actually produced the
  // list, or the facets would describe a different result set than the rows.
  const filter = buildFilter(query, { substring, mode });
  const [result] = await col
    .aggregate([
      { $match: filter },
      {
        $facet: {
          total: [{ $count: 'n' }],
          bySeverity: [{ $group: { _id: '$severity', n: { $sum: 1 } } }],
          bySource: [{ $unwind: '$sourceIds' }, { $group: { _id: '$sourceIds', n: { $sum: 1 } } }],
          byStack: [
            { $match: { 'stack.categories.0': { $exists: true } } },
            { $unwind: '$stack.categories' },
            { $group: { _id: '$stack.categories', n: { $sum: 1 } } },
          ],
          inStack: [{ $match: { 'stack.categories.0': { $exists: true } } }, { $count: 'n' }],
          stackExploited: [
            { $match: { 'stack.categories.0': { $exists: true }, exploited: true } },
            { $count: 'n' },
          ],
          exploited: [{ $match: { exploited: true } }, { $count: 'n' }],
          withExploitSignal: [{ $match: { exploitation: { $ne: null } } }, { $count: 'n' }],
          byExploit: [
            { $match: { exploitation: { $ne: null } } },
            {
              $group: {
                _id: null,
                observed: { $sum: { $cond: ['$exploitation.observed', 1, 0] } },
                weaponized: { $sum: { $cond: ['$exploitation.weaponized', 1, 0] } },
                publicExploit: { $sum: { $cond: ['$exploitation.publicExploit', 1, 0] } },
                publicPoc: { $sum: { $cond: ['$exploitation.publicPoc', 1, 0] } },
                scannable: { $sum: { $cond: ['$exploitation.scannable', 1, 0] } },
              },
            },
          ],
          last24h: [
            { $match: { published: { $gte: new Date(Date.now() - 86_400_000).toISOString() } } },
            { $count: 'n' },
          ],
          score: [{ $match: { score: { $ne: null } } }, { $group: { _id: null, avg: { $avg: '$score' } } }],
        },
      },
    ])
    .toArray();

  const count = (facet) => result?.[facet]?.[0]?.n ?? 0;
  const pairs = (facet) => Object.fromEntries((result?.[facet] ?? []).map((r) => [r._id, r.n]));

  const bySeverity = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, 0]));
  Object.assign(bySeverity, pairs('bySeverity'));

  const byStack = Object.fromEntries(STACK_CATEGORY_IDS.map((id) => [id, 0]));
  Object.assign(byStack, pairs('byStack'));

  const { _id, ...byExploit } = result?.byExploit?.[0] ?? {};

  return {
    total: count('total'),
    bySeverity,
    bySource: pairs('bySource'),
    byStack,
    inStack: count('inStack'),
    stackExploited: count('stackExploited'),
    byExploit: { observed: 0, weaponized: 0, publicExploit: 0, publicPoc: 0, scannable: 0, ...byExploit },
    withExploitSignal: count('withExploitSignal'),
    exploited: count('exploited'),
    last24h: count('last24h'),
    averageScore: result?.score?.[0]?.avg ? Number(result.score[0].avg.toFixed(1)) : null,
  };
}

/** One record by any identifier it is known under. */
export async function findRecordById(id) {
  const col = await collection();
  if (!col) return null;
  const upper = String(id).toUpperCase();
  const doc = await col.findOne({
    $or: [{ cveId: upper }, { ghsaId: upper }, { euvdId: upper }, { advisoryId: upper }, { _id: upper }],
  });
  if (!doc) return null;
  const { _id, ...rest } = doc;
  return { key: _id, ...rest };
}

/**
 * Whole records, as the feed lists them, for a set of advisory ids: a CVE id
 * or a GHSA id each. For the "my dependencies" feed, which knows which
 * advisories touch an account's packages and wants them shown like any other
 * row. Null when the store is not reachable, so the caller can fall back.
 */
export async function findFeedRecords(ids) {
  const col = await collection();
  if (!col) return null;
  const wanted = [...new Set((ids ?? []).filter(Boolean).map((id) => String(id)))];
  const out = new Map();
  const CHUNK = 500;
  for (let i = 0; i < wanted.length; i += CHUNK) {
    const slice = wanted.slice(i, i + CHUNK);
    // GHSA ids are written as GitHub gives them (GHSA-abcd-...), but match either case.
    const ghsa = [...new Set(slice.filter((x) => /^ghsa-/i.test(x)).flatMap((x) => [x, `GHSA-${x.slice(5).toLowerCase()}`, x.toUpperCase()]))];
    const cursor = col.find({ $or: [{ cveId: { $in: slice.map((x) => x.toUpperCase()) } }, ...(ghsa.length ? [{ ghsaId: { $in: ghsa } }] : [])] });
    for await (const { _id, ...rest } of cursor) {
      const record = { key: _id, ...rest };
      if (rest.cveId) out.set(rest.cveId, record);
      if (rest.ghsaId) out.set(rest.ghsaId, record);
    }
  }
  return out;
}

/**
 * A batch of records by CVE id, projected down to what a dependency sweep
 * needs.
 *
 * The sweep resolves a list of advisories at once and wants severity, score
 * and exploit signals for each; asking one at a time would be one round trip
 * per dependency, which is the shape of request this collection exists to
 * avoid.
 */
export async function findRecordsByIds(cveIds) {
  const col = await collection();
  if (!col) return null;

  const ids = [...new Set((cveIds ?? []).filter(Boolean).map((id) => String(id).toUpperCase()))];
  if (!ids.length) return new Map();

  const out = new Map();
  const CHUNK = 500;

  for (let i = 0; i < ids.length; i += CHUNK) {
    const cursor = col.find(
      { cveId: { $in: ids.slice(i, i + CHUNK) } },
      {
        projection: {
          cveId: 1, title: 1, severity: 1, score: 1, epss: 1, epssPercentile: 1, ssvc: 1, exploited: 1,
          published: 1, modified: 1, url: 1, cwes: 1, vector: 1, stack: 1,
        },
      },
    );
    for await (const { _id, ...rest } of cursor) out.set(rest.cveId, { key: _id, ...rest });
  }

  return out;
}

/**
 * Every name in the corpus, with how often it appears.
 *
 * One aggregation for the whole vocabulary, run rarely and cached, rather
 * than a `^prefix` query per keystroke. The difference matters on a shared
 * free cluster: a handful of visitors typing would otherwise be hundreds of
 * index scans a minute, where this is a few scans a day and a prefix filter
 * in the host's memory. The vocabulary is small enough for that to be the
 * obviously right trade - a few hundred names for a corpus of thousands.
 */
export async function aggregateSuggestionVocabulary({ limit = 2000 } = {}) {
  const col = await collection();
  if (!col) return null;

  const [result] = await col
    .aggregate([
      { $match: { outsideWindow: { $ne: true } } },
      {
        $facet: {
          packages: [
            { $unwind: '$packages' },
            { $group: { _id: { name: '$packages.name', ecosystem: '$packages.ecosystem' }, n: { $sum: 1 } } },
            { $sort: { n: -1 } },
            { $limit: limit },
          ],
          vendors: [
            { $unwind: '$vendors' },
            { $group: { _id: '$vendors', n: { $sum: 1 } } },
            { $sort: { n: -1 } },
            { $limit: limit },
          ],
          products: [
            { $unwind: '$products' },
            { $group: { _id: '$products', n: { $sum: 1 } } },
            { $sort: { n: -1 } },
            { $limit: limit },
          ],
        },
      },
    ])
    .toArray();

  return {
    packages: (result?.packages ?? []).map((r) => ({ value: r._id.name, ecosystem: r._id.ecosystem, count: r.n })),
    vendors: (result?.vendors ?? []).map((r) => ({ value: r._id, count: r.n })),
    products: (result?.products ?? []).map((r) => ({ value: r._id, count: r.n })),
  };
}

/**
 * The hub vocabulary, cached.
 *
 * This is a $facet over the whole collection - 56ms warm, well over a second
 * cold - and it is wanted on every hub page, every hub index and the sitemap.
 * Uncached that is a full aggregation per crawler hit, and a crawler now has
 * a few hundred hub URLs to walk, each one holding a worker for the duration.
 * The names change only when records are ingested, so an hour is ample.
 */
export function hubNames(options) {
  return cached(hubNamesKey(), () => aggregateHubNames(options), { ttlMs: HUB_NAMES_TTL_MS }).then(
    (entry) => entry.value,
  );
}

/**
 * Records naming one vendor, product or package.
 *
 * A hub page per name is the bulk of this site's indexable surface: "microsoft
 * vulnerabilities" is a far commoner search than any single CVE id, and until
 * the names were kept as structured data there was nothing to build one from.
 */
export async function recordsForName(kind, value, { limit = 60 } = {}) {
  const col = await collection();
  if (!col) return null;

  const field = { vendor: 'vendors', product: 'products', package: 'packages.name' }[kind];
  if (!field) return null;

  // Two clauses doing different jobs. `searchTerms` is the indexed, already
  // lowercased list of every name a record carries, so it is what actually
  // selects the candidates - a case-insensitive anchored regex cannot use an
  // index and would scan the collection on every hub view. The regex then
  // confirms the name is of the right *kind*, since `searchTerms` cannot tell
  // the npm package `zip` from a vendor of the same name.
  //
  // Requiring searchTerms also excludes records from before names were kept,
  // which is correct rather than unfortunate: those have no `vendors` array
  // either, so they could never have matched.
  const lowered = String(value).trim().toLowerCase();
  const pattern = new RegExp(`^${escapeRegex(String(value))}$`, 'i');
  const filter = { searchTerms: lowered, [field]: pattern };

  // Projected, because a hub row shows seven fields and these documents are
  // large - descriptions, reference lists, per-source payloads. Pulling sixty
  // of them whole was most of the time a big vendor's page took, and the
  // bytes come off a shared cluster over the network.
  const [rows, total] = await Promise.all([
    col
      .find(filter, {
        projection: {
          cveId: 1, ghsaId: 1, advisoryId: 1, title: 1, severity: 1, score: 1,
          published: 1, exploited: 1, 'exploitation.maturity': 1,
          'exploitation.weaponized': 1, 'exploitation.publicExploit': 1,
          'exploitation.publicPoc': 1, 'exploitation.scannable': 1, vendors: 1, products: 1, packages: 1,
          vendor: 1, product: 1, epss: 1, epssPercentile: 1, 'ssvc.exploitation': 1,
          'kev.dueDate': 1, 'kev.ransomware': 1, stack: 1,
        },
      })
      .sort(SORTS.priority)
      .limit(limit)
      .toArray(),
    col.countDocuments(filter),
  ]);

  return { items: rows.map(({ _id, ...rest }) => ({ key: _id, ...rest })), total };
}

/**
 * The names worth giving a page of their own.
 *
 * Thresholded: a name on a single record has nothing to aggregate, and a page
 * per one-off would be exactly the thin, mass-produced surface that gets a
 * domain demoted rather than ranked.
 */
async function aggregateHubNames({ min = 2, limit = 400 } = {}) {
  const col = await collection();
  if (!col) return null;

  // `unwind` is the array; `key` is what to group by once it is unwound.
  // Packages are objects, so unwinding `packages.name` would yield nothing -
  // the array has to be opened first and the field read off each element.
  const branch = (unwind, key = unwind) => [
    { $unwind: `$${unwind}` },
    { $group: { _id: `$${key}`, n: { $sum: 1 }, modified: { $max: '$modified' } } },
    { $match: { n: { $gte: min } } },
    { $sort: { n: -1 } },
    { $limit: limit },
  ];

  // Deliberately not filtered by outsideWindow, so this agrees with
  // recordsForName below. A hub is a search, not the browsable listing: it
  // should show everything known about a name, including records that only
  // exist because somebody looked them up. Counting them here and listing
  // them there - or the reverse - would make the index and the page disagree
  // about the same name.
  const [result] = await col
    .aggregate([
      {
        $facet: {
          vendors: branch('vendors'),
          products: branch('products'),
          packages: branch('packages', 'packages.name'),
        },
      },
    ])
    .toArray();

  const shape = (rows) => (rows ?? []).map((r) => ({ value: r._id, count: r.n, modified: r.modified }));
  return {
    vendors: shape(result?.vendors),
    products: shape(result?.products),
    packages: shape(result?.packages),
  };
}

/**
 * What the sitemap lists: the browsable window, plus everything known to be
 * exploited however old it is. Records that exist only because somebody
 * looked them up are left out.
 */
const IN_SITEMAP = { $or: [{ outsideWindow: { $ne: true } }, { exploited: true }] };

/** The months with something to list, and when each last changed. One scan, so cached. */
export const sitemapMonths = () =>
  cached(
    `sitemap-months-${config.mongoDb}`,
    async () => {
      const col = await collection();
      if (!col) return [];
      const rows = await col
        .aggregate([
          { $match: { ...IN_SITEMAP, published: { $type: 'string' } } },
          { $group: { _id: { $substrCP: ['$published', 0, 7] }, modified: { $max: '$modified' } } },
          { $sort: { _id: 1 } },
        ])
        .toArray();
      return rows.map((r) => ({ month: r._id, modified: r.modified }));
    },
    { ttlMs: HUB_NAMES_TTL_MS },
  ).then((entry) => entry.value);

/** One month's records ("2026-12"), newest first. 50,000 is the protocol's cap on a file. */
export async function sitemapRecords(month) {
  const col = await collection();
  if (!col) return [];
  return col
    .find(
      { ...IN_SITEMAP, published: { $gte: month, $lt: `${month}~` } },
      { projection: { _id: 0, cveId: 1, ghsaId: 1, advisoryId: 1, id: 1, modified: 1, published: 1 } },
    )
    .sort({ published: -1 })
    .limit(50_000)
    .toArray();
}

export const storeCounts = async () => {
  const col = await collection();
  if (!col) return null;
  // How much of the corpus has been enriched with names. Coverage grows as
  // records are re-ingested, so this is the number to watch rather than
  // assume - see the backfill note in the README.
  const [records, withSearchTerms] = await Promise.all([
    col.estimatedDocumentCount(),
    col.countDocuments({ searchTerms: { $exists: true, $ne: [] } }),
  ]);
  return { records, withSearchTerms };
};

export default {
  upsertRecords,
  enrichExisting,
  knownCveIds,
  cveIdsWithout,
  queryRecords,
  aggregateStats,
  findRecordById,
  findRecordsByIds,
  findFeedRecords,
  canRetryAsSubstring,
  aggregateSuggestionVocabulary,
  recordsForName,
  hubNames,
  sitemapMonths,
  sitemapRecords,
  storeReady,
  storeCounts,
};
