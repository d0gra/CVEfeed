import config from '../config.js';
import { fetchJson } from '../lib/http.js';
import { normalizeSeverity, severityFromScore } from '../lib/severity.js';
import { summarizeTitle, toIso, toPlainText } from '../lib/text.js';

const API = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
// NVD's maximum. Measured: one 2,000-record page of KEV CVEs is ~19.5 MB.
export const PAGE_SIZE = 2000;
/** How far back an incremental run re-reads, so a record modified mid-run is never missed. */
const OVERLAP_MS = 2 * 3_600_000;
/** NVD refuses date ranges longer than 120 days. */
const MAX_RANGE_MS = 119 * 86_400_000;

export const meta = {
  id: 'nvd',
  name: 'NVD',
  label: 'NIST National Vulnerability Database',
  homepage: 'https://nvd.nist.gov/',
  // 5 requests per 30s window without a key, 50 with one. NVD answers an
  // over-budget caller with a 403 as well.
  authEnv: 'NVD_API_KEY',
};

/** NVD publishes several CVSS blocks; prefer the newest version and a primary source. */
function pickMetric(metrics = {}) {
  const groups = [
    { key: 'cvssMetricV40', version: '4.0' },
    { key: 'cvssMetricV31', version: '3.1' },
    { key: 'cvssMetricV30', version: '3.0' },
    { key: 'cvssMetricV2', version: '2.0' },
  ];

  for (const { key, version } of groups) {
    const entries = metrics[key];
    if (!Array.isArray(entries) || entries.length === 0) continue;
    const chosen = entries.find((e) => e.type === 'Primary') ?? entries[0];
    const data = chosen?.cvssData ?? {};
    const score = Number(data.baseScore);
    if (!Number.isFinite(score)) continue;
    return {
      score,
      scoreVersion: data.version || version,
      vector: data.vectorString || null,
      severity: normalizeSeverity(data.baseSeverity ?? chosen.baseSeverity, score),
    };
  }

  return { score: null, scoreVersion: null, vector: null, severity: 'none' };
}

function normalize(entry) {
  const cve = entry?.cve;
  if (!cve?.id) return null;

  const description =
    cve.descriptions?.find((d) => d.lang === 'en')?.value ?? cve.descriptions?.[0]?.value ?? '';
  const metric = pickMetric(cve.metrics);

  const cwes = [
    ...new Set(
      (cve.weaknesses ?? [])
        .flatMap((w) => w.description ?? [])
        .map((d) => d.value)
        .filter((value) => /^CWE-\d+$/.test(value ?? '')),
    ),
  ];

  const references = (cve.references ?? [])
    .map((ref) => ({ url: ref.url, tags: ref.tags ?? [] }))
    .filter((ref) => ref.url)
    .slice(0, 12);

  const plain = toPlainText(description);

  return {
    id: cve.id,
    cveId: cve.id,
    title: summarizeTitle(plain) || cve.id,
    description: plain,
    severity: metric.severity,
    score: metric.score,
    scoreVersion: metric.scoreVersion,
    vector: metric.vector,
    published: toIso(cve.published),
    modified: toIso(cve.lastModified),
    url: `https://nvd.nist.gov/vuln/detail/${cve.id}`,
    cwes,
    references,
    status: cve.vulnStatus ?? null,
    assigner: cve.sourceIdentifier ?? null,
    source: meta.id,
  };
}

const stamp = (date) => date.toISOString().replace('Z', '');

function safeNormalize(entry) {
  try {
    return normalize(entry);
  } catch (error) {
    console.warn(`[cvefeed] skipped unreadable NVD record ${entry?.cve?.id ?? '?'}: ${error.message}`);
    return null;
  }
}
const authHeaders = () => (config.nvdApiKey ? { apiKey: config.nvdApiKey } : {});
// Unauthenticated callers get 5 requests / 30s; stay well inside that.
const pageDelay = () => (config.nvdApiKey ? 800 : 6500);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Every page of one NVD query, up to `maxPages`.
 *
 * `fetchJson` is injectable so the paging rules can be tested without NVD.
 * Returns the records, the total NVD reported, and whether all of them came.
 */
export async function fetchAllPages(params, { maxPages = config.nvdMaxPages, fetch = fetchJson, delay = pageDelay() } = {}) {
  const items = [];
  let startIndex = 0;
  let total = 0;

  for (let page = 0; page < maxPages; page += 1) {
    const query = new URLSearchParams({ ...params, resultsPerPage: String(PAGE_SIZE), startIndex: String(startIndex) });
    const data = await fetch(`${API}?${query}`, { headers: authHeaders(), retries: 2 });
    // One malformed record is skipped, never allowed to fail its page - and
    // with it the whole refresh's NVD data.
    const raw = data.vulnerabilities ?? [];
    const batch = raw.map(safeNormalize).filter(Boolean);
    items.push(...batch);
    total = Number(data.totalResults ?? 0);
    startIndex += Number(data.resultsPerPage ?? batch.length) || batch.length;
    if (startIndex >= total || raw.length === 0) return { items, total, complete: true };
    if (delay) await sleep(delay);
  }

  return { items, total, complete: startIndex >= total };
}

/**
 * The refresh's NVD records.
 *
 * Without a checkpoint (first run, or no database): every CVE published in the
 * last NVD_DAYS, fully paged. This used to stop at two pages of 500 - and NVD
 * returns oldest first, so the cut dropped the *newest* CVEs: 1,000 of the
 * 4,646 a week actually brings.
 *
 * With a checkpoint: everything NVD modified since, which is both the new
 * CVEs and NVD's later analysis of old ones (a CVSS score or CPE added weeks
 * after publication). NVD orders these by publication date, not by
 * modification, so a run cut short part-way cannot resume from its last
 * record. Instead the window is sized first: if it holds more than this run
 * may page through, it is narrowed until it fits, so every window processed is
 * complete and its end is a safe checkpoint. The next run continues from there.
 */
export async function fetchItems({ since, fetch = fetchJson, delay, maxPages = config.nvdMaxPages, now = new Date() } = {}) {
  const opts = { fetch, maxPages, ...(delay !== undefined ? { delay } : {}) };

  if (!since) {
    const start = new Date(now.getTime() - config.nvdDays * 86_400_000);
    const result = await fetchAllPages({ pubStartDate: stamp(start), pubEndDate: stamp(now) }, opts);
    return { items: result.items, checkpoint: result.complete ? now.toISOString() : null, total: result.total };
  }

  const from = Math.max(Date.parse(since) - OVERLAP_MS, now.getTime() - MAX_RANGE_MS);
  let end = now.getTime();
  const capacity = maxPages * PAGE_SIZE;

  for (let attempt = 0; attempt < 6; attempt += 1) {
    const params = { lastModStartDate: stamp(new Date(from)), lastModEndDate: stamp(new Date(end)) };
    const result = await fetchAllPages(params, opts);
    if (result.complete) {
      return { items: result.items, checkpoint: new Date(end).toISOString(), total: result.total };
    }
    // Too many for one run: keep the window's start, shrink its end in
    // proportion, with headroom, and fetch that instead.
    const fraction = Math.max((capacity / Math.max(result.total, 1)) * 0.8, 0.05);
    end = from + Math.max((end - from) * fraction, 3_600_000);
  }

  // Could not find a window that fits; take nothing rather than a partial one.
  return { items: [], checkpoint: null, total: 0 };
}

/**
 * NVD's record for every CVE in CISA's catalog, in one or two requests.
 *
 * KEV says a CVE is exploited but carries no score, and most KEV entries are
 * years older than the fetch window, so before this 130 of 138 exploited
 * records had severity "none". `hasKev` returns them all - 1,790, every one
 * scored, in a single 2,000-record page when measured.
 */
export async function fetchKevScores({ fetch = fetchJson, delay } = {}) {
  const result = await fetchAllPages({ hasKev: '' }, { fetch, maxPages: 3, ...(delay !== undefined ? { delay } : {}) });
  return result.items;
}

/**
 * Find CVEs by software name.
 *
 * The feed is a forward-accumulating window, so anything published before the
 * store started holding records is invisible to a name search however good
 * the matching is - and for most software the last CVE is months old. This is
 * the way out: NVD's keyword search covers the whole catalogue, so a name
 * nobody has asked about before can still be answered once.
 *
 * `keywordSearch` ANDs the words, which suits a product name and would make
 * a sentence match nothing - the caller is expected to pass a name, and
 * guards for that before spending a request here.
 */
export async function searchByName(term, { limit = 40 } = {}) {
  const headers = config.nvdApiKey ? { apiKey: config.nvdApiKey } : {};
  const data = await fetchJson(
    `${API}?resultsPerPage=${Math.min(limit, 100)}&keywordSearch=${encodeURIComponent(term)}`,
    { headers, retries: 1 },
  );
  return (data.vulnerabilities ?? []).map(normalize).filter(Boolean);
}

/** Fetch one CVE directly, for lookups outside the feed window. */
export async function lookupById(cveId) {
  const headers = config.nvdApiKey ? { apiKey: config.nvdApiKey } : {};
  const data = await fetchJson(`${API}?cveId=${encodeURIComponent(cveId)}`, {
    headers,
    retries: 1,
  });
  return (data.vulnerabilities ?? []).map(normalize).filter(Boolean);
}

export default { meta, fetchItems, fetchKevScores, lookupById, searchByName };
