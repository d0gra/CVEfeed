/**
 * Bulk enrichers: facts from registers that describe every CVE, written only
 * onto the CVEs this feed already holds.
 *
 * Run out of process by scripts/refresh.js, like the feed refresh, because
 * both read large files. Each leaves a summary in `meta` (kinds `epss` and
 * `cveorg`) so /health and feed_status can say how fresh the data is.
 */
import { downloadEpss } from './sources/epss.js';
import { changesSince, fetchDeltaLog, fetchRecord, normalizeCveOrg, recordUrl } from './sources/cveorg.js';
import { enrichExisting, knownCveIds } from './store/cveStore.js';
import { getMeta, putMeta } from './store/metaStore.js';

/**
 * Apply FIRST's daily EPSS file.
 *
 * Skips the download's writes when the file's score date is one already
 * applied, unless `force`. The store's ids are read first (a Set of strings,
 * a few MB), then the file is streamed and written 1,000 at a time, so the
 * 300,000-row file is never held whole.
 */
export async function enrichEpss({ force = false, rows = downloadEpss, now = new Date() } = {}) {
  const started = Date.now();
  const previous = await getMeta('epss');
  const known = await knownCveIds();

  let header = null;
  let scored = 0;
  let matched = 0;
  let modified = 0;
  let batch = [];
  const flush = async () => {
    if (!batch.length) return;
    const result = await enrichExisting(batch);
    matched += result.matched;
    modified += result.modified;
    batch = [];
  };

  for await (const row of rows()) {
    if (row.header) {
      header = row.header;
      if (!force && header.scoreDate && previous?.scoreDate === header.scoreDate) {
        return { skipped: true, scoreDate: header.scoreDate, reason: 'already applied' };
      }
      continue;
    }
    scored += 1;
    if (!known.has(row.cveId)) continue;
    batch.push({
      cveId: row.cveId,
      set: {
        epss: row.epss,
        epssPercentile: row.percentile,
        epssDate: header?.scoreDate ?? null,
      },
    });
    if (batch.length >= 1000) await flush();
  }
  await flush();

  if (!header || scored === 0) throw new Error('EPSS file was empty or unreadable');

  const summary = {
    scoreDate: header.scoreDate,
    modelVersion: header.modelVersion,
    scored,
    matched,
    modified,
    appliedAt: now.toISOString(),
    ms: Date.now() - started,
  };
  await putMeta('epss', summary);
  return summary;
}

/** Run `worker` over `items`, `limit` at a time. */
async function pool(items, limit, worker) {
  let next = 0;
  const run = async () => {
    while (next < items.length) {
      const i = next++;
      await worker(items[i], i);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, run));
}

/** Fetch and normalise records, writing in batches. Returns counts. */
async function applyRecords(targets, { fetch = fetchRecord, concurrency = 8 } = {}) {
  let fetched = 0;
  let failed = 0;
  const missing = [];
  let withSsvc = 0;
  let matched = 0;
  let batch = [];
  const flush = async () => {
    if (!batch.length) return;
    const out = batch;
    batch = [];
    const result = await enrichExisting(out);
    matched += result.matched;
  };
  await pool(targets, concurrency, async (target) => {
    try {
      const update = normalizeCveOrg(await fetch(target.url));
      if (!update || update.cveId !== target.cveId) {
        failed += 1;
        return;
      }
      fetched += 1;
      if (update.set.ssvc) withSsvc += 1;
      batch.push(update);
      if (batch.length >= 200) await flush();
    } catch (error) {
      failed += 1;
      if (error?.status === 404) missing.push(target.cveId);
    }
  });
  await flush();
  return { fetched, failed, missing, withSsvc, matched };
}

/**
 * Apply CVE.org changes since the last run, for CVEs this feed holds.
 *
 * The delta log covers the List's last 30 days, newest first. Changes to CVEs
 * the store does not hold are skipped without a request; the rest are fetched
 * oldest first, at most `max` per run. When a run is capped, the cursor stops
 * just before the first change it did not reach, so the next run resumes
 * there instead of losing it.
 */
export async function enrichCveOrg({ max = 2000, deltaLog = fetchDeltaLog, fetch = fetchRecord, now = new Date() } = {}) {
  const started = Date.now();
  const previous = await getMeta('cveorg');
  const known = await knownCveIds();
  const log = await deltaLog();
  const { changes, newest } = changesSince(log, previous?.cursor ?? null);
  const relevant = changes.filter((c) => known.has(c.cveId));
  const take = relevant.slice(0, max);
  const capped = relevant.length > take.length;

  const { missing, ...counts } = await applyRecords(take, { fetch });

  // Capped: resume just before the first change not reached this run.
  const cursor = capped
    ? new Date(Date.parse(relevant[take.length].at) - 1).toISOString()
    : (newest ?? previous?.cursor ?? null);

  const summary = {
    cursor,
    changes: changes.length,
    relevant: relevant.length,
    ...counts,
    capped,
    appliedAt: now.toISOString(),
    ms: Date.now() - started,
    backfilled: previous?.backfilled ?? null,
  };
  await putMeta('cveorg', summary);
  return summary;
}

/**
 * One-off: fetch the CVE.org record of every CVE the store holds that has no
 * `cna` yet, `limit` at a time. Run by hand (scripts/backfill-cveorg.js);
 * re-running continues where the last run stopped, because done records
 * already carry `cna`.
 */
export async function backfillCveOrg({ ids, limit = 5000, fetch = fetchRecord, concurrency = 4 } = {}) {
  const targets = ids.slice(0, limit).map((cveId) => ({ cveId, url: recordUrl(cveId) })).filter((t) => t.url);
  const { missing, ...counts } = await applyRecords(targets, { fetch, concurrency });
  // Not on the List (yet): marked, so the next run moves on instead of
  // asking for the same records first every time.
  if (missing.length) await enrichExisting(missing.map((cveId) => ({ cveId, set: { cna: null } })));
  const previous = await getMeta('cveorg');
  if (previous) await putMeta('cveorg', { ...previous, backfilled: new Date().toISOString() });
  return { ...counts, remaining: Math.max(0, ids.length - targets.length) };
}

export default { enrichEpss, enrichCveOrg, backfillCveOrg };
