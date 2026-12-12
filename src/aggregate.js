import config from './config.js';
import { cached, peek } from './lib/cache.js';
import { finalize, mergeAll } from './merge.js';
import { enabledSources } from './sources/index.js';
import { attachSignals } from './exploits.js';
import { mongoConfigured } from './lib/mongo.js';
import { upsertRecords } from './store/cveStore.js';
import { getMeta, putMeta } from './store/metaStore.js';
import { readOnly } from './lib/refreshPolicy.js';
import { record as recordCall } from './lib/breaker.js';

const FEED_KEY = 'feed-merged';

/**
 * The KEV catalog is pulled in full because its value is the exploited flag it
 * contributes when merged onto a CVE. A KEV entry that merged with nothing and
 * was added long ago is history, not feed, so it is dropped past the cutoff.
 */
function keepRecord(record) {
  if (config.kevDays === 0) return true;
  if (record.sourceIds.length !== 1 || record.sourceIds[0] !== 'kev') return true;

  const added = Date.parse(record.kev?.dateAdded ?? record.published ?? '');
  if (!Number.isFinite(added)) return true;
  return added >= Date.now() - config.kevDays * 86_400_000;
}

/** Published inside the window the dashboard lists, or with no date to judge by. */
function isRecent(record) {
  const days = Math.max(config.nvdDays, 30);
  const published = Date.parse(record.published ?? '');
  // An old CVE CISA added this week is news, whatever year it was published.
  const kevAdded = Date.parse(record.kevAdded ?? '');
  if (Number.isFinite(kevAdded) && kevAdded >= Date.now() - Math.max(config.kevDays, 1) * 86_400_000) return true;
  return !Number.isFinite(published) || published >= Date.now() - days * 86_400_000;
}

/**
 * Does this process hold the credential a source names in `authEnv`?
 *
 * null for a source that needs none. Read from the environment rather than
 * from config so it reflects the process as it is actually running.
 */
const authStateOf = (meta) => (meta.authEnv ? Boolean(process.env[meta.authEnv]) : null);

/** Fetch every enabled source in parallel; one failure never fails the feed. */
async function collect() {
  const sources = enabledSources();
  // With a database the NVD fetch is incremental from the last complete
  // window; without one there is nothing to resume, so it reads the window.
  const nvdCheckpoint = mongoConfigured() ? await getMeta(NVD_CHECKPOINT).catch(() => null) : null;

  const results = await Promise.all(
    sources.map(async (source) => {
      const startedAt = Date.now();
      // Whether THIS process - the one actually fetching - holds the source's
      // credential. Recorded in the snapshot rather than read at /healthz,
      // because with cron owning the refresh those are two different
      // processes with two different environments, and the fetcher's is the
      // one that decides whether a request is authenticated.
      const authenticated = authStateOf(source.meta);
      try {
        // A source may return its records alone, or with a checkpoint the
        // next run resumes from (NVD's incremental window).
        const fetched = await source.fetchItems(
          source.meta.id === 'nvd' && nvdCheckpoint?.until ? { since: nvdCheckpoint.until } : undefined,
        );
        const items = Array.isArray(fetched) ? fetched : fetched.items;
        const checkpoint = Array.isArray(fetched) ? null : fetched.checkpoint ?? null;
        // The refresh is the best evidence there is about a register, so it
        // votes in the same breaker the per-request lookups consult.
        recordCall(source.meta.id, true);
        return {
          meta: source.meta,
          items,
          checkpoint,
          health: {
            ...source.meta,
            authenticated,
            ok: true,
            count: items.length,
            durationMs: Date.now() - startedAt,
            error: null,
            fetchedAt: new Date().toISOString(),
          },
        };
      } catch (error) {
        recordCall(source.meta.id, false);
        return {
          meta: source.meta,
          items: [],
          health: {
            ...source.meta,
            authenticated,
            ok: false,
            count: 0,
            durationMs: Date.now() - startedAt,
            error: error.message,
            fetchedAt: new Date().toISOString(),
          },
        };
      }
    }),
  );

  const merged = mergeAll(results);

  // Let CISA advisories enrich the CVEs they reference.
  for (const record of merged.values()) {
    if (record.kind !== 'advisory') continue;
    for (const cve of record.relatedSet) {
      const target = merged.get(`cve:${cve.toUpperCase()}`);
      if (!target) continue;
      target.tagSet.add('cisa-advisory');
      target.refMap.set(record.url, { url: record.url, tags: ['CISA advisory'] });
    }
  }

  // In memory, an old KEV-only entry is dropped: memory is the budget. With a
  // database it is kept as history - out of the dashboard's window, but there
  // for every search and for list_exploited, which must see the whole catalog
  // CISA publishes, not the last few months of it.
  //
  // The same goes for an old CVE that NVD merely re-analysed: the incremental
  // fetch returns it because it was modified, and it belongs in the corpus,
  // not on the dashboard as if it were new. A record already in the window
  // stays there (outsideWindow only applies on insert, see upsertOp).
  const stored = mongoConfigured();
  const items = [...merged.values()]
    .map(finalize)
    .map((record) => {
      if (!stored) return keepRecord(record) ? record : null;
      return keepRecord(record) && isRecent(record) ? record : { ...record, outsideWindow: true };
    })
    .filter(Boolean);

  // Exploit signals are attached here rather than in finalize() because they
  // come from their own slow-moving index, which the feed must never wait on
  // indefinitely. A failure leaves records unsignalled, not wrong.
  const exploitHealth = await attachSignals(items);

  const meta = {
    sources: results.map((r) => r.health),
    exploitSources: exploitHealth,
    generatedAt: new Date().toISOString(),
    window: { nvdDays: config.nvdDays },
  };

  // With a database, a refresh writes and keeps nothing: the cached value is
  // metadata, and the records are queried per request rather than held. The
  // collection also accumulates, so a CVE that falls out of the fetch window
  // keeps its page instead of disappearing.
  if (mongoConfigured()) {
    const written = await upsertRecords(items);
    // Only claim stored mode when the write actually landed. If the database
    // is unreachable - an un-allowlisted IP, a bad credential, an Atlas
    // outage - keep the records in memory and serve from there. A database
    // problem must cost memory, never uptime; the app stays up, just heavier.
    if (written.ok) {
      // Only now is the NVD window safe to move past: the records it covered
      // have landed.
      const nvd = results.find((r) => r.meta.id === 'nvd');
      if (nvd?.checkpoint) await putMeta(NVD_CHECKPOINT, { until: nvd.checkpoint, records: nvd.items.length });
      meta.kevScores = await sweepKevScores().catch((error) => ({ ok: false, error: error.message }));
      const summary = { ...meta, items: null, stored: true, fetched: items.length, written: written.written };
      // What every read-only web worker serves its metadata from. Written
      // after the records, so a worker never sees a summary describing
      // records that have not landed yet.
      await putMeta('feed', summary);
      return summary;
    }
    console.warn('[cvefeed] MongoDB is configured but unreachable; serving from memory');
  }

  items.sort(comparators.priority);
  return { ...meta, items };
}

const NVD_CHECKPOINT = 'nvd-checkpoint';
const KEV_SWEEP = 'nvd-kev-sweep';
const KEV_SWEEP_EVERY_MS = 20 * 3_600_000;

/**
 * Give every KEV entry NVD's score, publication date and product names, once
 * a day.
 *
 * KEV states that a CVE is exploited and nothing else, and most entries are
 * far older than the fetch window, so on their own they carried no severity
 * at all. This adds NVD's facts to them without replacing what is already
 * known (`enrich`: title and prose stay as first written) and without
 * pulling them into the dashboard's window.
 */
export async function sweepKevScores({ force = false } = {}) {
  const last = await getMeta(KEV_SWEEP).catch(() => null);
  const age = last?.savedAt ? Date.now() - new Date(last.savedAt).getTime() : Infinity;
  if (!force && age < KEV_SWEEP_EVERY_MS) return { ok: true, skipped: true, lastRun: last.savedAt };

  const nvdSource = enabledSources().find((s) => s.meta.id === 'nvd');
  if (!nvdSource?.fetchKevScores) return { ok: false, error: 'NVD source unavailable' };

  const raw = await nvdSource.fetchKevScores();
  const merged = mergeAll([{ meta: nvdSource.meta, items: raw }]);
  const records = [...merged.values()].map(finalize).map((r) => ({ ...r, outsideWindow: true }));
  const written = await upsertRecords(records, { enrich: true });
  const result = { ok: written.ok, records: records.length, written: written.written };
  if (written.ok) await putMeta(KEV_SWEEP, result);
  return result;
}

/** Observed beats weaponized beats a public exploit beats a PoC. */
const maturityOf = (item) => (item.exploitation ? item.exploitation.maturityRank : 99);

export const comparators = {
  // Operational triage order, and the same one the database applies
  // (SORTS.priority in store/cveStore.js), so the default view does not change
  // meaning when the store is down. Exploited first; among those the newest on
  // CISA KEV, whose federal deadline is nearest; then score, then recency.
  // Ordering by exploit maturity lives in the "exploitability" sort.
  priority: (a, b) =>
    Number(Boolean(b.exploited)) - Number(Boolean(a.exploited)) ||
    String(b.kevAdded ?? '').localeCompare(String(a.kevAdded ?? '')) ||
    (b.score ?? -1) - (a.score ?? -1) ||
    String(b.published ?? '').localeCompare(String(a.published ?? '')),
  newest: (a, b) => String(b.published ?? '').localeCompare(String(a.published ?? '')),
  updated: (a, b) => String(b.modified ?? '').localeCompare(String(a.modified ?? '')),
  score: (a, b) => (b.score ?? -1) - (a.score ?? -1),
  epss: (a, b) => (b.epss ?? -1) - (a.epss ?? -1),
  kevAdded: (a, b) => String(b.kevAdded ?? '').localeCompare(String(a.kevAdded ?? '')) || (b.score ?? -1) - (a.score ?? -1),
  severity: (a, b) => b.severityRank - a.severityRank || (b.score ?? -1) - (a.score ?? -1),
  exploitability: (a, b) => maturityOf(a) - maturityOf(b) || (b.epss ?? -1) - (a.epss ?? -1),
};

/**
 * Whether this process may build the feed itself.
 *
 * With a database, the answer is no unless WEB_REFRESH says otherwise: the
 * records are already in the store and a worker only needs the summary of the
 * last refresh, which scripts/refresh.js leaves in `meta`. Without a database
 * there is nowhere else for the data to come from, so the process builds it
 * as it always has.
 */
export { readOnly };

/**
 * The last refresh's summary, read from the store.
 *
 * Cached briefly per worker so a busy dashboard is not a findOne per request,
 * and short enough that a new refresh is picked up within a minute. Never
 * builds anything - if no refresh has ever run, it says so rather than
 * starting one.
 */
const META_TTL_MS = 60_000;

async function readFeedSummary() {
  let summary = null;
  try {
    summary = await getMeta('feed');
  } catch {
    /* treated as "no refresh yet" below */
  }
  if (summary) return { ...summary, items: null, stored: true };

  // Nothing has refreshed yet - a fresh deploy before cron's first run. The
  // records already in the store are still served; the empty source list and
  // missing timestamp make the gap visible instead of hiding it.
  return {
    items: null,
    stored: true,
    sources: [],
    exploitSources: [],
    generatedAt: null,
    window: { nvdDays: config.nvdDays },
    neverRefreshed: true,
  };
}

/**
 * Build the feed now. For the refresher - scripts/refresh.js, the refresh
 * endpoint, or the opt-in interval - never for an ordinary request.
 */
export const refreshFeed = () => cached(FEED_KEY, collect, { force: true });

export async function getFeed({ force = false } = {}) {
  // Workers read. Even `force` reads: forcing a rebuild is a refresher's job,
  // and the callers that pass it on a request path only want the newest data
  // there is, which a re-read gives them.
  if (readOnly()) {
    // No stale-while-revalidate. Serving the old summary while re-reading in
    // the background is right for an expensive rebuild and wrong for a 3KB
    // findOne: it meant the first request after expiry - often /healthz on a
    // quiet worker - got the previous refresh's age, so a fresh cron run read
    // as stale. Waiting the few milliseconds is the cheaper mistake to make.
    return cached(FEED_KEY, readFeedSummary, { force, ttlMs: META_TTL_MS, staleWhileRevalidateMs: 0 });
  }

  const feed = await cached(FEED_KEY, collect, { force });

  // A snapshot left by a run with MONGODB_URI set holds only metadata, no
  // records. If Mongo has since been switched off, that snapshot is useless -
  // refetch so the records come back into memory. The reverse direction (a
  // memory snapshot while Mongo is now configured) is deliberately NOT forced
  // here: if the database is unreachable, collect() returns a memory snapshot
  // on purpose, and forcing on every call would refetch endlessly.
  if (!force && feed.value.stored && !mongoConfigured()) {
    return cached(FEED_KEY, collect, { force: true });
  }

  return feed;
}

/**
 * Per-source health, condensed for a health check.
 *
 * /healthz used to report `sources: config.sources` - the ids the app was
 * *configured* with, which say nothing about whether any of them answered. A
 * source could be refusing every request for days and the endpoint stayed a
 * flat "ok", which is how a 403 from GitHub went unnoticed. The refresh
 * already records ok/count/error per source; this is that record, shaped so a
 * monitor can act on it without parsing the whole feed summary.
 *
 * `failing` is the part to alert on. `counts` is for a human: a source that
 * answers with zero records is not failing, but it is worth seeing.
 */
export function summarizeSourceHealth(cache) {
  const sources = cache?.value?.sources;
  // When each source was last tried. Health is only ever as current as the
  // snapshot it comes from, and a worker that has not refreshed can hold a
  // days-old one - so the age travels with the verdict rather than letting an
  // "ok" from last week pass for an "ok" from this minute.
  const checkedAt = cache?.value?.generatedAt ?? null;
  const ageSeconds = checkedAt ? Math.max(0, Math.round((Date.now() - Date.parse(checkedAt)) / 1000)) : null;

  // No refresh has landed yet, so health is unknown rather than good. Saying
  // `ok: true` here would be the same lie in a different place.
  if (!Array.isArray(sources) || sources.length === 0) {
    return {
      ok: null,
      unknown: true,
      configured: config.sources,
      checkedAt,
      ageSeconds,
      unauthenticated: [],
      failing: [],
      counts: {},
    };
  }

  const failing = sources
    .filter((s) => !s.ok)
    .map((s) => ({
      id: s.id,
      name: s.name,
      error: s.error ?? 'unknown error',
      fetchedAt: s.fetchedAt ?? null,
      // Named on the failure itself, because "403" and "fetched with no
      // credential" together are not two facts but one answer.
      ...(s.authenticated === false ? { authenticated: false, missing: s.authEnv ?? null } : {}),
    }));

  // Which sources the refresher fetched anonymously. From the snapshot, so it
  // describes the process that made the requests rather than the one
  // answering this health check - with cron owning the refresh those differ,
  // and that gap is exactly how a token can be set and still unused.
  const unauthenticated = sources.filter((s) => s.authenticated === false).map((s) => s.id);

  return {
    ok: failing.length === 0,
    configured: config.sources,
    checkedAt,
    ageSeconds,
    unauthenticated,
    failing,
    counts: Object.fromEntries(sources.map((s) => [s.id, s.ok ? s.count : null])),
  };
}

export const feedCacheStatus = () => peek(FEED_KEY);

export default { getFeed, refreshFeed, readOnly, comparators, feedCacheStatus, summarizeSourceHealth };
