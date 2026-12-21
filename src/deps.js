/**
 * The dependency sweep: "which of the things I depend on are vulnerable, and
 * which of those can actually be exploited?"
 *
 * Why this is a separate thing from search_cves
 * ---------------------------------------------
 * Free-text search over advisory prose cannot answer that question, and it is
 * worth being precise about why rather than papering over it. Searching for
 * "lodash" matches advisories whose *text* happens to contain the word, which
 * is neither the set of advisories affecting the npm package lodash nor a
 * subset of it. It has no ecosystem (npm `zip` and crates.io `zip` are
 * unrelated software), no version awareness (4.17.21 is fine where 4.17.15 is
 * not), and no way to ask about ninety packages at once. Those are not gaps
 * that better ranking fixes; they are a different query.
 *
 * So this resolves coordinates, not words, against OSV.dev - the database the
 * ecosystems themselves publish into, which knows affected version ranges -
 * and then adds the thing OSV does not have and `npm audit` cannot tell you:
 * whether an exploit for the advisory actually exists, and how reachable it
 * is. That is the whole proposition. `npm audit` gives you forty advisories
 * sorted by a severity label; this gives you the three with a Metasploit
 * module or a public proof of concept, first.
 *
 * Cost control
 * ------------
 * One batched upstream call covers up to a thousand coordinates. Advisory
 * details are then fetched once each, concurrency-limited, and both halves are
 * cached in Atlas (see store/osvStore.js) so the second sweep of the same
 * lockfile is almost free and the host holds nothing between requests.
 */
import config from './config.js';
import { fetchJson } from './lib/http.js';
import { normalizeSeverity, severityRank } from './lib/severity.js';
import { MATURITY, attachSignals } from './exploits.js';
import { findRecordsByIds } from './store/cveStore.js';
import { cached } from './lib/cache.js';
import { TokenBucket } from './lib/ratelimit.js';
import { cooldownRemaining, mayCall, record as recordCall } from './lib/breaker.js';
import { compare as compareVersions, fixFor, planUpgrade } from './lib/versions.js';
import { buildActions, fixOf, routeFor, toolFor } from './lib/fixRoute.js';
import {
  coordinateKey,
  getCachedQueries,
  getCachedVulns,
  putQueries,
  putVulns,
} from './store/osvStore.js';

const OSV_BATCH = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN = 'https://api.osv.dev/v1/vulns/';

// OSV documents 1,000 queries per batch request.
const BATCH_SIZE = 1000;

const CVE_ID = /^CVE-\d{4}-\d{4,}$/i;

/**
 * The version of extractVuln's output. Extracted advisories are cached in
 * Mongo for hours; one written before ranges were kept cannot choose a
 * branch's fix, so anything older than this shape is fetched again.
 */
const EXTRACT_SHAPE = 2;

/* ---------- upstream ---------- */

/**
 * The service's own budget at OSV.dev, across every caller of this process.
 *
 * The per-IP and per-account limits cap what one person can ask for; these
 * cap what all of them together cost OSV. A batch query is one request however
 * many packages it covers, so batches get a small bucket; advisory detail is a
 * request per advisory, so it gets a larger one. Both are spent only on cache
 * misses: a lockfile checked again within hours costs nothing upstream.
 *
 * When either runs dry the check still answers, and says exactly what it did
 * not cover; it never waits on, or retries against, a budget it has spent.
 */
export const OSV_BREAKER = 'osv';
const batchBucket = config.osvBatchBurst > 0 ? new TokenBucket(config.osvBatchBurst, config.osvBatchRefillPerSec) : null;
const detailBucket = config.osvDetailBurst > 0 ? new TokenBucket(config.osvDetailBurst, config.osvDetailRefillPerSec) : null;

/** A refusal from OSV (as opposed to a missing advisory): back off, do not repeat. */
const isRefusal = (error) => error?.status === 429 || error?.status === 403;

/** Resolve coordinates to OSV advisory ids, in batches. */
async function queryBatch(coordinates) {
  const ids = new Array(coordinates.length).fill(null);

  for (let i = 0; i < coordinates.length; i += BATCH_SIZE) {
    const slice = coordinates.slice(i, i + BATCH_SIZE);
    const body = {
      queries: slice.map(({ name, ecosystem, version }) => ({
        package: { name, ecosystem },
        version,
      })),
    };

    if (batchBucket && !batchBucket.tryTake()) {
      const busy = new Error('cvefeed has used its share of OSV.dev queries for the moment; try again in a minute.');
      busy.budget = true;
      throw busy;
    }
    const response = await fetchJson(OSV_BATCH, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      // The batch endpoint is the expensive one to repeat, and a sweep that
      // half-answers is worse than one that reports a failed source.
      retries: 2,
    });

    // Results are positional, and a package with nothing against it comes
    // back as an empty object rather than an empty list.
    const results = Array.isArray(response?.results) ? response.results : [];
    for (let j = 0; j < slice.length; j += 1) {
      ids[i + j] = (results[j]?.vulns ?? []).map((v) => v.id).filter(Boolean);
    }
  }

  return ids;
}

/**
 * Keep only the fields the sweep reports.
 *
 * The raw records are several kilobytes each, mostly references and version
 * ranges for packages other than the one asked about. Extracting here is what
 * keeps both the cache and the response small.
 */
function extractVuln(raw) {
  const aliases = (raw?.aliases ?? []).filter((a) => typeof a === 'string');
  const vectors = (raw?.severity ?? [])
    .map((s) => s?.score)
    .filter((s) => typeof s === 'string' && s.startsWith('CVSS:'));

  // Affected ranges, per package, so the fix version reported is the one for
  // the caller's own package rather than some sibling in the same advisory.
  const affected = [];
  for (const entry of raw?.affected ?? []) {
    const name = entry?.package?.name;
    const ecosystem = entry?.package?.ecosystem;
    if (!name) continue;

    // Only ranges over the ecosystem's own versions. A GIT range's events are
    // commit hashes - reading them as versions is how Flask was told to
    // "upgrade to 70f906c51ce4...". The order of events is kept: which fix
    // applies depends on which introduced/fixed pair the installed version
    // sits between.
    const ranges = [];
    const fixed = [];
    for (const range of entry.ranges ?? []) {
      if (range?.type !== 'ECOSYSTEM' && range?.type !== 'SEMVER') continue;
      const events = (range.events ?? [])
        .map((e) => {
          if (e?.introduced !== undefined) return { introduced: String(e.introduced) };
          if (e?.fixed !== undefined) return { fixed: String(e.fixed) };
          if (e?.last_affected !== undefined) return { last_affected: String(e.last_affected) };
          return null;
        })
        .filter(Boolean);
      if (!events.length) continue;
      ranges.push({ type: range.type, events });
      for (const e of events) if (e.fixed) fixed.push(e.fixed);
    }
    if (ranges.length) affected.push({ name, ecosystem, fixed: [...new Set(fixed)], ranges });
  }

  return {
    id: raw.id,
    shape: EXTRACT_SHAPE,
    aliases,
    summary: typeof raw?.summary === 'string' ? raw.summary.slice(0, 300) : undefined,
    // GitHub-sourced records carry a qualitative rating; others may not.
    rating: raw?.database_specific?.severity ?? undefined,
    vector: vectors[0],
    cwes: raw?.database_specific?.cwe_ids ?? undefined,
    published: raw?.published ?? undefined,
    withdrawn: raw?.withdrawn ?? undefined,
    affected,
  };
}

/** Fetch advisory details, bounded in both concurrency and total count. */
async function fetchVulnDetails(ids, { concurrency = 6 } = {}) {
  const out = new Map();
  const failed = [];
  const queue = [...ids];
  // Set on the first refusal or when the budget runs out: the rest of the
  // queue is left alone rather than spent against an upstream saying no.
  let halted = null;

  const worker = async () => {
    for (;;) {
      if (halted) return;
      const id = queue.shift();
      if (!id) return;
      if (detailBucket && !detailBucket.tryTake()) {
        halted = 'budget';
        queue.unshift(id);
        return;
      }
      try {
        // Also memoised in-process for the life of a request burst, which
        // matters when several callers sweep overlapping lockfiles at once.
        const entry = await cached(
          `ev_osv_vuln2_${id}`,
          async () => extractVuln(await fetchJson(`${OSV_VULN}${encodeURIComponent(id)}`, { retries: 1 })),
          { ttlMs: 6 * 3_600_000, evictable: true },
        );
        if (entry.value?.id) out.set(id, entry.value);
      } catch (error) {
        failed.push({ id, error: error.message });
        if (isRefusal(error)) {
          halted = 'refused';
          recordCall(OSV_BREAKER, false);
        }
      }
    }
  };

  await Promise.all(Array.from({ length: Math.min(concurrency, queue.length) }, worker));
  return { details: out, failed, skipped: queue.length, halted };
}

/* ---------- assembly ---------- */

const maturityRank = (maturity) => {
  const index = MATURITY.indexOf(maturity);
  return index === -1 ? MATURITY.length : index;
};

/**
 * Pick the identifier to lead with.
 *
 * A CVE if the advisory has one, because that is what the rest of this service
 * - and the caller's other tooling - is keyed on. Otherwise the OSV id, which
 * is what RUSTSEC-only and unassigned advisories have.
 */
function canonicalId(vuln) {
  const cve = (vuln.aliases ?? []).find((a) => CVE_ID.test(a));
  if (cve) return cve.toUpperCase();
  return CVE_ID.test(vuln.id) ? vuln.id.toUpperCase() : vuln.id;
}

/** The advisory's entries for this exact package (name and ecosystem). */
function entriesFor(vuln, pkg) {
  const lower = pkg.name.toLowerCase();
  return (vuln.affected ?? []).filter(
    (a) => a.name?.toLowerCase() === lower && (!a.ecosystem || a.ecosystem === pkg.ecosystem),
  );
}

/** Every version range this advisory states for the package. */
function rangesFor(vuln, pkg) {
  return entriesFor(vuln, pkg).flatMap((a) => a.ranges ?? []);
}

/** Every fixed version this advisory names for the package, ascending where readable. */
function fixVersionsFor(vuln, pkg) {
  const all = [...new Set(entriesFor(vuln, pkg).flatMap((a) => a.fixed ?? []))];
  return all.sort((a, b) => compareVersions(pkg.ecosystem, a, b) ?? 0);
}

/**
 * One package's vulnerabilities, deduplicated and enriched.
 *
 * Deduplication matters more than it looks: the same flaw is routinely
 * published as a GHSA and a RUSTSEC entry that alias each other, and reporting
 * it twice makes a sweep read as worse than it is.
 */
function describe(pkg, osvIds, details, records, signals) {
  const byCanonical = new Map();

  for (const osvId of osvIds) {
    const vuln = details.get(osvId);
    if (!vuln || vuln.withdrawn) continue;

    const id = canonicalId(vuln);
    const existing = byCanonical.get(id);
    // Prefer the record that actually names this package, so the fix version
    // and summary come from the advisory that knows about it.
    if (existing && fixVersionsFor(existing, pkg).length >= fixVersionsFor(vuln, pkg).length) continue;
    byCanonical.set(id, vuln);
  }

  const out = [];
  for (const [id, vuln] of byCanonical) {
    const record = records.get(id);
    const exploitation = signals.get(id);
    const fixed = fixVersionsFor(vuln, pkg);
    const ranges = rangesFor(vuln, pkg);
    const chosen = fixFor(pkg.ecosystem, pkg.version, ranges);

    const severity = record?.severity ?? normalizeSeverity(vuln.rating, null);

    out.push({
      id,
      ...(vuln.id !== id ? { osvId: vuln.id } : {}),
      summary: record?.title ?? vuln.summary,
      severity,
      severityFrom: record?.severity ? 'this feed' : vuln.rating ? 'OSV' : 'unrated',
      cvss: record?.score ?? undefined,
      cvssVector: record?.vector ?? vuln.vector ?? undefined,
      epssPercent: record?.epss ?? undefined,
      // The fix for the branch the installed version is on - for next@14.1.0
      // that is 14.2.25, where the advisory's first-listed fix is 12.3.5.
      fixedBy: chosen.fix ?? undefined,
      ...(chosen.fix && !chosen.sameBranch ? { fixedByOtherBranch: true } : {}),
      fixedIn: fixed.length ? fixed : undefined,
      // No fix version in the advisory is itself the answer to "what do I
      // upgrade to", so it is said rather than left blank.
      noFixedVersion: fixed.length ? undefined : true,
      ranges: ranges.length ? ranges : undefined,
      knownExploited: Boolean(record?.exploited || exploitation?.observed),
      exploitation: exploitation
        ? {
            maturity: exploitation.maturity,
            evidence: exploitation.evidence,
            scannedForAtScale: exploitation.scannable || undefined,
            links: exploitation.links?.map((l) => ({ source: l.source, kind: l.kind, url: l.url, name: l.label })),
          }
        : undefined,
      cwes: record?.cwes?.length ? record.cwes : vuln.cwes,
      aiStack: record?.stack ? { categories: record.stack.categories, projects: record.stack.subjects } : undefined,
      inThisFeed: Boolean(record),
      published: record?.published ?? vuln.published,
      advisory: `https://osv.dev/vulnerability/${vuln.id}`,
    });
  }

  // Worst first, by the axis that actually orders remediation work: how
  // reachable an exploit is, then severity, then score.
  out.sort(
    (a, b) =>
      maturityRank(a.exploitation?.maturity) - maturityRank(b.exploitation?.maturity) ||
      severityRank(b.severity) - severityRank(a.severity) ||
      (b.cvss ?? 0) - (a.cvss ?? 0),
  );

  return out.map((v) => JSON.parse(JSON.stringify(v)));
}

/* ---------- the sweep ---------- */

/**
 * Check a list of package coordinates.
 *
 * Always resolves. If OSV is unreachable the result says so explicitly rather
 * than coming back empty, because an empty sweep reads as "you are fine" and
 * that is the one thing it must never say when it does not know.
 */
const text = (v, n) => (typeof v === 'string' ? v.slice(0, n) : '');
/** A { name, version } another package is related through, or null if it is not one. */
const relative = (r) => {
  const name = text(r?.name, 214);
  const version = text(r?.version, 100);
  if (!name || !version) return null;
  const range = text(r?.range, 100).trim();
  return { name, version, ...(range ? { range } : {}) };
};

/**
 * @param tool the tool that manages the lockfile the packages came from
 *   (npm, yarn-berry, pnpm, poetry, ...), which decides each fix's command.
 *   Packages of another ecosystem get that ecosystem's usual tool.
 */
export async function sweepDependencies({ packages, onlyExploitable = false, includeClean = false, tool = null } = {}) {
  const coordinates = (packages ?? [])
    .map((p) => ({
      name: String(p?.name ?? '').trim(),
      ecosystem: String(p?.ecosystem ?? '').trim(),
      version: String(p?.version ?? '').trim().replace(/^v/, ''),
      approximate: p?.approximate === true,
      // Whether the project lists it itself, and what pulls it in if not:
      // carried to the result so a fix queue can say "direct" or "via X".
      ...(typeof p?.direct === 'boolean' ? { direct: p.direct } : {}),
      ...(p?.direct === false && typeof p?.parent?.name === 'string' ? { via: p.parent.name.slice(0, 214) } : {}),
      // What a fix for a transitive package needs: every parent with the
      // range it asks for, the direct dependencies above it, and the chain.
      ...(p?.direct === false && Array.isArray(p.parents) ? { parents: p.parents.slice(0, 5).map(relative).filter(Boolean) } : {}),
      ...(p?.direct === false && Array.isArray(p.roots) ? { roots: p.roots.slice(0, 3).map(relative).filter(Boolean).map(({ name, version }) => ({ name, version })) } : {}),
      ...(p?.direct === false && Array.isArray(p.chain) ? { chain: p.chain.slice(0, 6).map((n) => text(n, 214)).filter(Boolean) } : {}),
      ...(p?.dev === true ? { dev: true } : {}),
    }))
    .filter((p) => p.name && p.ecosystem && p.version)
    .slice(0, config.depsMaxPackages);

  if (!coordinates.length) {
    return { error: 'No usable package coordinates. Each needs a name, an ecosystem and a concrete version.' };
  }

  /* 1. coordinates -> advisory ids, from the database where we have them */

  const keys = coordinates.map(coordinateKey);
  let cachedQueries = null;
  try {
    cachedQueries = await getCachedQueries(keys);
  } catch {
    /* the cache is an optimisation; a sweep still works without it */
  }

  const pending = [];
  const idsByKey = new Map();
  for (let i = 0; i < coordinates.length; i += 1) {
    const hit = cachedQueries?.get(keys[i]);
    if (hit) idsByKey.set(keys[i], hit);
    else pending.push(i);
  }

  let osvOk = true;
  let osvError;
  let queriedUpstream = 0;

  if (pending.length && !mayCall(OSV_BREAKER)) {
    osvOk = false;
    osvError = `OSV.dev refused recent requests, so cvefeed is leaving it alone for ${Math.max(1, Math.ceil(cooldownRemaining(OSV_BREAKER) / 60))} min.`;
  } else if (pending.length) {
    try {
      const answers = await queryBatch(pending.map((i) => coordinates[i]));
      recordCall(OSV_BREAKER, true);
      queriedUpstream = pending.length;
      const toStore = [];
      for (let p = 0; p < pending.length; p += 1) {
        const key = keys[pending[p]];
        idsByKey.set(key, answers[p] ?? []);
        toStore.push([key, answers[p] ?? []]);
      }
      putQueries(toStore).catch(() => {});
    } catch (error) {
      osvOk = false;
      osvError = error.message;
      // Our own budget running out says nothing about OSV's health.
      if (!error.budget) recordCall(OSV_BREAKER, false);
    }
  }

  // Nothing to report and nothing answered: say so, do not imply safety.
  if (!osvOk && !idsByKey.size) {
    return {
      // A 4xx is OSV refusing the query, not OSV being down; saying "could not
      // be reached" sent callers to retry something that would never work.
      error: /^(cvefeed|OSV\.dev refused)/.test(String(osvError))
        ? `Nothing could be checked: ${osvError}`
        : /\b4\d\d\b/.test(String(osvError))
          ? `OSV.dev rejected the query, so nothing could be checked: ${osvError}`
          : `OSV.dev could not be reached, so nothing could be checked: ${osvError}`,
      checked: 0,
      osv: { ok: false, error: osvError },
    };
  }

  /* 2. advisory ids -> advisory details */

  const allIds = [...new Set([...idsByKey.values()].flat())];
  const capped = allIds.slice(0, config.depsMaxAdvisories);

  let details = new Map();
  let detailFailures = [];
  let detailsSkipped = 0;
  let detailsHalted = null;
  if (capped.length) {
    let stored = null;
    try {
      stored = await getCachedVulns(capped);
    } catch {
      /* as above */
    }
    if (stored) {
      for (const [id, value] of stored) if (value?.shape !== EXTRACT_SHAPE) stored.delete(id);
      details = stored;
    }

    const missing = capped.filter((id) => !details.has(id));
    if (missing.length) {
      const fetched = mayCall(OSV_BREAKER)
        ? await fetchVulnDetails(missing)
        : { details: new Map(), failed: [], skipped: missing.length, halted: 'refused' };
      detailFailures = fetched.failed;
      detailsSkipped = fetched.skipped;
      detailsHalted = fetched.halted;
      for (const [id, value] of fetched.details) details.set(id, value);
      putVulns([...fetched.details.values()]).catch(() => {});
    }
  }

  /* 3. advisories -> our own severity, score and exploit intelligence */

  const canonicalIds = [...new Set([...details.values()].map(canonicalId))];
  const cveIds = canonicalIds.filter((id) => CVE_ID.test(id));

  let records = new Map();
  try {
    records = (await findRecordsByIds(cveIds)) ?? new Map();
  } catch {
    /* the corpus enriches the answer; OSV alone still answers it */
  }

  // attachSignals is the one path every record in this service goes through
  // for exploit data, so a sweep and the dashboard agree about the same CVE.
  const carriers = cveIds.map((id) => ({ cveId: id, exploited: Boolean(records.get(id)?.exploited) }));
  await attachSignals(carriers);
  const signals = new Map(carriers.filter((c) => c.exploitation).map((c) => [c.cveId, c.exploitation]));

  /* 4. assemble */

  const vulnerable = [];
  const clean = [];
  const notExploitable = [];

  for (let i = 0; i < coordinates.length; i += 1) {
    const pkg = coordinates[i];
    const osvIds = idsByKey.get(keys[i]);

    // A coordinate we never got an answer for is unknown, not clean.
    if (!osvIds) continue;
    if (!osvIds.length) {
      clean.push(`${pkg.name}@${pkg.version}`);
      continue;
    }

    const all = describe(pkg, osvIds, details, records, signals);
    // The upgrade has to clear every advisory, including the ones a caller
    // asked not to be shown, or "upgrade to X" would leave known holes open.
    const plan = planUpgrade(
      pkg.ecosystem,
      pkg.version,
      all.map((v) => ({ id: v.id, ranges: v.ranges ?? [] })),
    );
    const found = (onlyExploitable ? all.filter((v) => v.exploitation) : all).map(({ ranges, ...v }) => v);
    if (!found.length) {
      // Vulnerable, just not exploitably so: that is not "clean", and must
      // never be reported as if it were.
      (all.length ? notExploitable : clean).push(`${pkg.name}@${pkg.version}`);
      continue;
    }

    const pkgTool = toolFor(pkg.ecosystem, tool);
    const route = routeFor(pkg, plan, pkgTool);
    const fix = fixOf({ ...pkg, upgradeTo: plan.upgradeTo }, route, pkgTool);

    vulnerable.push({
      package: pkg.name,
      ecosystem: pkg.ecosystem,
      version: pkg.version,
      ...(pkg.approximate
        ? { versionApproximate: true, versionNote: 'Coerced from a range specifier; give the installed version for an exact answer.' }
        : {}),
      ...(typeof pkg.direct === 'boolean' ? { direct: pkg.direct } : {}),
      ...(pkg.via ? { via: pkg.via } : {}),
      ...(pkg.chain?.length ? { chain: pkg.chain } : {}),
      ...(pkg.roots?.length ? { roots: pkg.roots } : {}),
      ...(pkg.parents?.length ? { parents: pkg.parents } : {}),
      ...(pkg.dev ? { dev: true } : {}),
      // What to change, and the command for it in this project's own tool.
      route: route.route,
      ...(route.blockedBy ? { blockedBy: route.blockedBy } : {}),
      ...(route.inferred ? { routeInferred: true } : {}),
      ...(pkgTool ? { tool: pkgTool } : {}),
      ...(fix ? { fix } : {}),
      upgradeTo: plan.upgradeTo,
      ...(plan.majorBump ? { majorBump: true } : {}),
      ...(plan.unfixed.length ? { unfixed: plan.unfixed } : {}),
      ...(plan.note ? { upgradeNote: plan.note } : {}),
      worstMaturity: found[0].exploitation?.maturity,
      vulnerabilities: found,
    });
  }

  vulnerable.sort(
    (a, b) =>
      maturityRank(a.worstMaturity) - maturityRank(b.worstMaturity) ||
      severityRank(b.vulnerabilities[0].severity) - severityRank(a.vulnerabilities[0].severity) ||
      (b.vulnerabilities[0].cvss ?? 0) - (a.vulnerabilities[0].cvss ?? 0),
  );

  const exploitable = vulnerable.filter((p) => p.worstMaturity);

  /* 5. the worklist, which is the point of the whole thing */

  // One row per vulnerable package, exploitable or not: what to move to, and
  // what that buys. Only exploitable packages used to get any advice at all.
  const upgrades = vulnerable.map((p) => ({
    package: `${p.package}@${p.version}`,
    ecosystem: p.ecosystem,
    upgradeTo: p.upgradeTo,
    route: p.route,
    ...(p.fix?.command ? { command: p.fix.command } : {}),
    ...(p.majorBump ? { majorBump: true } : {}),
    fixes: p.vulnerabilities.length - (p.unfixed?.length ?? 0),
    ...(p.unfixed?.length ? { unfixed: p.unfixed.length } : {}),
    worstExploit: p.worstMaturity ?? 'none known',
    ids: p.vulnerabilities.map((v) => v.id),
  }));

  // What to change, one entry per change: refreshes batched per tool,
  // packages a parent pins grouped under what pulls them in.
  const actions = buildActions(vulnerable);

  const patchFirst = exploitable.slice(0, 10).map((p) => {
    const worst = p.vulnerabilities[0];
    return {
      package: `${p.package}@${p.version}`,
      upgradeTo: p.upgradeTo,
      route: p.route,
      ...(p.majorBump ? { majorBump: true } : {}),
      because: worst.knownExploited
        ? `${worst.id} is being exploited in the wild (CISA KEV).`
        : `${worst.id} \u2014 exploit signals: ${worst.exploitation.evidence.join(', ')}.`,
    };
  });

  const unknown = coordinates.length - vulnerable.length - clean.length - notExploitable.length;

  return {
    checked: coordinates.length,
    ecosystems: [...new Set(coordinates.map((c) => c.ecosystem))],
    vulnerablePackages: vulnerable.length,
    advisories: vulnerable.reduce((n, p) => n + p.vulnerabilities.length, 0),
    withKnownExploit: exploitable.length,
    cleanPackages: clean.length,
    ...(notExploitable.length ? { notExploitable } : {}),
    ...(unknown > 0 ? { unknownPackages: unknown } : {}),
    // The whole reason to use this instead of `npm audit`: an ordered list of
    // what to do, ordered by what someone could actually run against you.
    ...(patchFirst.length ? { patchFirst } : {}),
    ...(upgrades.length ? { upgrades } : {}),
    ...(actions.length ? { actions } : {}),
    packages: vulnerable,
    ...(includeClean && clean.length ? { clean } : {}),
    osv: {
      ok: osvOk,
      ...(osvError ? { error: osvError } : {}),
      coordinatesFromCache: coordinates.length - queriedUpstream,
      coordinatesQueriedUpstream: queriedUpstream,
      ...(allIds.length - capped.length + detailsSkipped > 0
        ? {
            advisoriesNotDetailed: allIds.length - capped.length + detailsSkipped,
            note:
              detailsHalted === 'budget'
                ? 'cvefeed has used its share of OSV.dev lookups for the moment; check again in a few minutes for the rest.'
                : detailsHalted === 'refused'
                  ? 'OSV.dev is refusing lookups right now; check again later for the rest.'
                  : `Capped at ${config.depsMaxAdvisories} advisory lookups; split the manifest to cover the rest.`,
          }
        : {}),
      ...(detailFailures.length ? { advisoryLookupFailures: detailFailures.length } : {}),
    },
    caveats: [
      'Version matching comes from OSV.dev, which is what the ecosystems themselves publish into.',
      'An empty result means no advisory is known for that exact version, not that the package is safe.',
      'Exploit maturity says whether exploit code exists publicly, not whether you are reachable.',
    ],
  };
}

export default { sweepDependencies };
