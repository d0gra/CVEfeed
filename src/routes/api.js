import { Router, json } from 'express';
import config from '../config.js';
import { getFeed, refreshFeed } from '../aggregate.js';
import { feedMeta, findRecord, queryFeed, summarize } from '../query.js';
import { isBot } from '../lib/bots.js';
import { enabledSources } from '../sources/index.js';
import { stackFacets } from '../stack.js';
import { EXPLOIT_SOURCE_META, getExploitIndex } from '../exploits.js';
import { validatePocSubmission } from '../lib/validatePoc.js';
import { verifyCaptcha } from '../lib/captcha.js';
import {
  approvedPocsForCve,
  recentSubmissionCount,
  submitPoc,
} from '../store/pocStore.js';
import { isCveId } from '../lookup.js';
import { sweepDependencies } from '../deps.js';
import { readCoordinates } from '../lib/coordinates.js';
import { suggestFor } from '../lib/suggest.js';
import { MANIFEST_TYPE_IDS, describeManifest, parseManifest } from '../lib/manifests.js';
import { createLimiter } from '../lib/ratelimit.js';
import { authenticateDeps, depsAuthRequired } from '../lib/depsAuth.js';
import { inventoryPackages, scanCi, scanLabel, scanRecord, scanSource } from '../lib/scanHistory.js';
import { consumeQuota, listDecisions, recordScan } from '../lib/supabaseAdmin.js';
import { applyToCheck, decisionIndex } from '../lib/decisions.js';
import { keepsInventory } from '../lib/inventorySetting.js';

const router = Router();

/** Shape an approved PoC for public display: never leak private fields. */
const publicPoc = (p) => ({
  id: p._id,
  title: p.title,
  code: p.code,
  writeup: p.writeup,
  affected: p.affected,
  author: p.author,
  license: p.license,
  references: p.references,
  submittedAt: p.submittedAt,
});

/**
 * The largest page an outside caller may ask for.
 *
 * The store allows 500, which the server-rendered pages rely on. From outside
 * it was a resource hazard: one request for 500 whole records is ~700KB pulled
 * off a throttled free-tier cluster, and measured at 3.5 seconds of a worker
 * held for it. The rate limit allows 120 a minute per address, so a single
 * script paging through at the maximum could keep several workers busy on its
 * own. 100 still pages the whole corpus in a handful of calls.
 */
const API_MAX_LIMIT = 100;

router.get('/feed', async (req, res, next) => {
  try {
    const limit = Math.min(Math.max(Number.parseInt(req.query.limit ?? '', 10) || 50, 1), API_MAX_LIMIT);
    // `fields` is how internal pages ask for a trimmed record; from outside it
    // is ignored, so the API's shape is not something a query string can change.
    // The dashboard browses the current window; a caller may ask for the whole
    // corpus with scope=all. `scope` is the only switch accepted from outside.
    const { fields, scope, ...query } = req.query;
    res.json(await queryFeed({ ...query, limit, scope: scope === 'all' ? 'all' : 'window' }));
  } catch (error) {
    next(error);
  }
});

/**
 * Typeahead for the search box.
 *
 * Never errors: an empty list is a correct answer for "nothing matches", and
 * a search box that shows an error while you type is worse than one that
 * shows nothing. Cacheable for a minute - the vocabulary behind it only
 * rebuilds every few hours anyway.
 */
router.get('/suggest', async (req, res) => {
  const limit = Math.min(Math.max(Number.parseInt(req.query.limit ?? '', 10) || 8, 1), 20);
  try {
    const suggestions = await suggestFor(req.query.q, { limit });
    res.set('Cache-Control', 'public, max-age=60').json({ q: String(req.query.q ?? ''), suggestions });
  } catch {
    res.json({ q: String(req.query.q ?? ''), suggestions: [] });
  }
});

router.get('/stats', async (_req, res, next) => {
  try {
    // Routed through queryFeed so it shares the one memory-fallback path: a
    // dead store degrades here exactly as it does for /api/feed.
    const feed = await queryFeed({ limit: 1 });
    res.json({ meta: feed.meta, stats: feed.stats, sources: feed.sources });
  } catch (error) {
    next(error);
  }
});

/** The AI-stack facet definitions, so the dashboard renders from one source. */
router.get('/stack', (_req, res) => {
  res.json({ categories: stackFacets() });
});

/** What each exploit signal means, and whether its source is answering. */
router.get('/exploit-sources', async (_req, res, next) => {
  try {
    const index = await getExploitIndex();
    res.json({
      signals: Object.values(EXPLOIT_SOURCE_META),
      health: index.value.health ?? [],
      builtAt: index.value.builtAt,
      ageSeconds: Math.round((index.ageMs ?? 0) / 1000),
    });
  } catch (error) {
    next(error);
  }
});

router.get('/sources', (_req, res) => {
  res.json({
    sources: enabledSources().map((s) => s.meta),
    configured: config.sources,
  });
});

router.get('/cve/:id', async (req, res, next) => {
  try {
    // Same rule as the page: a crawler is served from the store, never from
    // an upstream lookup.
    const found = await findRecord(req.params.id, { allowUpstream: !isBot(req.get('user-agent')) });
    if (!found.item) return res.status(404).json({ error: found.reason });
    res.json({ meta: found.meta, item: found.item, pocRepos: found.pocRepos ?? [] });
  } catch (error) {
    next(error);
  }
});

/** Public: approved community PoCs for a CVE. */
router.get('/cve/:id/pocs', async (req, res, next) => {
  try {
    if (!isCveId(req.params.id)) return res.status(400).json({ error: 'A CVE ID is required.' });
    const pocs = await approvedPocsForCve(req.params.id);
    res.json({ cveId: req.params.id.toUpperCase(), count: pocs.length, pocs: pocs.map(publicPoc) });
  } catch (error) {
    next(error);
  }
});

/**
 * Submit a community PoC. Anonymous, text only, CAPTCHA-gated, rate-limited,
 * and held for review - it is never shown publicly until a moderator approves.
 */
router.post('/cve/:id/pocs', async (req, res, next) => {
  try {
    const body = { ...req.body, cveId: req.body?.cveId || req.params.id };

    // The CAPTCHA is checked first, so a bot cannot even reach validation.
    if (!(await verifyCaptcha(body, req.ip))) {
      return res.status(400).json({ error: 'CAPTCHA check failed. Please try again.' });
    }

    const result = validatePocSubmission(body, config.pocMaxChars);
    if (!result.ok) return res.status(422).json({ error: 'Validation failed.', details: result.errors });

    // Per-submitter hourly cap, on top of the per-IP request limiter.
    if (config.pocSubmitMax > 0 && (await recentSubmissionCount(req.ip)) >= config.pocSubmitMax) {
      return res.status(429).json({ error: `You have reached the hourly submission limit (${config.pocSubmitMax}).` });
    }

    const stored = await submitPoc(result.value, { ip: req.ip });
    if (!stored.ok) return res.status(409).json({ error: stored.reason });

    res.status(201).json({
      submitted: true,
      status: stored.status,
      message:
        stored.status === 'approved'
          ? 'Submitted and published. Thank you.'
          : 'Submitted for review. It will appear once a moderator approves it. Thank you.',
    });
  } catch (error) {
    next(error);
  }
});

/* Moderation (pending queue, approve, reject) lives in the admin area at
   ADMIN_PATH - see routes/admin.js. */

/**
 * A dependency sweep over HTTP, for callers that are not speaking MCP - CI, a
 * script, curl.
 *
 * Two things are different about this route. It takes a body far larger than
 * anything else here, because a real package-lock.json is hundreds of
 * kilobytes, so it gets its own JSON parser rather than raising the global
 * cap. And it is the only request that can fan out to hundreds of upstream
 * lookups, so it gets its own, much smaller, rate budget.
 */
const depsLimiter = createLimiter({ windowMs: 3_600_000, max: config.depsRateMax });
const depsBody = json({ limit: config.depsMaxManifestBytes });

/**
 * Who is asking, before the body is read: an unauthenticated caller should not
 * get to make this server parse a megabyte. The principal rides on req for the
 * handler to meter and to file the result under.
 */
async function depsCaller(req, res, next) {
  if (!depsAuthRequired()) return next();
  try {
    const verdict = await authenticateDeps(req);
    if (!verdict.ok) {
      if (verdict.status === 401) res.set('WWW-Authenticate', `Bearer realm="cvefeed", error="${verdict.code === 'key_required' ? 'invalid_request' : 'invalid_token'}"`);
      return res.status(verdict.status).json({ error: verdict.error, code: verdict.code });
    }
    req.depsPrincipal = verdict.principal;
    return next();
  } catch (error) {
    return next(error);
  }
}

/**
 * Spend one unit of the caller's dependency budget - the same counter the MCP
 * gateway charges, so the website, the CLI and an agent share one allowance.
 * A counter that cannot be reached lets the check through, as the gateway does:
 * the caller has already proved who they are.
 */
async function chargeDeps(req, res) {
  const principal = req.depsPrincipal;
  if (!principal) return true;
  let verdict = null;
  try {
    verdict = await consumeQuota(`${principal.id}:deps`, principal.depsLimit);
  } catch (error) {
    console.error(`[cvefeed] deps quota check failed: ${error.message}`);
    return true;
  }
  if (!verdict) return true;
  res.set('X-RateLimit-Limit', String(principal.depsLimit));
  res.set('X-RateLimit-Remaining', String(Math.max(verdict.remaining ?? 0, 0)));
  if (verdict.allowed) return true;
  const retryAfter = Math.max(1, Math.round((Date.parse(verdict.reset_at) - Date.now()) / 1000));
  res.set('Retry-After', String(retryAfter));
  res.status(429).json({
    error: `Your dependency-check budget of ${principal.depsLimit} an hour is spent. It resets in ${Math.ceil(retryAfter / 60)} min.`,
    code: 'deps_budget_spent',
    retryAfter,
  });
  return false;
}

/**
 * File a finished check under its owner. Never fails the check: history is a
 * convenience on top of an answer the caller already has.
 */
async function saveScan(req, body, sweep, manifest, coordinates = []) {
  const principal = req.depsPrincipal;
  if (!principal?.owner) return null;
  try {
    const onlyExploitable = body.onlyExploitable === true || req.query.onlyExploitable === '1';
    // Only a key-holding client runs in CI; a browser session never does.
    const ci = principal.kind === 'user' ? null : scanCi(body);
    const { row } = scanRecord(sweep, { manifest, onlyExploitable, ci });
    const packages = (await keepsInventory(principal.owner)) ? inventoryPackages(coordinates) : null;
    return await recordScan({
      ...row,
      ...(packages?.length ? { packages } : {}),
      owner: principal.owner,
      keyId: principal.keyId,
      source: scanSource(req, principal),
      label: scanLabel(body, manifest),
      keep: config.scanHistoryKeep,
    });
  } catch (error) {
    console.error(`[cvefeed] scan not saved to history: ${error.message}`);
    return null;
  }
}

/** A check's answer with its owner's decisions applied; unchanged without an owner. */
async function withDecisions(req, answer, project) {
  const owner = req.depsPrincipal?.owner;
  if (!owner || !answer.packages?.length) return answer;
  try {
    const rows = await listDecisions(owner);
    if (!rows.length) return { ...answer, decisions: { open: countFindings(answer), closed: 0 } };
    return applyToCheck(answer, decisionIndex(rows), project);
  } catch (error) {
    // Unreadable decisions leave every finding open: never quieter than the truth.
    console.error(`[cvefeed] decisions not applied: ${error.message}`);
    return answer;
  }
}
const countFindings = (answer) => (answer.packages ?? []).reduce((n, p) => n + (p.vulnerabilities?.length ?? 0), 0);

router.post('/dependencies/check', depsLimiter, depsCaller, depsBody, async (req, res, next) => {
  try {
    const body = req.body ?? {};
    // Checked one by one: a bad item is reported back, never allowed to fail
    // the rest or be quietly guessed at.
    const { accepted, rejected } = readCoordinates(body.packages);
    let packages = accepted;
    let manifest;
    let tool = null;

    const text = typeof body.manifest === 'string' ? body.manifest : '';
    if (text.trim()) {
      const parsed = parseManifest(text, { type: body.manifestType, max: config.depsMaxPackages });
      if (parsed.error && !packages.length) {
        return res.status(400).json({ error: parsed.error, manifestTypes: MANIFEST_TYPE_IDS });
      }
      packages = [...packages, ...parsed.packages];
      manifest = describeManifest(parsed, { max: config.depsMaxPackages });
      tool = parsed.tool ?? null;
    }

    if (!packages.length) {
      return res.status(400).json({
        error: rejected.length
          ? 'None of the packages could be checked; see rejected for why.'
          : 'Pass packages as purls ("pkg:npm/lodash@4.17.15"), as "npm:lodash@4.17.15", or as { name, ecosystem, version }; or manifest as the text of a lockfile.',
        ...(rejected.length ? { rejected } : {}),
        manifestTypes: MANIFEST_TYPE_IDS,
      });
    }

    // Charged only once there is something to check: a malformed request
    // costs nothing from the allowance.
    if (!(await chargeDeps(req, res))) return;

    const sweep = await sweepDependencies({
      packages,
      onlyExploitable: body.onlyExploitable === true || req.query.onlyExploitable === '1',
      includeClean: body.includeClean === true || req.query.includeClean === '1',
      tool,
    });

    // A sweep that could not reach OSV is a failed check, not an empty one.
    if (sweep.error && !sweep.packages) return res.status(502).json(sweep);

    const answer = { ...(manifest ? { manifest } : {}), ...(rejected.length ? { rejected } : {}), ...sweep };
    const scanId = await saveScan(req, body, answer, manifest, packages);
    // The owner's triage decisions, on the answer only (history keeps what
    // the check found): each finding says how it was decided, and
    // `decisions.open` is what a CI gate should count.
    const decided = await withDecisions(req, answer, scanLabel(body, manifest));
    res.json({ ...decided, ...(scanId ? { scanId } : {}) });
  } catch (error) {
    next(error);
  }
});

/**
 * The homepage's "paste a lockfile" box: one check without an account.
 *
 * Kept apart from /dependencies/check so the signed-in path keeps its key and
 * history: this one takes a lockfile only, checks at most depsTryMaxPackages,
 * allows a few a hour per address, saves nothing, and still spends from the
 * service-wide OSV.dev budget that guards every sweep.
 */
const tryLimiter = createLimiter({ windowMs: 3_600_000, max: config.depsTryRateMax, name: 'deps-try' });
const tryBody = json({ limit: 512 * 1024 });

router.post('/dependencies/try', tryLimiter, tryBody, async (req, res, next) => {
  if (!config.depsTryRateMax) return res.status(404).json({ error: 'Not available on this host.' });
  if (isBot(req.get('user-agent'))) return res.status(403).json({ error: 'Sign in to check dependencies from a script.' });
  try {
    const text = typeof req.body?.manifest === 'string' ? req.body.manifest : '';
    if (!text.trim()) return res.status(400).json({ error: 'Paste the text of a lockfile.', manifestTypes: MANIFEST_TYPE_IDS });
    const parsed = parseManifest(text, { type: req.body.manifestType, max: config.depsTryMaxPackages });
    if (parsed.error) return res.status(400).json({ error: parsed.error, manifestTypes: MANIFEST_TYPE_IDS });
    if (!parsed.packages.length) return res.status(400).json({ error: 'No packages with versions were found in that file.', manifestTypes: MANIFEST_TYPE_IDS });

    const sweep = await sweepDependencies({ packages: parsed.packages, onlyExploitable: false, includeClean: false, tool: parsed.tool });
    if (sweep.error && !sweep.packages) return res.status(502).json(sweep);
    res.json({ manifest: describeManifest(parsed, { max: config.depsTryMaxPackages }), ...sweep, trial: true });
  } catch (error) {
    next(error);
  }
});

router.post('/refresh', async (req, res, next) => {
  if (!config.refreshToken) {
    return res.status(404).json({ error: 'Refresh endpoint disabled. Set REFRESH_TOKEN to enable.' });
  }

  const supplied = req.get('x-refresh-token') ?? req.query.token;
  if (supplied !== config.refreshToken) {
    return res.status(401).json({ error: 'Invalid refresh token.' });
  }

  try {
    // A deliberate, token-gated rebuild, so it does build even on a read-only
    // worker - but in the worker that serves it, which keeps the memory the
    // refresh used. Cron running scripts/refresh.js is the way to refresh
    // without that cost; this is for the occasional hand-triggered run.
    const feed = await refreshFeed();
    res.json({ refreshed: true, meta: feedMeta(feed), sources: feed.value.sources });
  } catch (error) {
    next(error);
  }
});

export default router;
