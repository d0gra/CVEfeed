import express from 'express';
import compression from 'compression';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import config from './config.js';
import { accountKey } from './lib/accountKey.js';
import api from './routes/api.js';
import { mountMcp } from './mcp.js';
import internal from './routes/internal.js';
import admin from './routes/admin.js';
import account from './routes/account.js';
import github from './routes/github.js';
import { startGithubWorker } from './lib/github/worker.js';
import { createLimiter } from './lib/ratelimit.js';
import pages, { agentsPageHandler, assetVersionValue, setAssetVersion } from './routes/pages.js';
import { closeMongo, mongoStatus } from './lib/mongo.js';
import { storeIndexWarnings } from './store/cveStore.js';
import { missingPage, originFor } from './pages/index.js';
import { clarityTag, escapeHtml, verificationTags } from './pages/layout.js';
import { feedJsonLd, feedRows } from './pages/feedRows.js';
import seo from './routes/seo.js';
import { llmsTxt } from './llms.js';
import { getFeed, feedCacheStatus, readOnly, refreshFeed, summarizeSourceHealth } from './aggregate.js';
import { dataAgeMs, queryFeed } from './query.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(here, '..', 'public');
const assetsDir = path.join(publicDir, 'assets');
const clarityDir = path.join(here, '..', 'node_modules', '@microsoft', 'clarity');

/**
 * Stamp the asset URLs with a token derived from the asset mtimes.
 *
 * Static files are served with a long max-age, so without this a deploy would
 * leave visitors on cached CSS/JS until it expired. The token changes whenever
 * an asset changes, and the page itself is always revalidated.
 */
function buildIndexHtml() {
  const html = fs.readFileSync(path.join(publicDir, 'index.html'), 'utf8');

  let newest = 0;
  try {
    for (const name of fs.readdirSync(assetsDir)) {
      newest = Math.max(newest, fs.statSync(path.join(assetsDir, name)).mtimeMs);
    }
  } catch {
    newest = Date.now();
  }

  const version = Math.round(newest).toString(36);
  // The rendered pages fingerprint their assets from the same stamp.
  setAssetVersion(version);
  return html
    .replaceAll('__ASSET_VERSION__', version)
    // Relative canonicals are legal; absolute ones are what crawlers and link
    // previews agree on, so SITE_URL is stamped in when it is configured.
    // Without SITE_URL the placeholder stays, and sendIndex fills it from the
    // request: a relative canonical is legal, but crawlers and link previews
    // only agree on absolute ones.
    .replaceAll('__SITE_URL__', config.siteUrl || '__SITE_URL__')
    .replace('__VERIFICATION__', verificationTags())
    .replace('__CLARITY__', clarityTag());
}

/** The rows the default feed opens on (DEFAULTS in public/assets/app.js), or none if they are slow or unavailable. */
async function openingRows() {
  let timer;
  const late = new Promise((resolve) => {
    timer = setTimeout(resolve, 2500, []);
  });
  const rows = queryFeed({ limit: 50, sort: 'priority', days: 7, fields: 'row', scope: 'window' }).then(
    (r) => r.items ?? [],
    () => [],
  );
  return Promise.race([rows, late]).finally(() => clearTimeout(timer));
}

/**
 * Campaign tags, which say where a visitor came from and nothing about what
 * they asked for. A link to / carrying only these is a link to the homepage.
 */
const TRACKING = /^(utm_\w+|ref|source|via|gclid|gbraid|wbraid|fbclid|msclkid|mc_cid|mc_eid)$/i;

export function createApp() {
  const app = express();

  app.disable('x-powered-by');
  // Correct client IPs and protocol behind the reverse proxy, believing only
  // the hops we run. Never `true`: that lets a client pick its own req.ip.
  app.set('trust proxy', config.trustProxy);
  app.use(compression());
  // 64kb is plenty for every request but two, and both carry a whole
  // package-lock.json: the public dependency sweep, and the gateway's tool
  // call behind it. Each parses its own body at its own cap, so this parser
  // has to stand aside rather than rejecting them at 64kb first - which is
  // exactly what the old /mcp endpoint did, answering an ordinary lockfile
  // with a 502 that blamed the upstream feed.
  // The GitHub webhook needs its bytes untouched to check the signature.
  const OWN_BODY_PARSER = new Set(['/api/dependencies/check', '/internal/mcp-tool', '/github/webhook']);
  const parseJson = express.json({ limit: '64kb' });
  app.use((req, res, next) =>
    OWN_BODY_PARSER.has(req.path) ? next() : parseJson(req, res, next),
  );

  // Per-IP rate limiting. Static assets and /healthz are exempt (a single page
  // load pulls several assets, and health checks must never be throttled).
  // Signed-in callers are counted per account, everyone else per address.
  const apiLimiter = createLimiter({ windowMs: config.rateWindowMs, max: config.apiRateMax, keyFor: accountKey });
  const mcpLimiter = createLimiter({ windowMs: config.rateWindowMs, max: config.mcpRateMax });
  const pageLimiter = createLimiter({ windowMs: config.rateWindowMs, max: config.pageRateMax });

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  // Built once at boot; a deploy restarts the process and re-stamps it.
  let indexHtml = buildIndexHtml();
  const sendIndex = async (req, res) => {
    const origin = originFor(req);
    // A filtered view differs from the default one, so only the bare feed
    // carries rows; the script fetches the rest.
    const items = Object.keys(req.query).length ? [] : await openingRows();
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache');
    // Replacer functions: advisory text can hold "$&", which a replacement
    // string would expand.
    res.send(
      indexHtml
        .replaceAll('__SITE_URL__', () => escapeHtml(origin))
        .replace('__FEED_JSONLD__', () => feedJsonLd(items, origin))
        .replace('__FEED_ROWS__', () => feedRows(items)),
    );
  };

  if (process.env.NODE_ENV !== 'production') {
    // Pick up edits without a restart while developing.
    app.use((req, _res, next) => {
      if (req.path === '/feed' || req.path === '/index.html') indexHtml = buildIndexHtml();
      next();
    });
  }

  // The feed lives at /feed; / is the product page (routes/pages.js). Links
  // made before the move all carried their filters in the query string
  // (/?q=log4j, /?exploit=observed, the site search template), so / with a
  // query is still the feed, permanently moved.
  app.get('/feed', sendIndex);
  app.get('/index.html', (_req, res) => res.redirect(301, '/feed'));
  app.get('/', (req, res, next) => {
    const qs = req.originalUrl.indexOf('?');
    if (qs === -1 || qs === req.originalUrl.length - 1) return next();
    if (Object.keys(req.query).every((key) => TRACKING.test(key))) return next();
    res.redirect(301, `/feed${req.originalUrl.slice(qs)}`);
  });

  app.get('/healthz', async (_req, res) => {
    const external = readOnly();
    // A health check must never start a refresh, however old the data is.
    //
    // A read-only worker cannot start one at all, so it asks for the summary:
    // a findOne at most once a minute, cached. Peeking instead reported the
    // age of whatever this worker last happened to load - a worker that had
    // seen no feed traffic since the last cron run reported the data as stale
    // when Atlas held a refresh a minute old, which is a false page.
    //
    // A worker allowed to build only peeks, since asking could start a
    // rebuild in the middle of a health check.
    if (external) await getFeed().catch(() => null);
    const cache = feedCacheStatus();
    const ageMs = cache ? dataAgeMs(cache) : null;
    const stale = external && (ageMs == null || ageMs > config.staleAfterMs);
    const sourceHealth = summarizeSourceHealth(cache);
    // A store that is configured but unreachable means every data path is
    // either degraded to memory or failing outright. Reporting "ok" there is
    // how a green check came to sit in front of an endpoint that answered
    // nothing at all.
    const store = mongoStatus();
    const storeDown = store.configured && !store.connected;
    res.json({
      // "ok" while every register answered the last refresh and that refresh
      // is recent; "degraded" when one of those is not true. The app is up and
      // serving either way - that is what the 200 says - but a register that
      // has stopped answering is not a healthy feed, and reporting it as "ok"
      // is how a 403 from GitHub sat unnoticed behind a green check. What is
      // wrong is in `refresh.problem` and `sourceHealth.failing`.
      status: stale || storeDown || sourceHealth.ok === false ? 'degraded' : 'ok',
      uptimeSeconds: Math.round(process.uptime()),
      feedCached: Boolean(cache),
      // How old the DATA is - since the last refresh, not since this worker
      // last looked. See dataAgeMs for why those differ.
      feedAgeSeconds: ageMs == null ? null : Math.round(ageMs / 1000),
      refresh: {
        mode: external ? 'external' : 'in-process',
        ...(external
          ? {
              staleAfterSeconds: Math.round(config.staleAfterMs / 1000),
              stale,
              // The thing to act on. Workers no longer refresh, so data this
              // old means the cron job has stopped running.
              ...(stale
                ? {
                    problem: cache?.value?.neverRefreshed
                      ? 'No refresh has ever run. Schedule scripts/refresh.js - see the README.'
                      : 'The last refresh is older than expected; check the cron job.',
                  }
                : {}),
            }
          : {}),
      },
      // The thresholds that give the age above its meaning: under the TTL is
      // fresh, under TTL + grace is served instantly while refreshing behind
      // it, and beyond that the next request waits for upstream.
      cacheTtlSeconds: Math.round(config.cacheTtlMs / 1000),
      staleWhileRevalidateSeconds: Math.round(config.staleWhileRevalidateMs / 1000),
      // Kept as the configured id list, which is what this field has always
      // meant. Whether those sources actually answered is below.
      sources: config.sources,
      // Per-source health from the last refresh: which registers answered,
      // how many records each returned, and the upstream's own words for the
      // ones that refused. `failing` is the thing to alert on; `ok: null`
      // means no refresh has landed yet, so nothing is known either way.
      sourceHealth,
      // Why the database is or is not being used. The error text is the whole
      // point: a connection timeout means the network is blocked (Atlas
      // allowlist, or the host firewalling outbound 27017), whereas an auth
      // error means the credentials are wrong. It saves guessing.
      mongo: store,
      // Indexes that could not be created, and a text index whose live spec
      // has drifted from the one in the source. Both used to be swallowed
      // silently, which meant the app booted green on whatever indexes
      // happened to already exist. Read from memory, so this costs nothing
      // and never makes a health check slow.
      indexWarnings: storeIndexWarnings(),
    });
  });

  // The gateway's seam. Mounted ahead of the public limiters because it is
  // reached by one signed caller rather than by the internet, and it carries
  // its own limiter as a backstop should the secret ever leak.
  app.use('/internal', internal);

  // The admin area - gateway dashboard, plans, moderation and their APIs - at
  // the unguessable ADMIN_PATH, and nowhere at all when that is unset. Mounted
  // before the page limiter so a dashboard that fires several reads at once is
  // not throttled as though it were a crawler; it carries the API limiter.
  if (config.adminPath) app.use(`/${config.adminPath}`, admin);

  // The signed-in account: quota, and keys you mint for yourself.
  app.use('/account', account);

  // The GitHub App: its webhook and the redirect after an install. Ahead of
  // the page limiter, so a burst of deliveries is not throttled as a crawler.
  app.use('/github', github);

  // A browser asking for /mcp gets the page; an MCP client gets the protocol.
  app.use('/mcp', mcpLimiter);
  app.get('/mcp', agentsPageHandler);

  // An MCP endpoint, so the feed is usable as a tool rather than only a page.
  mountMcp(app, '/mcp');

  // Server-rendered pages: what a crawler, a link preview or curl actually
  // sees. /cve/:id can fan out to the upstream lookup, so it is worth a cap.
  app.use(pageLimiter);
  app.use(pages);
  app.use(seo);

  // The convention agents look for when handed a bare domain.
  app.get('/llms.txt', (req, res) => {
    res.type('text/plain; charset=utf-8').set('Cache-Control', 'public, max-age=3600').send(llmsTxt(originFor(req)));
  });

  // Crawlers may call the reads /feed needs, but JSON is not a search result.
  app.use('/api', (_req, res, next) => {
    res.setHeader('X-Robots-Tag', 'noindex');
    next();
  });
  app.use('/api', apiLimiter, api);

  // Microsoft Clarity. The package is an ES module with no build step here, so
  // its two files are served as they are and a one-line loader starts it with
  // the configured project ID. Both 404 when Clarity is not configured.
  if (config.clarityProjectId) {
    app.get('/assets/clarity.js', (_req, res) => {
      res
        .type('text/javascript; charset=utf-8')
        .set('Cache-Control', 'public, max-age=3600')
        .send(`import Clarity from '/assets/vendor/clarity/index.js';\nClarity.init(${JSON.stringify(config.clarityProjectId)});\n`);
    });
    app.get(['/assets/vendor/clarity/index.js', '/assets/vendor/clarity/src/utils.js'], (req, res) => {
      res
        .type('text/javascript; charset=utf-8')
        .set('Cache-Control', 'public, max-age=86400')
        .sendFile(path.join(clarityDir, req.path.replace('/assets/vendor/clarity/', '')));
    });
  }

  app.use(
    express.static(publicDir, {
      maxAge: '7d',
      setHeaders: (res, filePath) => {
        if (filePath.endsWith('.html')) res.setHeader('Cache-Control', 'no-cache');
      },
    }),
  );

  // Unknown paths get a real 404. Serving the dashboard here instead would
  // answer 200 for every address on the domain, which is an unbounded supply
  // of near-duplicate pages for a crawler to find.
  app.use((req, res) => {
    if (req.method === 'GET' && !req.path.startsWith('/api') && req.accepts('html')) {
      return res
        .status(404)
        .type('html')
        .send(
          missingPage({
            canonical: `${originFor(req)}${req.path}`,
            assetVersion: assetVersionValue(),
            path: req.path,
          }),
        );
    }
    res.status(404).json({ error: 'Not found' });
  });

  app.use((error, req, res, next) => {
    // A body the parser could not read is the client's mistake, not an
    // upstream failure, and the MCP endpoint owes it a JSON-RPC parse error
    // rather than the generic 502 below.
    if (error?.type === 'entity.parse.failed' || error instanceof SyntaxError) {
      if (req.path === '/mcp') {
        return res
          .status(400)
          .json({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error: body is not valid JSON.' } });
      }
      return res.status(400).json({ error: 'Invalid JSON body.' });
    }

    console.error('[cvefeed]', error.message);
    res.status(502).json({
      error: 'Upstream feed error',
      detail: error.message,
    });
  });

  return app;
}

export function start() {
  const app = createApp();

  // A platform that assigns a port does it through PORT. Setting that variable
  // to an empty string - easy to do when a deploy form asks for every key it
  // found in .env.example - silently shadows the assignment, and the app then
  // listens somewhere the proxy is not looking. The symptom is a 502 with
  // nothing wrong in the logs, so the logs had better say something.
  if (process.env.PORT !== undefined && process.env.PORT.trim() === '') {
    console.warn(
      `[cvefeed] PORT is set but empty, so falling back to ${config.port}. If your host assigns ` +
        'a port, remove the PORT variable entirely rather than leaving it blank, or this app ' +
        'will not be reachable.',
    );
  }

  const server = app.listen(config.port, () => {
    console.log(`[cvefeed] listening on http://localhost:${config.port}`);
    console.log(`[cvefeed] sources: ${config.sources.join(', ')}`);
  });

  // Warm the cache so the first visitor does not wait. A read-only worker
  // reads the last refresh's summary; only a builder fetches upstream.
  getFeed().then(
    (feed) => {
      const ok = feed.value.sources.filter((s) => s.ok).length;
      if (readOnly()) {
        console.log(
          feed.value.neverRefreshed
            ? '[cvefeed] read-only: no refresh has run yet - schedule scripts/refresh.js'
            : `[cvefeed] read-only: serving the refresh from ${feed.value.generatedAt} (${ok}/${feed.value.sources.length} sources)`,
        );
        return;
      }
      console.log(
        feed.value.stored
          ? `[cvefeed] store ready: ${feed.fromCache ? 'using the existing refresh' : `wrote ${feed.value.written} records`}` +
            ` from ${ok}/${feed.value.sources.length} sources`
          : `[cvefeed] warm cache ready: ${(feed.value.items ?? []).length} records from ${ok}/${feed.value.sources.length} sources`,
      );
    },
    (error) => console.error('[cvefeed] initial fetch failed:', error.message),
  );

  // Scans the GitHub App has queued. Off unless the app is configured.
  startGithubWorker();

  // An in-process refresh timer only makes sense for a worker allowed to
  // build. A read-only worker skips it entirely - otherwise the default
  // 20-minute interval would quietly put the refresh back inside every worker,
  // which is the whole thing read-only mode exists to stop.
  if (config.refreshIntervalMs > 0 && !readOnly()) {
    const timer = setInterval(() => {
      refreshFeed().catch((error) => console.error('[cvefeed] background refresh failed:', error.message));
    }, config.refreshIntervalMs);
    timer.unref();
  }

  /**
   * Shut down without leaving anything behind.
   *
   * The previous version closed the HTTP server and left the MongoClient
   * open, which matters more than it sounds: the driver keeps a monitoring
   * connection per replica-set member plus its pool, and those handles kept
   * the loop alive until the force-exit timer fired. On a redeploy that meant
   * the outgoing process sat holding its threads while the incoming one
   * started, and on a host that counts threads against a process cap, two
   * overlapping copies is the difference between fitting and not.
   *
   * The force-exit timer is deliberately NOT unref'd. Unref'd, it only fires
   * if something else is already keeping the loop alive - which is precisely
   * the case it is meant to rescue us from, so it has to hold the loop itself.
   */
  let closing = false;
  const shutdown = (signal) => async () => {
    // A second signal during a slow drain should kill, not queue another drain.
    if (closing) process.exit(0);
    closing = true;
    console.log(`[cvefeed] ${signal} received, closing`);

    const forced = setTimeout(() => {
      console.error('[cvefeed] shutdown timed out, exiting anyway');
      process.exit(0);
    }, 8000);

    try {
      await new Promise((resolve) => server.close(resolve));
      await closeMongo();
    } catch (error) {
      console.error('[cvefeed] error while closing:', error.message);
    } finally {
      clearTimeout(forced);
      process.exit(0);
    }
  };
  process.on('SIGTERM', shutdown('SIGTERM'));
  process.on('SIGINT', shutdown('SIGINT'));

  return server;
}

export default createApp;
