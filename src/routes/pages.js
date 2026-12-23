/**
 * Server-rendered routes: the indexable surface.
 *
 * Everything here answers in complete HTML without JavaScript, carries a
 * canonical URL and sets its own metadata. The dashboard stays a client-side
 * app; these pages are what a crawler, a link preview or a text browser sees.
 */
import { Router } from 'express';
import config from '../config.js';
import { githubAppConfigured } from '../lib/github/appAuth.js';
import { getFeed } from '../aggregate.js';
import { findRecord, queryFeed } from '../query.js';
import { isBot } from '../lib/bots.js';
import { isCveId } from '../lookup.js';
import { STACK_CATEGORIES } from '../stack.js';
import { hubNames, listIdsForSitemap, recordsForName } from '../store/cveStore.js';
import { approvedCountsForCves, approvedPocsForCve } from '../store/pocStore.js';
import { issueChallenge, turnstileSiteKey, usingTurnstile } from '../lib/captcha.js';
import { originFor } from '../pages/layout.js';
import { mcpServerCard } from '../serverCard.js';
import { signinPage } from '../pages/signin.js';
import { accountPage } from '../pages/account.js';
import { newProjectPage } from '../pages/onboard.js';
import { githubPage } from '../pages/github.js';
import { inventoryPage } from '../pages/inventory.js';
import { docsPaths, renderDocs } from '../pages/docsSite.js';
import { mcpEndpoint } from '../pages/agents.js';
import { supabaseConfigured } from '../lib/supabaseAdmin.js';
import { cvePage, notFoundPage } from '../pages/cve.js';
import { agentsPage, aboutPage, depsPage, scansPage, earnPage, exploitedPage, homePage, homeMarkdown, hubIndexPage, hubMissingPage, hubPage, oauthConsentPage, slugFor, stackCategoryPage, stackIndexPage, securityPage, securityTxt, termsPage, privacyPage, pricingPage, platformPage, enterprisePage, solutionsIndexPage, solutionPage, solutionById, integrationsPage, trustPage, comparePage, changelogPage, contactPage, MARKETING_PATHS } from '../pages/index.js';
import { supportedEcosystems } from '../pages/home.js';
import { SITE_PAGES, SITE_PATHS } from '../pages/site/index.js';

const router = Router();

/** Set by the server once it knows the asset fingerprint. */
let assetVersion = '';
export const setAssetVersion = (value) => {
  assetVersion = value;
};
export const assetVersionValue = () => assetVersion;

const html = (res, markup, status = 200) =>
  res.status(status).type('html').set('Cache-Control', 'public, max-age=300, s-maxage=900').send(markup);

const byNewest = (a, b) => Date.parse(b.published ?? 0) - Date.parse(a.published ?? 0);

/**
 * The dependency check. Static markup plus a client-side post, so the page is
 * indexable and readable with JavaScript off even though the answer is not.
 */
router.get('/dependencies', (req, res) => {
  const origin = originFor(req);
  html(res, depsPage({ origin, canonical: `${origin}/dependencies`, assetVersion }));
});

/**
 * Scans: the signed-in account's dependency-check history. Private, so the
 * frame is served to anyone and the rows are fetched by the page with the
 * session; no-store so a shared cache never keeps someone's frame around.
 * Without accounts there is no history, and so no page.
 */
const SCAN_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const privatePage = (res, markup, status = 200) =>
  res.status(status).type('html').set('Cache-Control', 'no-store').send(markup);

router.get('/scans', (req, res, next) => {
  if (!supabaseConfigured()) return next();
  privatePage(res, scansPage({ origin: originFor(req), view: 'list', assetVersion }));
});

// Add a project: the onboarding for the dashboard. Before /scans/:id, which
// would read "new" as a scan id.
router.get('/scans/new', (req, res, next) => {
  if (!supabaseConfigured()) return next();
  privatePage(
    res,
    newProjectPage({
      origin: originFor(req),
      assetVersion,
      supabaseUrl: config.supabaseUrl,
      githubApp: githubAppConfigured(),
      freeLimit: config.githubFreeRepoLimit,
      // What the GitHub App's callback said, to show once on arrival.
      githubResult: typeof req.query.github === 'string' ? req.query : null,
    }),
  );
});

// The GitHub App's repositories: connect, import, first scans, monitored.
// Before /scans/:id, which would read "github" as a scan id.
router.get('/scans/github', (req, res, next) => {
  if (!supabaseConfigured() || !githubAppConfigured()) return next();
  privatePage(
    res,
    githubPage({
      origin: originFor(req),
      assetVersion,
      supabaseUrl: config.supabaseUrl,
      freeLimit: config.githubFreeRepoLimit,
      githubResult: typeof req.query.github === 'string' ? req.query : null,
    }),
  );
});

// Every dependency in use, from the kept package lists. Before /scans/:id too.
router.get('/scans/inventory', (req, res, next) => {
  if (!supabaseConfigured()) return next();
  privatePage(res, inventoryPage({ origin: originFor(req), assetVersion, supabaseUrl: config.supabaseUrl }));
});

router.get('/scans/:id', (req, res, next) => {
  if (!supabaseConfigured()) return next();
  const origin = originFor(req);
  if (!SCAN_ID.test(req.params.id)) {
    return html(res, notFoundPage({ id: req.params.id, origin, canonical: '', assetVersion }), 404);
  }
  privatePage(res, scansPage({ origin, view: 'detail', id: req.params.id.toLowerCase(), assetVersion }));
});

/**
 * Your account, in the same workspace as Scans: profile and this hour's
 * allowance, and your API keys. Private frames, filled by the page.
 */
router.get(['/account', '/account/keys', '/account/alerts'], (req, res, next) => {
  if (!supabaseConfigured()) return next();
  const view = req.path.endsWith('/keys') ? 'keys' : req.path.endsWith('/alerts') ? 'alerts' : 'account';
  privatePage(res, accountPage({ origin: originFor(req), view, assetVersion, supabaseUrl: config.supabaseUrl }));
});

// The name people reach for; one canonical URL for the page itself.
router.get(['/deps', '/dependency-check'], (_req, res) => res.redirect(301, '/dependencies'));

/**
 * Hubs: one page per vendor, product and package.
 *
 * Cached names rather than a query per request - the index aggregation is the
 * same one the typeahead uses, and a crawler walking several hundred of these
 * should not be several hundred aggregations.
 */
const HUB_PATHS = { vendor: 'vendor', product: 'product', package: 'package' };

for (const [kind, path] of Object.entries(HUB_PATHS)) {
  router.get(`/${path}`, async (req, res, next) => {
    try {
      const names = await hubNames();
      const origin = originFor(req);
      // No record store (a self-hosted copy without a database): the
      // directory cannot be built, but the page the nav links to still says
      // so in its own words, not as a missing CVE.
      if (!names) {
        return html(res, hubIndexPage({ kind, names: [], unavailable: true, origin, canonical: `${origin}/${path}`, assetVersion }), 503);
      }
      html(res, hubIndexPage({ kind, names: names[`${kind}s`] ?? [], origin, canonical: `${origin}/${path}`, assetVersion }));
    } catch (error) {
      next(error);
    }
  });

  router.get(`/${path}/:name`, async (req, res, next) => {
    const raw = String(req.params.name ?? '').trim();
    const origin = originFor(req);

    // One URL per name: a hub is reachable only at its lowercase slug.
    const slug = slugFor(decodeURIComponent(raw));
    if (encodeURIComponent(decodeURIComponent(raw)) !== slug) {
      return res.redirect(301, `/${path}/${slug}`);
    }

    try {
      const name = decodeURIComponent(raw);
      const found = await recordsForName(kind, name);
      // A name on one record has nothing to aggregate, so it gets no hub
      // rather than a thin one. Still a 404, but one that lists what mentions
      // the name: most records carry one source's fields, so a real package
      // can have plenty of advisories and no structured match.
      if (!found || found.total < 2) {
        let matches = [];
        try {
          ({ items: matches } = await queryFeed({ q: name, scope: 'all', limit: 10, fields: 'row' }));
        } catch {
          // The missing page is still useful without the list.
        }
        return html(
          res,
          hubMissingPage({ kind, name, matches, total: found?.total ?? 0, origin, canonical: `${origin}/${path}/${slug}`, assetVersion }),
          404,
        );
      }

      // The display spelling comes from the records, not from the URL.
      const field = { vendor: 'vendors', product: 'products', package: 'packages' }[kind];
      const display =
        kind === 'package'
          ? found.items[0].packages?.find((p) => p.name.toLowerCase() === name.toLowerCase())?.name ?? name
          : found.items[0][field]?.find((v) => v.toLowerCase() === name.toLowerCase()) ?? name;

      // Cached now, so this is a map lookup rather than a second aggregation.
      const all = await hubNames();
      const related = (all?.[`${kind}s`] ?? [])
        .filter((n) => n.value.toLowerCase() !== name.toLowerCase())
        .slice(0, 24);

      html(
        res,
        hubPage({
          kind,
          name: display,
          items: found.items,
          total: found.total,
          origin,
          canonical: `${origin}/${path}/${slug}`,
          assetVersion,
          related,
        }),
      );
    } catch (error) {
      next(error);
    }
  });
}

router.get('/cve/:id', async (req, res, next) => {
  const raw = String(req.params.id ?? '').trim();
  const id = raw.toUpperCase();
  const origin = originFor(req);
  const canonical = `${origin}/cve/${encodeURIComponent(id)}`;

  // Keep one URL per record: anything but the canonical spelling redirects.
  if (raw !== id) return res.redirect(301, `/cve/${encodeURIComponent(id)}`);

  try {
    // A crawler gets what the store holds; it does not get an upstream
    // lookup. See findRecord and src/lib/bots.js.
    const found = await findRecord(id, { allowUpstream: !isBot(req.get('user-agent')) });
    if (!found.item) {
      return html(res, notFoundPage({ id, origin, canonical, assetVersion }), 404);
    }

    const lookedUp = found.meta.lookup?.sources?.filter((s) => s.ok && s.count).map((s) => s.name);
    const cveId = found.item.cveId ?? found.item.ghsaId ?? found.item.advisoryId ?? id;
    const [communityPocs, challenge] = await Promise.all([approvedPocsForCve(cveId), Promise.resolve(issueChallenge())]);
    html(
      res,
      cvePage({
        item: found.item,
        id: cveId,
        origin,
        canonical,
        lookedUp: lookedUp?.length ? lookedUp : null,
        assetVersion,
        pocRepos: found.pocRepos ?? [],
        communityPocs: communityPocs.map((p) => ({
          title: p.title,
          code: p.code,
          writeup: p.writeup,
          affected: p.affected,
          author: p.author,
          license: p.license,
          references: p.references,
          submittedAt: p.submittedAt,
        })),
        captcha: {
          usingTurnstile: usingTurnstile(),
          turnstileSiteKey: turnstileSiteKey(),
          challenge,
        },
      }),
    );
  } catch (error) {
    next(error);
  }
});

const DAY_MS = 86_400_000;
const dayKey = (value) => {
  const t = Date.parse(value ?? '');
  return Number.isFinite(t) ? new Date(t).toISOString().slice(0, 10) : '';
};

/**
 * The last 30 days of CISA KEV additions, read from the exploited rows the
 * homepage already loads: one count per UTC day, oldest first, and how many
 * of them have exploit code, split by the strongest evidence so the parts add
 * up to the total.
 */
export function kevSummary(items, now = Date.now()) {
  const days = Array.from({ length: 30 }, (_, i) => dayKey(new Date(now - (29 - i) * DAY_MS).toISOString()));
  const first = days[0];
  const counts = new Map(days.map((d) => [d, 0]));
  const split = { module: 0, code: 0, template: 0, none: 0 };
  for (const item of items) {
    const added = dayKey(item.kev?.dateAdded ?? item.kevAdded);
    if (!added || added < first || !counts.has(added)) continue;
    counts.set(added, counts.get(added) + 1);
    const x = item.exploitation ?? {};
    if (x.weaponized) split.module += 1;
    else if (x.publicExploit || x.publicPoc) split.code += 1;
    else if (x.scannable) split.template += 1;
    else split.none += 1;
  }
  const perDay = days.map((day) => ({ day, count: counts.get(day) }));
  const total = perDay.reduce((n, d) => n + d.count, 0);
  const peak = perDay.reduce((best, d) => (d.count > best.count ? d : best), { day: '', count: 0 });
  return { perDay, total, peak, split };
}

const evidenceRank = (x = {}) => (x.weaponized ? 0 : x.publicExploit ? 1 : x.publicPoc ? 2 : x.scannable ? 3 : 4);

/**
 * Added to KEV in the last week, nearest federal deadline first, and among
 * equal deadlines the ones with the strongest public exploit code.
 */
/** A well-formed CVE ID from a real year: anything else is not shown as fact on the homepage. */
const CVE_ID = /^CVE-(\d{4})-(\d{4,7})$/;
export const plausibleCveId = (id, now = Date.now()) => {
  const m = CVE_ID.exec(String(id ?? ''));
  return Boolean(m) && Number(m[1]) >= 1999 && Number(m[1]) <= new Date(now).getUTCFullYear() && Number(m[2]) > 0;
};

export function dueSoonest(items, now = Date.now(), limit = 6) {
  const since = now - 7 * DAY_MS;
  return items
    .filter((item) => {
      const added = Date.parse(item.kev?.dateAdded ?? item.kevAdded ?? '');
      return Number.isFinite(added) && added >= since - DAY_MS && plausibleCveId(item.cveId, now) && Boolean(item.kev?.dueDate);
    })
    .sort((a, b) => {
      const da = Date.parse(a.kev?.dueDate ?? '') || Infinity;
      const db = Date.parse(b.kev?.dueDate ?? '') || Infinity;
      return da - db || evidenceRank(a.exploitation) - evidenceRank(b.exploitation) || (b.score ?? 0) - (a.score ?? 0);
    })
    .slice(0, limit);
}

/** The product page. A query string never reaches here: server.js sends it to /feed. */
router.get('/', async (req, res, next) => {
  try {
    const origin = originFor(req);
    // Every exploited row in the window, in /feed's order: the top of it
    // heads the page, and the ones nobody has shown how to exploit yet are
    // what the page asks researchers for. The page renders without them.
    const top = await queryFeed({ exploited: '1', limit: 250, sort: 'priority', fields: 'row', scope: 'window' })
      .catch(() => ({ items: [], meta: {} }));
    const exploitedItems = top.items ?? [];
    const noPublicCode = exploitedItems.filter((item) => {
      const x = item.exploitation ?? {};
      return !x.publicPoc && !x.publicExploit && !x.weaponized && !x.scannable;
    });
    // A PoC already published here counts too, even if no feed has one.
    const shared = await approvedCountsForCves(noPublicCode.map((item) => item.cveId)).catch(() => new Map());
    const needsPoc = noPublicCode.filter((item) => !shared.get(String(item.cveId).toUpperCase()));
    const exploitedTotal = top.meta?.total ?? exploitedItems.length;
    const kevMonth = kevSummary(exploitedItems);
    const dueSoon = dueSoonest(exploitedItems);

    // The same page, in Markdown, for an agent that asks for it. html is
    // listed first so a browser, or any client sending */*, still gets HTML.
    // Vary tells caches that the two representations differ.
    res.vary('Accept');
    if (req.accepts(['html', 'text/markdown']) === 'text/markdown') {
      return res
        .status(200)
        .type('text/markdown; charset=utf-8')
        .set('Cache-Control', 'public, max-age=300, s-maxage=900')
        .send(homeMarkdown({ top: exploitedItems.slice(0, 10), exploitedTotal, origin }));
    }

    // Link headers let an agent find the machine-readable resources before it
    // parses the page (RFC 8288).
    res.set(
      'Link',
      [
        `</llms.txt>; rel="alternate"; type="text/plain"; title="llms.txt"`,
        `</.well-known/mcp/server-card.json>; rel="describedby"; type="application/json"`,
        `</sitemap.xml>; rel="sitemap"; type="application/xml"`,
      ].join(', '),
    );
    html(
      res,
      homePage({
        top: exploitedItems.slice(0, 6),
        exploitedTotal,
        needsPoc: needsPoc.slice(0, 3),
        needsPocTotal: needsPoc.length,
        kevMonth,
        dueSoon,
        generatedAt: top.meta?.generatedAt ?? null,
        origin,
        canonical: `${origin}/`,
        assetVersion,
      }),
    );
  } catch (error) {
    next(error);
  }
});

router.get('/ai-stack', async (req, res, next) => {
  try {
    const origin = originFor(req);
    // Every number on this page is the current window, the same window the
    // dashboard and the exploited table below use. Mixing in all-time counts
    // put "14 exploited" in a card above a table of 6.
    const [{ stats }, inStack, exploitedInStack] = await Promise.all([
      queryFeed({ limit: 1, scope: 'window' }),
      queryFeed({ stack: 'any', limit: 1, sort: 'newest', fields: 'row', scope: 'window' }),
      queryFeed({ stack: 'any', exploited: '1', limit: 50, sort: 'priority', fields: 'row', scope: 'window' }),
    ]);
    html(
      res,
      stackIndexPage({
        stats,
        stackStats: inStack.stats,
        newest: inStack.items[0] ?? null,
        exploitedItems: exploitedInStack.items,
        exploited: stats.stackExploited,
        origin,
        canonical: `${origin}/ai-stack`,
        assetVersion,
      }),
    );
  } catch (error) {
    next(error);
  }
});

router.get('/ai-stack/:category', async (req, res, next) => {
  const category = STACK_CATEGORIES.find((c) => c.id === String(req.params.category).toLowerCase());
  // An unknown category is a 404, not a fall-through to the dashboard.
  if (!category) return next('route');

  try {
    const origin = originFor(req);
    const [{ items, stats }, all] = await Promise.all([
      queryFeed({ stack: category.id, limit: 200, sort: 'newest', fields: 'row', scope: 'window' }),
      queryFeed({ limit: 1, scope: 'window' }),
    ]);
    html(
      res,
      stackCategoryPage({
        category,
        items,
        stats,
        byStack: all.stats?.byStack ?? {},
        origin,
        canonical: `${origin}/ai-stack/${category.id}`,
        assetVersion,
      }),
    );
  } catch (error) {
    next(error);
  }
});

router.get('/exploited', async (req, res, next) => {
  try {
    const origin = originFor(req);
    const { items } = await queryFeed({ exploited: '1', limit: 200, sort: 'priority', fields: 'row', scope: 'window' });
    html(
      res,
      exploitedPage({
        items,
        inStack: items.filter((i) => i.stack).length,
        origin,
        canonical: `${origin}/exploited`,
        assetVersion,
      }),
    );
  } catch (error) {
    next(error);
  }
});

/**
 * GET /mcp is the human-facing page; POST /mcp is the protocol. An MCP client
 * asking for an event stream still gets the 405 the transport expects.
 */
export async function agentsPageHandler(req, res, next) {
  if (req.accepts(['html', 'text/event-stream']) !== 'html') return next();
  // Keys moved to the account; old links (the CLI's error, bookmarks) follow.
  if (req.query.show === 'keys' && supabaseConfigured()) return res.redirect(302, '/account/keys');
  try {
    const origin = originFor(req);
    const { stats } = await queryFeed({ limit: 1 });
    html(res, agentsPage({ origin, canonical: `${origin}/mcp`, assetVersion, stats }));
  } catch (error) {
    next(error);
  }
}

router.get('/earn', (req, res) => {
  const origin = originFor(req);
  html(res, earnPage({ origin, canonical: `${origin}/earn`, assetVersion }));
});

router.get('/pricing', (req, res) => {
  const origin = originFor(req);
  html(res, pricingPage({ canonical: `${origin}/pricing`, assetVersion }));
});

router.get('/terms', (req, res) => {
  const origin = originFor(req);
  html(res, termsPage({ origin, canonical: `${origin}/terms`, assetVersion }));
});

router.get('/privacy', (req, res) => {
  const origin = originFor(req);
  html(res, privacyPage({ origin, canonical: `${origin}/privacy`, assetVersion }));
});

// The documentation: guides and the API reference, one server-rendered page per path.
router.get(['/docs', '/docs/*'], (req, res, next) => {
  const slug = req.path.replace(/^\/docs\/?/, '').replace(/\/+$/, '');
  if (req.path !== '/docs' && req.path.endsWith('/')) return res.redirect(301, `/docs/${slug}`.replace(/\/$/, ''));
  const origin = originFor(req);
  const markup = renderDocs(slug, { origin, mcp: mcpEndpoint(origin), assetVersion });
  if (!markup) return next();
  html(res, markup);
});

router.get('/about', (req, res) => {
  const origin = originFor(req);
  html(res, aboutPage({ origin, canonical: `${origin}/about`, assetVersion }));
});

router.get('/security', (req, res) => {
  const origin = originFor(req);
  html(res, securityPage({ origin, canonical: `${origin}/security`, assetVersion }));
});

// RFC 9116. The legacy root path is still probed by some scanners.
router.get(['/.well-known/security.txt', '/security.txt'], (req, res) => {
  res
    .type('text/plain; charset=utf-8')
    .set('Cache-Control', 'public, max-age=86400')
    .send(securityTxt(originFor(req)));
});

// The data-driven marketing pages (src/pages/site): features, solutions,
// industries, integrations, comparisons, customers, blog, glossary, hubs.
for (const [path, render] of SITE_PAGES) {
  router.get(path, (req, res) => {
    const origin = originFor(req);
    html(res, render({ origin, canonical: `${origin}${path}`, assetVersion }));
  });
}

// The marketing pages: static apart from the origin, so each is one render.
const MARKETING = {
  '/platform': platformPage,
  '/enterprise': enterprisePage,
  '/integrations': (ctx) => integrationsPage({ ...ctx, ecosystems: supportedEcosystems() }),
  '/trust': trustPage,
  '/compare': comparePage,
  '/changelog': changelogPage,
  '/contact': contactPage,
};
for (const [path, render] of Object.entries(MARKETING)) {
  router.get(path, (req, res) => {
    const origin = originFor(req);
    html(res, render({ origin, canonical: `${origin}${path}`, assetVersion }));
  });
}
router.get('/solutions/:id', (req, res, next) => {
  const solution = solutionById(req.params.id);
  if (!solution) return next();
  const origin = originFor(req);
  html(res, solutionPage(solution, { origin, canonical: `${origin}/solutions/${solution.id}`, assetVersion }));
});

/**
 * The MCP Server Card (SEP-1649). Public and cacheable: it describes the
 * endpoint and its tools, and contains nothing that needs a session.
 */
router.get('/.well-known/mcp/server-card.json', (req, res) => {
  const origin = originFor(req);
  res
    .type('application/json; charset=utf-8')
    .set('Cache-Control', 'public, max-age=3600')
    .send(JSON.stringify(mcpServerCard(origin), null, 2));
});

/**
 * Where Supabase's OAuth server sends a user to approve a client. Configured
 * as the Authorization Path on the project, so the URL is not ours to change
 * freely - it must match what the dashboard holds.
 *
 * no-store because the page carries a live authorization request, and noindex
 * because a consent screen in a search result is a phishing aid.
 */
/** GitHub sign-in. no-store because it carries a live redirect target. */
router.get('/signin', (req, res) => {
  const origin = originFor(req);
  res
    .status(200)
    .type('html')
    .set('Cache-Control', 'no-store')
    .set('X-Robots-Tag', 'noindex')
    .send(signinPage({ canonical: `${origin}/signin`, assetVersion, supabaseUrl: config.supabaseUrl }));
});

router.get('/oauth/consent', (req, res) => {
  const origin = originFor(req);
  res
    .status(200)
    .type('html')
    .set('Cache-Control', 'no-store')
    .set('X-Robots-Tag', 'noindex')
    .send(
      oauthConsentPage({
        canonical: `${origin}/oauth/consent`,
        assetVersion,
        supabaseUrl: config.supabaseUrl,
        publishableKey: config.supabasePublishableKey,
      }),
    );
});


router.get('/robots.txt', (req, res) => {
  const origin = originFor(req);
  res
    .type('text/plain')
    .set('Cache-Control', 'public, max-age=86400')
    .send(
      [
        'User-agent: *',
        'Allow: /$',
        'Allow: /feed$',
        'Allow: /cve/',
        'Allow: /ai-stack',
        'Allow: /exploited',
        'Allow: /earn',
        'Allow: /terms',
        'Allow: /privacy',
        'Allow: /mcp',
        'Allow: /dependencies',
        // The hubs aggregate, so they are the pages worth crawling first.
        'Allow: /vendor',
        'Allow: /product',
        'Allow: /package',
        'Allow: /llms.txt',
        'Allow: /about',
        'Allow: /docs',
        'Allow: /security',
        'Allow: /.well-known/security.txt',
        'Allow: /.well-known/mcp/',
        '',
        '# Content Signals (contentsignals.org): search engines may index and show',
        '# this site, agents may read it to answer a question, and it may not be',
        '# used to train models.',
        'Content-Signal: search=yes, ai-input=yes, ai-train=no',
        '',
        '# Filtered views are the same records in a different order, and the',
        '# query space is unbounded. The canonical pages above carry the content.',
        'Disallow: /*?',
        'Disallow: /oauth/',
        'Disallow: /signin',
        'Disallow: /scans',
        'Disallow: /api/',
        '',
        `Sitemap: ${origin}/sitemap.xml`,
        '',
      ].join('\n'),
    );
});

router.get('/sitemap.xml', async (req, res, next) => {
  try {
    const origin = originFor(req);
    const feed = await getFeed();

    const urls = [
      { loc: `${origin}/`, priority: '1.0', changefreq: 'daily' },
      { loc: `${origin}/feed`, priority: '0.9', changefreq: 'hourly' },
      { loc: `${origin}/ai-stack`, priority: '0.9', changefreq: 'daily' },
      { loc: `${origin}/exploited`, priority: '0.9', changefreq: 'daily' },
      { loc: `${origin}/dependencies`, priority: '0.9', changefreq: 'weekly' },
      { loc: `${origin}/vendor`, priority: '0.8', changefreq: 'daily' },
      { loc: `${origin}/product`, priority: '0.8', changefreq: 'daily' },
      { loc: `${origin}/package`, priority: '0.8', changefreq: 'daily' },
      { loc: `${origin}/mcp`, priority: '0.8', changefreq: 'weekly' },
      ...docsPaths({ origin, mcp: '' }).map((path) => ({ loc: `${origin}${path}`, priority: path === '/docs' ? '0.8' : '0.6', changefreq: 'weekly' })),
      { loc: `${origin}/pricing`, priority: '0.7', changefreq: 'monthly' },
      ...[...new Set([...MARKETING_PATHS, ...SITE_PATHS])].map((path) => ({ loc: `${origin}${path}`, priority: /^\/(glossary|blog)\//.test(path) ? '0.5' : '0.7', changefreq: path === '/changelog' || path === '/blog' ? 'weekly' : 'monthly' })),
      { loc: `${origin}/earn`, priority: '0.7', changefreq: 'monthly' },
      { loc: `${origin}/terms`, priority: '0.3', changefreq: 'yearly' },
      { loc: `${origin}/privacy`, priority: '0.3', changefreq: 'yearly' },
      { loc: `${origin}/security`, priority: '0.3', changefreq: 'yearly' },
      ...STACK_CATEGORIES.map((c) => ({
        loc: `${origin}/ai-stack/${c.id}`,
        priority: '0.7',
        changefreq: 'daily',
      })),
    ];

    // Only records actually in the window: a sitemap should list pages that
    // exist, not every CVE ever issued. Two records can still resolve to the
    // same page, so the set is deduplicated rather than merely sorted.
    // One entry per hub. These aggregate, so they are worth more to a crawler
    // than any single record and are listed ahead of them.
    try {
      const names = await hubNames();
      for (const [kind, path] of Object.entries(HUB_PATHS)) {
        for (const entry of names?.[`${kind}s`] ?? []) {
          urls.push({
            loc: `${origin}/${path}/${slugFor(entry.value)}`,
            priority: '0.7',
            changefreq: 'daily',
            lastmod: String(entry.modified ?? '').slice(0, 10) || undefined,
          });
        }
      }
    } catch {
      // A sitemap without hubs is still a valid sitemap.
    }

    const seen = new Set(urls.map((u) => u.loc));
    const records = feed.value.stored
      ? await listIdsForSitemap(5000)
      : [...feed.value.items].sort(byNewest).slice(0, 5000);

    for (const item of records) {
      const id = item.cveId ?? item.ghsaId ?? item.advisoryId ?? item.id;
      if (!id) continue;
      const loc = `${origin}/cve/${encodeURIComponent(String(id).toUpperCase())}`;
      if (seen.has(loc)) continue;
      seen.add(loc);
      urls.push({
        loc,
        lastmod: (item.modified ?? item.published ?? '').slice(0, 10) || undefined,
        priority: item.exploited ? '0.8' : '0.6',
        changefreq: 'weekly',
      });
    }

    const body = urls
      .map(
        (u) =>
          `<url><loc>${u.loc}</loc>${u.lastmod ? `<lastmod>${u.lastmod}</lastmod>` : ''}` +
          `<changefreq>${u.changefreq}</changefreq><priority>${u.priority}</priority></url>`,
      )
      .join('');

    res
      .type('application/xml')
      .set('Cache-Control', 'public, max-age=3600')
      .send(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${body}</urlset>`);
  } catch (error) {
    next(error);
  }
});

/** Old-style query links people may already have shared. */
router.get('/cve', (req, res) => {
  const id = String(req.query.id ?? '').trim();
  if (isCveId(id)) return res.redirect(301, `/cve/${encodeURIComponent(id.toUpperCase())}`);
  res.redirect(302, '/feed');
});

export default router;
