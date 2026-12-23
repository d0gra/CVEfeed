/**
 * What crawlers are told: robots.txt and the sitemaps.
 *
 * /sitemap.xml is an index. A single file is capped at 50,000 URLs, and the
 * old one stopped at the newest 5,000 records, so nine in ten CVE pages were
 * never announced. Records are now split by the month they were published:
 * bounded, stable (a past month barely changes) and answerable from the
 * `published` index without paging through everything before it.
 */
import { Router } from 'express';
import { getFeed } from '../aggregate.js';
import { STACK_CATEGORIES } from '../stack.js';
import { hubNames, sitemapMonths, sitemapRecords } from '../store/cveStore.js';
import { docsPaths } from '../pages/docsSite.js';
import { escapeHtml, originFor } from '../pages/layout.js';
import { HUB_KINDS, slugFor } from '../pages/hubs.js';

const router = Router();

export const robotsTxt = (origin) =>
  [
    '# Everything is open to crawlers except what is listed here.',
    'User-agent: *',
    // Filtered views are the same records in a different order, and the query
    // space is unbounded. Only these: a blanket "Disallow: /*?" also matched
    // /assets/styles.css?v=..., so no crawler could load the CSS or scripts.
    '# Filtered feed views: endless reorderings of the same records.',
    'Disallow: /feed?',
    '# Private or per-visitor pages.',
    'Disallow: /oauth/',
    'Disallow: /signin',
    'Disallow: /scans',
    'Disallow: /account',
    '# The API, apart from the two reads /feed needs to render.',
    'Disallow: /api/',
    'Allow: /api/feed',
    'Allow: /api/stack',
    '',
    '# Content Signals (contentsignals.org): search engines may index and show',
    '# this site, agents may read it to answer a question, and it may not be',
    '# used to train models.',
    'Content-Signal: search=yes, ai-input=yes, ai-train=no',
    '',
    `Sitemap: ${origin}/sitemap.xml`,
    '',
  ].join('\n');

const day = (value) => /^\d{4}-\d{2}-\d{2}/.exec(String(value ?? ''))?.[0];
const NS = 'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"';

const entries = (tag, list) =>
  list
    .map(({ loc, lastmod }) => `<${tag}><loc>${escapeHtml(loc)}</loc>${lastmod ? `<lastmod>${lastmod}</lastmod>` : ''}</${tag}>`)
    .join('\n');

// No <priority> or <changefreq>: Google and Bing ignore both. lastmod is only
// given where the data has a real date.
export const urlset = (list) => `<?xml version="1.0" encoding="UTF-8"?>\n<urlset ${NS}>\n${entries('url', list)}\n</urlset>\n`;
export const sitemapIndex = (list) =>
  `<?xml version="1.0" encoding="UTF-8"?>\n<sitemapindex ${NS}>\n${entries('sitemap', list)}\n</sitemapindex>\n`;

const MONTH = /^\d{4}-(0[1-9]|1[0-2])$/;

/** [{ month, modified }], oldest first, for a feed held in memory. */
export function monthsOf(items) {
  const months = new Map();
  for (const item of items) {
    const month = String(item.published ?? '').slice(0, 7);
    if (!MONTH.test(month)) continue;
    const modified = String(item.modified ?? item.published);
    if (modified > (months.get(month) ?? '')) months.set(month, modified);
  }
  return [...months].map(([month, modified]) => ({ month, modified })).sort((a, b) => a.month.localeCompare(b.month));
}

/** One URL per record, under the identifier its page declares canonical. */
export function recordUrls(items, origin) {
  const seen = new Map();
  for (const item of items) {
    const id = item.cveId ?? item.ghsaId ?? item.advisoryId ?? item.id;
    if (!id) continue;
    const loc = `${origin}/cve/${encodeURIComponent(String(id).toUpperCase())}`;
    if (!seen.has(loc)) seen.set(loc, { loc, lastmod: day(item.modified ?? item.published) });
  }
  return [...seen.values()];
}

const STATIC_PATHS = [
  '/', '/feed', '/exploited', '/ai-stack', '/dependencies', '/vendor', '/product', '/package',
  '/mcp', '/pricing', '/earn', '/about', '/security', '/terms', '/privacy',
];

const sendXml = (res, body) => res.type('application/xml').set('Cache-Control', 'public, max-age=3600').send(body);

router.get('/robots.txt', (req, res) => {
  // An hour, so a correction is not held back by a day of caches.
  res.type('text/plain').set('Cache-Control', 'public, max-age=3600').send(robotsTxt(originFor(req)));
});

router.get('/sitemap.xml', async (req, res, next) => {
  try {
    const origin = originFor(req);
    const feed = await getFeed();
    const months = feed.value.stored ? await sitemapMonths() : monthsOf(feed.value.items ?? []);
    const names = await hubNames().catch(() => null);
    sendXml(
      res,
      sitemapIndex([
        { loc: `${origin}/sitemap-pages.xml` },
        ...(['vendors', 'products', 'packages'].some((k) => names?.[k]?.length) ? [{ loc: `${origin}/sitemap-names.xml` }] : []),
        ...(months ?? []).filter((m) => MONTH.test(m.month)).map((m) => ({ loc: `${origin}/sitemap-cves-${m.month}.xml`, lastmod: day(m.modified) })),
      ]),
    );
  } catch (error) {
    next(error);
  }
});

router.get('/sitemap-pages.xml', (req, res) => {
  const origin = originFor(req);
  const paths = new Set([...STATIC_PATHS, ...STACK_CATEGORIES.map((c) => `/ai-stack/${c.id}`), ...docsPaths({ origin, mcp: '' })]);
  sendXml(res, urlset([...paths].map((path) => ({ loc: `${origin}${path}` }))));
});

/** Vendor, product and package pages. */
router.get('/sitemap-names.xml', async (req, res, next) => {
  try {
    const origin = originFor(req);
    const names = await hubNames();
    const urls = new Map();
    for (const [kind, { path }] of Object.entries(HUB_KINDS)) {
      for (const entry of names?.[`${kind}s`] ?? []) {
        const loc = `${origin}/${path}/${slugFor(entry.value)}`;
        if (!urls.has(loc)) urls.set(loc, { loc, lastmod: day(entry.modified) });
      }
    }
    if (!urls.size) return next();
    sendXml(res, urlset([...urls.values()]));
  } catch (error) {
    next(error);
  }
});

router.get('/sitemap-cves-:month.xml', async (req, res, next) => {
  const { month } = req.params;
  if (!MONTH.test(month)) return next();
  try {
    const feed = await getFeed();
    const items = feed.value.stored
      ? await sitemapRecords(month)
      : (feed.value.items ?? []).filter((item) => String(item.published ?? '').startsWith(month));
    if (!items?.length) return next();
    sendXml(res, urlset(recordUrls(items, originFor(req))));
  } catch (error) {
    next(error);
  }
});

export default router;
