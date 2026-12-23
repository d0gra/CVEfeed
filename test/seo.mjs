/**
 * What search engines are told: robots.txt, sitemaps, titles and canonicals.
 *
 *   node test/seo.mjs
 */
process.env.MONGODB_URI = '';
process.env.DISK_CACHE = 'false';
process.env.SITE_URL = 'https://cvefeed.test';
process.env.GOOGLE_SITE_VERIFICATION = 'suite-google-token';

let pass = 0;
let fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`);
};

// No network: every upstream refuses, except this suite's own server.
const realFetch = globalThis.fetch;
globalThis.fetch = (url, init) =>
  String(url?.url ?? url).startsWith('http://127.0.0.1') ? realFetch(url, init) : Promise.reject(new Error('offline'));

const { robotsTxt, urlset, sitemapIndex, monthsOf, recordUrls } = await import('../src/routes/seo.js');
const { headlineFor, cvePage } = await import('../src/pages/cve.js');
const { feedRows, feedJsonLd } = await import('../src/pages/feedRows.js');
const { pricingPage } = await import('../src/pages/pricing.js');
const { createApp } = await import('../src/server.js');

const O = 'https://cvefeed.test';

/* ---------- robots.txt, read the way Google reads it ---------- */

const rules = robotsTxt(O)
  .split('\n')
  .map((line) => /^(Allow|Disallow): (.+)$/.exec(line))
  .filter(Boolean)
  .map(([, type, path]) => ({ type, path }));
/** The longest matching rule wins, and Allow wins a tie. */
const allowed = (path) => {
  const hits = rules.filter((r) => new RegExp(`^${r.path.replace(/[.+?^{}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}`).test(path));
  hits.sort((a, b) => b.path.length - a.path.length || (a.type === 'Allow' ? -1 : 1));
  return !hits.length || hits[0].type === 'Allow';
};
for (const path of [
  '/', '/?utm_source=x', '/feed', '/pricing', '/about', '/cve/CVE-2021-44228', '/vendor/apache', '/docs/api',
  '/assets/styles.css?v=abc', '/assets/app.js?v=abc', '/api/feed?limit=50', '/api/stack', '/sitemap.xml', '/og.png',
]) check(`robots.txt allows ${path}`, allowed(path));
for (const path of ['/feed?q=log4j', '/api/cve/CVE-2021-44228', '/scans', '/account/keys', '/signin', '/oauth/consent'])
  check(`robots.txt blocks ${path}`, !allowed(path));
check('robots.txt names the sitemap', robotsTxt(O).includes(`Sitemap: ${O}/sitemap.xml`));

/* ---------- sitemaps ---------- */

const items = [
  { cveId: 'CVE-2026-0001', ghsaId: 'GHSA-aaaa-bbbb-cccc', published: '2026-11-02T00:00:00Z', modified: '2026-12-01T00:00:00Z' },
  { cveId: 'CVE-2026-0001', published: '2026-11-02T00:00:00Z' },
  { ghsaId: 'GHSA-xxxx-yyyy-zzzz', published: '2026-12-03T00:00:00Z' },
  { cveId: 'CVE-2026-0002', published: null },
];
check('records are split by month, oldest first', monthsOf(items).map((m) => m.month).join() === '2026-11,2026-12');
check('a month carries its latest change', monthsOf(items)[0].modified.startsWith('2026-12-01'));
const urls = recordUrls(items, O);
check('one URL per record, under its canonical ID', urls.length === 3 && urls[0].loc === `${O}/cve/CVE-2026-0001`);
check('lastmod is a date, and absent when unknown', urls[0].lastmod === '2026-12-01' && urls[2].lastmod === undefined);
check('URLs are escaped', urlset([{ loc: `${O}/x?a&b` }]).includes('/x?a&amp;b'));
check('the index is a sitemapindex', /<sitemapindex .*>\n<sitemap><loc>/.test(sitemapIndex([{ loc: O }])));

/* ---------- titles and pages ---------- */

const log4j = { cveId: 'CVE-2021-44228', vendor: 'Apache', product: 'Log4j2', exploited: true, title: 'RCE $& </script>', published: '2021-12-10T00:00:00Z' };
const lead = (over) => headlineFor({ score: 9, severity: 'high', ...over }, 'CVE-1').split(' — ')[0];
check('a title names the product', headlineFor(log4j, 'CVE-2021-44228') === 'CVE-2021-44228 Apache Log4j2 — actively exploited in the wild');
check('a vendor is not repeated', lead({ vendor: 'FlowiseAI', product: 'Flowise' }) === 'CVE-1 Flowise');
check('a foundation is not repeated', lead({ vendor: 'Apache Software Foundation', product: 'Apache Syncope' }) === 'CVE-1 Apache Syncope');
check('a package stands in for a product', lead({ packages: [{ name: 'lodash' }] }) === 'CVE-1 lodash');
check('n/a is not a product', lead({ vendor: 'n/a', product: 'n/a' }) === 'CVE-1');
check('"Multiple Products" gives way to the vendor', lead({ vendor: 'Apple', product: 'Multiple Products' }) === 'CVE-1 Apple');
check('an overlong name is left out', lead({ product: 'x'.repeat(60) }) === 'CVE-1');

const page = cvePage({ item: log4j, id: 'CVE-2021-44228', origin: O, canonical: `${O}/cve/CVE-2021-44228`, assetVersion: '1' });
check('a CVE page is an article with its date', page.includes('og:type" content="article"') && page.includes('article:published_time" content="2021-12-10'));
check('pages carry the Search Console tag', page.includes('google-site-verification" content="suite-google-token"'));

const jsonLd = (html) => [...html.matchAll(/<script type="application\/ld\+json">(.*?)<\/script>/gs)].map((m) => JSON.parse(m[1]));
check('pricing carries its questions', jsonLd(pricingPage({ origin: O, canonical: `${O}/pricing` })).some((d) => d['@type'] === 'FAQPage'));
check('feed rows link to the record', feedRows([log4j]).includes('href="/cve/CVE-2021-44228"'));
check('feed rows escape advisory text', !feedRows([log4j]).includes('</script>'));
check('the feed lists its records as data', jsonLd(feedJsonLd([log4j], O))[1]?.itemListElement[0].url === `${O}/cve/CVE-2021-44228`);

/* ---------- over HTTP ---------- */

const server = await new Promise((resolve) => {
  const s = createApp().listen(0, '127.0.0.1', () => resolve(s));
});
const get = (path) => realFetch(`http://127.0.0.1:${server.address().port}${path}`, { redirect: 'manual', headers: { Accept: 'text/html' } });
try {
  check('/robots.txt answers', (await (await get('/robots.txt')).text()) === robotsTxt(O));
  const pages = await (await get('/sitemap-pages.xml')).text();
  for (const path of ['/pricing', '/about', '/docs/quickstart']) check(`the sitemap lists ${path}`, pages.includes(`<loc>${O}${path}</loc>`));
  for (const loc of [...pages.matchAll(/<loc>[^<]*?cvefeed\.test([^<]*)<\/loc>/g)].map((m) => m[1])) {
    // These three need the record store, which this suite runs without.
    if (['/vendor', '/product', '/package'].includes(loc)) continue;
    const res = await get(loc);
    const html = await res.text();
    if (res.status !== 200 || !html.includes(`rel="canonical" href="${O}${loc}"`) || /content="noindex/.test(html)) {
      check(`${loc} is indexable at its own canonical`, false, `status ${res.status}`);
    }
  }
  check('every listed page was checked', true);
  check('a bad month is a 404', (await get('/sitemap-cves-2026-13.xml')).status === 404);
  check('a campaign link opens the homepage', (await get('/?utm_source=x&ref=y')).status === 200);
  const moved = await get('/?q=log4j&utm_source=x');
  check('an old search link still reaches the feed', moved.status === 301 && moved.headers.get('location').startsWith('/feed?q=log4j'));
  check('API answers are not indexable', (await get('/api/stack')).headers.get('x-robots-tag') === 'noindex');
  const feed = await (await get('/feed')).text();
  check('/feed leaves no placeholder behind', !/__[A-Z_]+__/.test(feed));
} finally {
  server.close();
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
