/**
 * The audit's live failures, one regression each.
 *
 * Every case here was a confident wrong answer measured against production
 * (November 2026) before phase 0 of the v3 plan. Hermetic: no cluster, and the
 * network is replaced by saved real responses (test/fixtures/osv/*.json are
 * OSV's own records, fetched verbatim).
 *
 *   node test/regressions.mjs
 */
process.env.MONGODB_URI = '';

import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// The network below is fake. Without a private cache directory its failures
// would be persisted to .cache and served by a real local server afterwards.
process.env.DISK_CACHE_DIR = mkdtempSync(join(tmpdir(), 'cvefeed-regressions-'));

const fixture = (id) => JSON.parse(readFileSync(new URL(`./fixtures/osv/${id}.json`, import.meta.url), 'utf8'));

// OSV, answered from fixtures; everything else is a 404, so no test can
// quietly depend on a live service.
const OSV_IDS = {
  'npm|next': ['GHSA-f82v-jwr5-mffw'],
  'PyPI|flask': ['PYSEC-2023-62', 'GHSA-m2qf-hxjv-5gpq'],
  'Maven|org.apache.logging.log4j:log4j-core': ['GHSA-jfh8-c2jp-5v3q'],
};
globalThis.fetch = async (url, init = {}) => {
  const u = String(url);
  const json = (body, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  if (u.endsWith('/v1/querybatch')) {
    const { queries } = JSON.parse(init.body);
    return json({
      results: queries.map((q) => ({
        vulns: (OSV_IDS[`${q.package.ecosystem}|${q.package.name}`] ?? []).map((id) => ({ id })),
      })),
    });
  }
  const vuln = u.match(/\/v1\/vulns\/([^/?]+)$/);
  if (vuln) {
    try {
      return json(fixture(decodeURIComponent(vuln[1])));
    } catch {
      return json({ code: 5, message: 'not found' }, 404);
    }
  }
  return new Response('not stubbed', { status: 404 });
};

const { sortFor, upsertOp, buildFilter } = await import('../src/store/cveStore.js');
const { compare, fixFor, planUpgrade } = await import('../src/lib/versions.js');
const { readCoordinates } = await import('../src/lib/coordinates.js');
const { interpretQuery } = await import('../src/lib/queryTerms.js');
const { parseManifest } = await import('../src/lib/manifests.js');
const { fetchItems: nvdFetch, fetchAllPages } = await import('../src/sources/nvd.js');
const { sweepDependencies } = await import('../src/deps.js');
const { callTool } = await import('../src/mcp.js');
const { matchKind } = await import('../src/query.js');

let pass = 0;
let fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`);
};

/* ---------- search ranking: "nginx" opened with a WordPress plugin ---------- */
{
  const filter = buildFilter({ q: 'nginx' }, { mode: 'words' });
  const sort = sortFor({ q: 'nginx' }, filter);
  const keys = Object.keys(sort);
  check('a text search sorts by relevance first', keys[0] === 'relevance' && sort.relevance?.$meta === 'textScore', JSON.stringify(sort));
  check('the CVSS key no longer overwrites relevance', sort.score === -1 && sort.relevance?.$meta === 'textScore');
  check('an explicit sort is honoured', JSON.stringify(sortFor({ q: 'nginx', sort: 'newest' }, filter)) === '{"published":-1}');
}

/* ---------- one corpus: list_exploited saw 138 of 1,790 ---------- */
{
  const browse = JSON.stringify(buildFilter({ exploited: '1' }));
  check('a filter-only query searches the whole corpus', !browse.includes('outsideWindow'), browse);
  check('the dashboard window is opt-in', JSON.stringify(buildFilter({ scope: 'window' })).includes('outsideWindow'));
  const kev = JSON.stringify(buildFilter({ kevAddedAfter: '2026-11-01' }));
  check('KEV additions filter on the date CISA added them', kev.includes('kevAdded') && !kev.includes('"published"'));
}

/* ---------- upserts must never erase what is known ---------- */
{
  const kevOnly = {
    key: 'cve:CVE-2024-10441', id: 'CVE-2024-10441', cveId: 'CVE-2024-10441',
    title: 'Synology DSM Improper Encoding', score: null, scoreVersion: null, vector: null,
    severity: 'none', severityRank: 0, published: null, vendors: ['Synology'], packages: [],
    exploited: true, kev: { dateAdded: '2026-11-18T00:00:00.000Z' }, outsideWindow: true,
  };
  const { update } = upsertOp(kevOnly).updateOne;
  check('a source without a score does not null the stored one', !('score' in update.$set) && !('severity' in update.$set));
  check('no publication date is not written as null', !('published' in update.$set));
  check('names are unioned, not replaced', update.$addToSet?.vendors?.$each?.[0] === 'Synology');
  check('an empty list is not written at all', !('packages' in update.$set) && !update.$addToSet?.packages);
  check('history stays out of the dashboard window, on insert only', update.$setOnInsert.outsideWindow === true && !('outsideWindow' in update.$set));

  const notExploited = upsertOp({ key: 'k', id: 'x', exploited: false, score: 7.5, severity: 'high', severityRank: 3 }).updateOne.update;
  check('exploited is never lowered by a source that lacks it', !('exploited' in notExploited.$set));
  check('a known score is written with its severity', notExploited.$set.score === 7.5 && notExploited.$set.severity === 'high');

  const enriched = upsertOp({ key: 'k', id: 'x', title: 'NVD first sentence', description: 'NVD prose', score: 9.8, severity: 'critical', severityRank: 4, published: '2024-10-01T00:00:00.000Z' }, new Date(), { enrich: true }).updateOne.update;
  check('the KEV sweep adds the score and real publication date', enriched.$set.score === 9.8 && enriched.$set.published === '2024-10-01T00:00:00.000Z');
  check('the KEV sweep does not overwrite the title or prose', enriched.$setOnInsert.title === 'NVD first sentence' && !('title' in enriched.$set) && !('description' in enriched.$set));
}

/* ---------- NVD: 1,000 of 4,646, and the newest ones dropped ---------- */
{
  const calls = [];
  const fake = async (url) => {
    const start = Number(new URL(url).searchParams.get('startIndex'));
    calls.push(start);
    const n = Math.min(2000, 4646 - start);
    const vulnerabilities = Array.from({ length: n }, (_, i) => ({
      cve: { id: `CVE-2026-${100000 + start + i}`, published: '2026-11-20T00:00:00.000', lastModified: '2026-11-20T00:00:00.000', descriptions: [{ lang: 'en', value: 'A flaw.' }], metrics: {} },
    }));
    return { totalResults: 4646, resultsPerPage: n, vulnerabilities };
  };
  const result = await fetchAllPages({ pubStartDate: 'x' }, { fetch: fake, delay: 0, maxPages: 10 });
  check('every page is read, at 2,000 a page', result.complete && result.items.length === 4646 && calls.join(',') === '0,2000,4000', calls.join(','));

  const windows = [];
  const busy = async (url) => {
    const params = new URL(url).searchParams;
    const span = Date.parse(params.get('lastModEndDate') + 'Z') - Date.parse(params.get('lastModStartDate') + 'Z');
    windows.push(span);
    // 50,000 records over the full window, proportionally fewer over a shorter one.
    const total = Math.round(50_000 * (span / (windows[0] || span)));
    const start = Number(params.get('startIndex'));
    const n = Math.max(0, Math.min(2000, total - start));
    return { totalResults: total, resultsPerPage: n, vulnerabilities: Array.from({ length: n }, () => ({ cve: { id: 'CVE-2026-1', descriptions: [], metrics: {} } })) };
  };
  const now = new Date('2026-11-29T00:00:00Z');
  const inc = await nvdFetch({ since: '2026-11-01T00:00:00.000Z', fetch: busy, delay: 0, maxPages: 2, now });
  check('an over-full incremental window is narrowed, not cut short', inc.checkpoint && windows.length > 1 && windows.at(-1) < windows[0], `${windows.length} windows`);
  check('the checkpoint is the end of a window that was read completely', inc.checkpoint && Date.parse(inc.checkpoint) < now.getTime());
}

/* ---------- versions: downgrades and git hashes as upgrade targets ---------- */
{
  const next = fixture('GHSA-f82v-jwr5-mffw').affected.flatMap((a) => a.ranges);
  check('next@14.1.0 is fixed by 14.2.25, not 13.5.9', fixFor('npm', '14.1.0', next).fix === '14.2.25');
  check('next@13.4.0 is fixed by 13.5.9', fixFor('npm', '13.4.0', next).fix === '13.5.9');
  check('next@15.1.0 is fixed by 15.2.3', fixFor('npm', '15.1.0', next).fix === '15.2.3');
  check('a downgrade is never proposed', compare('npm', planUpgrade('npm', '14.1.0', [{ id: 'A', ranges: next }]).upgradeTo, '14.1.0') > 0);

  const lodashA = [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.19' }] }];
  const lodashB = [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }];
  const both = planUpgrade('npm', '4.17.15', [{ id: 'A', ranges: lodashA }, { id: 'B', ranges: lodashB }]);
  check('one version clears every advisory', both.upgradeTo === '4.17.21' && both.clears === 2);

  const axios = planUpgrade('npm', '0.21.0', [{ id: 'A', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.15.0' }] }] }]);
  check('0.21 -> 1.15 is flagged as a major bump', axios.majorBump === true);

  const unfixable = planUpgrade('npm', '1.0.0', [{ id: 'A', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { last_affected: '9.9.9' }] }] }]);
  check('an advisory with no fix says so instead of inventing one', unfixable.upgradeTo === null && unfixable.unfixed[0] === 'A');
}

/* ---------- the sweep end to end, against OSV's own records ---------- */
{
  const sweep = await sweepDependencies({
    packages: [
      { name: 'next', ecosystem: 'npm', version: '14.1.0' },
      { name: 'flask', ecosystem: 'PyPI', version: '1.0' },
      { name: 'org.apache.logging.log4j:log4j-core', ecosystem: 'Maven', version: '2.14.1' },
    ],
  });
  const row = (name) => sweep.upgrades?.find((u) => u.package.startsWith(name));
  check('next@14.1.0 -> 14.2.25 in the sweep', row('next@')?.upgradeTo === '14.2.25', JSON.stringify(row('next@')));
  check('flask is never told to upgrade to a commit hash', row('flask@')?.upgradeTo === '2.2.5', JSON.stringify(row('flask@')));
  check('log4j-core 2.14.1 is vulnerable and fixed by 2.15.0', row('org.apache.logging.log4j:log4j-core@')?.upgradeTo === '2.15.0');
  const json = JSON.stringify(sweep);
  check('no git hash appears anywhere in the answer', !/[0-9a-f]{40}/.test(json));
  check('every vulnerable package gets an upgrade row', sweep.upgrades?.length === sweep.vulnerablePackages);
}

/* ---------- inputs: Log4Shell-vulnerable log4j-core reported "clean" ---------- */
{
  const { accepted, rejected } = readCoordinates([
    { name: 'log4j-core', ecosystem: 'Maven', version: '2.14.1' },
    { name: 'lodash', ecosystem: 'npm', version: '^4.17.0' },
    { name: 'django', ecosystem: 'pypi', version: '3.2' },
    'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1',
    'npm:lodash@4.17.15',
  ]);
  check('a Maven name without groupId is rejected, not reported clean', rejected.some((r) => /groupId/.test(r.reason)));
  check('a version range is rejected with a reason', rejected.some((r) => r.input.includes('^4.17.0') && /range/.test(r.reason)));
  check('"pypi" is normalised to PyPI', accepted.some((p) => p.name === 'django' && p.ecosystem === 'PyPI'));
  check('purls are read, Maven groupId included', accepted.some((p) => p.name === 'org.apache.logging.log4j:log4j-core' && p.version === '2.14.1'));
  check('one bad item does not sink the others', accepted.length === 3 && rejected.length === 2);

  const req = parseManifest('flask==1.0\nrequests>=2.0\n', { type: 'requirements.txt' });
  check('requirements with >= are not called exact', req.exactVersions === false && req.packages.find((p) => p.name === 'requests')?.approximate === true);

  const tool = await callTool('check_dependencies', { packages: [{ name: 'log4j-core', ecosystem: 'Maven', version: '2.14.1' }] });
  check('the MCP tool explains a rejected package instead of answering clean', tool.isError && /groupId/.test(tool.content[0].text));
}

/* ---------- one bad record must not sink a source ---------- */
{
  const { toPlainText } = await import('../src/lib/text.js');
  check('an out-of-range numeric entity is left as written', toPlainText('A &#576460752303423500; B').includes('&#576460752303423500;'));
  const pages = await fetchAllPages({}, {
    fetch: async () => ({ totalResults: 2, resultsPerPage: 2, vulnerabilities: [
      { cve: { id: 'CVE-2026-2', descriptions: [{ lang: 'en', value: 'fine' }], metrics: {} } },
      { cve: null },
    ] }),
    delay: 0,
  });
  check('a malformed NVD record is skipped, the rest kept', pages.complete && pages.items.length === 1);
}

/* ---------- reading the question ---------- */
{
  const { query, interpretation } = interpretQuery({ q: 'critical vulnerabilities in langchain' });
  check('"critical vulnerabilities in langchain" searches langchain, critical only', query.q === 'langchain' && query.severity === 'critical');
  check('the interpretation is reported', interpretation?.filters?.severity?.[0] === 'critical');
  check('an explicit severity is not overridden', interpretQuery({ q: 'critical langchain', severity: 'high' }).query.severity === 'high');
  check('"low-code" is a name, not a rating', interpretQuery({ q: 'low-code platform' }).interpretation === null);

  const npmExpress = { packages: [{ name: 'express', ecosystem: 'npm' }], searchTerms: ['express'] };
  const outlook = { title: 'Outlook Express buffer overflow', searchTerms: ['outlook express'] };
  check('the npm package matches as a package', matchKind(npmExpress, 'express') === 'package');
  check('Outlook Express matches only as text', matchKind(outlook, 'express') === 'text');

  const nick = await callTool('get_cve', { id: 'Log4Shell' });
  check('a nickname passed as an id points at research, not "not in the window"', nick.isError && /research_vulnerability/.test(nick.content[0].text));
}

/* ---------- priority: a 10.0 whose deadline passed in October outranked one due today ---------- */
{
  const keys = Object.keys(sortFor({}, buildFilter({})));
  check('priority sorts exploited, then newest on KEV, then score', keys.join() === 'exploited,kevAdded,score,published', keys.join());

  const { comparators } = await import('../src/aggregate.js');
  const old10 = { id: 'old', exploited: true, kevAdded: '2026-10-29', score: 10, published: '2026-10-13' };
  const dueToday = { id: 'today', exploited: true, kevAdded: '2026-12-09', score: 9.8, published: '2026-12-08' };
  const unexploited = { id: 'none', exploited: false, kevAdded: null, score: 10, published: '2026-12-11' };
  const order = [unexploited, old10, dueToday].sort(comparators.priority).map((i) => i.id).join();
  check('the in-memory fallback orders the same way', order === 'today,old,none', order);
}

/* ---------- hubs: /package/lodash was a bare "no record for this identifier" ---------- */
{
  const { hubMissingPage } = await import('../src/pages/hubs.js');
  const match = { cveId: 'CVE-2021-23337', title: 'Command injection in lodash template', score: 7.2, severity: 'high', exploited: false };
  const page = hubMissingPage({ kind: 'package', name: 'lodash', matches: [match], total: 0, origin: 'https://x.test', canonical: 'https://x.test/package/lodash' });
  check('a package with no hub lists the records that mention it', page.includes('CVE-2021-23337'));
  check('and offers a version check for it', page.includes('/dependencies?pkg=lodash'));
  check('and does not call the name an identifier', !/identifier/.test(page));
  check('and stays out of the index', /noindex/.test(page));

  const vendor = hubMissingPage({ kind: 'vendor', name: 'Acme', matches: [], total: 1, origin: 'https://x.test', canonical: 'https://x.test/vendor/acme' });
  check('a vendor with one record says why there is no page', /Only one lists Acme/.test(vendor) && !vendor.includes('/dependencies?pkg='));
}

/* ---------- AI stack: "14 exploited" in a card above a table of 6 ---------- */
{
  const { stackCategoryPage } = await import('../src/pages/landing.js');
  const { STACK_CATEGORIES } = await import('../src/stack.js');
  const page = stackCategoryPage({
    category: STACK_CATEGORIES[0],
    items: [],
    stats: { total: 37, exploited: 2, bySeverity: { critical: 5 } },
    byStack: { [STACK_CATEGORIES[0].id]: 999 },
    origin: 'https://x.test',
    canonical: 'https://x.test/ai-stack/x',
  });
  const value = (label) => page.match(new RegExp(`${label}</div>\\s*<div class="stat-value[^"]*">([^<]+)<`))?.[1];
  check('a category counts its own window, not the all-time tab count', value('Disclosed') === '37', value('Disclosed'));
  check('exploited and critical cover the whole window, not only listed rows', value('Exploited in the wild') === '2' && value('Critical') === '5');
}

/* ---------- the product page at /, and the feed at /feed ---------- */
{
  const { homePage, HOME_FAQ } = await import('../src/pages/home.js');
  const { NAV } = await import('../src/pages/layout.js');
  const row = { cveId: 'CVE-2026-142748', vendor: 'Microsoft', product: '.NET Framework', title: 'Code injection', score: 9.8, severity: 'critical', exploited: true, kev: { dueDate: '2026-12-12' } };
  const needs = { cveId: 'CVE-2026-139934', vendor: 'Microsoft', product: 'Azure API Management', score: 9.8, severity: 'critical', exploited: true };
  const page = homePage({ top: [row], exploitedTotal: 176, needsPoc: [needs], generatedAt: '2026-12-12T06:00:00Z', origin: 'https://x.test', canonical: 'https://x.test/', assetVersion: 'v1' });
  const { TOOLS } = await import('../src/pages/agents.js');
  check('the MCP section gives the working endpoint and every real tool', page.includes('https://x.test/mcp') && page.includes('claude mcp add --transport http cvefeed') && TOOLS.every(([name]) => page.includes(`<code>${name}</code>`)));
  check('researchers are sent straight to the submit form of an exploited CVE with no public code', page.includes('href="/cve/CVE-2026-139934#poc-submit"') );
  check('the home page sends people to the feed', page.includes('href="/feed"'));
  check('counts stay in the data, not woven into the copy', page.includes('All 176 exploited') && !/<p class="home-(lede|body|cta-note)">[^<]*\d{2,}/.test(page));
  check('it shows the live top of the feed, linked to each record', page.includes('href="/cve/CVE-2026-142748"') && page.includes('06:00 UTC'));
  check('every screenshot and logo has alt text', [...page.matchAll(/<img\b[^>]*>/g)].every((m) => /\balt="[^"]+"/.test(m[0])));
  check('the main button creates an account and lands on Add a project', page.includes('href="/signin?next=%2Fscans%2Fnew"') && page.includes('data-when="out"'));
  check('the example workspace is labelled as an example', page.includes('Example workspace') && page.includes('An example workspace.'));
  check('it carries a share image and FAQ data', page.includes('https://x.test/og.png') && page.includes('"FAQPage"') && HOME_FAQ.length > 3);
  check('the feed tab points at /feed', NAV[0][0] === '/feed');
  const empty = homePage({ origin: 'https://x.test', canonical: 'https://x.test/' });
  check('with no live data it still renders, without an empty table or zero counts', !empty.includes('hm-live-table') && !empty.includes('home-bars') && !/\b0 (of|vulnerabilities)/.test(empty) && empty.includes('<h1') && empty.includes('/exploited'));

  // The 30-day KEV chart and the "due now" list are read from the exploited rows.
  const { kevSummary, dueSoonest } = await import('../src/routes/pages.js');
  const now = Date.parse('2026-12-19T09:00:00Z');
  const kevRow = (id, added, due, x = {}) => ({ cveId: id, kev: { dateAdded: added, dueDate: due }, exploitation: x });
  const rows = [
    kevRow('CVE-2026-10001', '2026-12-16', '2026-12-19', { weaponized: true, publicPoc: true }),
    kevRow('CVE-2026-10002', '2026-12-16', '2026-12-19', { publicPoc: true }),
    kevRow('CVE-2026-10003', '2026-12-16', '2026-12-19'),
    kevRow('CVE-2026-10004', '2026-12-18', '2026-12-21', { scannable: true }),
    kevRow('CVE-2026-10005', '2026-11-01', '2026-11-22', { publicPoc: true }),
  ];
  const k = kevSummary(rows, now);
  check('the chart covers 30 days ending today, and leaves out older additions', k.perDay.length === 30 && k.perDay[29].day === '2026-12-19' && k.total === 4);
  check('the peak day is the busiest one', k.peak.day === '2026-12-16' && k.peak.count === 3);
  check('the evidence split adds up to the total, strongest evidence first', k.split.module === 1 && k.split.code === 1 && k.split.template === 1 && k.split.none === 1);
  const soon = dueSoonest(rows, now).map((r) => r.cveId);
  check('due now: nearest deadline first, then the strongest exploit code, and nothing older than a week', soon.join() === 'CVE-2026-10001,CVE-2026-10002,CVE-2026-10003,CVE-2026-10004', soon);
  const withData = homePage({ top: [row], dueSoon: [row], kevMonth: k, exploitedTotal: 176, needsPoc: [needs], needsPocTotal: 29, origin: 'https://x.test', canonical: 'https://x.test/' });
  check('the data story states the feed total and the peak day', withData.includes('>4</p>') && withData.includes('3 of them on 16 Dec'));
  check('the researcher band counts every exploited CVE with no public code', withData.includes('29 exploited vulnerabilities have no public proof of concept'));
}

/* ---------- /pricing: Free and Enterprise ---------- */
{
  const { pricingPage } = await import('../src/pages/pricing.js');
  const { homePage } = await import('../src/pages/home.js');
  const { shellHeader } = await import('../src/pages/layout.js');
  const page = pricingPage({ canonical: 'https://x.test/pricing', assetVersion: 'v1' });
  check('pricing shows exactly the Free and Enterprise plans', page.includes('id="plan-free">Free<') && page.includes('id="plan-ent">Enterprise<') && (page.match(/class="price-plan[ "]/g) ?? []).length === 2);
  check('Talk to sales opens the Cal.com booking, with a plain link to it as well', page.includes('data-cal-link="cve.zerocrew.in/30min"') && page.includes('data-cal-namespace="30min"') && page.includes('href="https://cal.com/cve.zerocrew.in/30min"') && page.includes('/assets/cal.js?v=v1'));
  check('the header links to pricing', shellHeader('/feed').includes('href="/pricing"'));
  const home = homePage({ origin: 'https://x.test', canonical: 'https://x.test/' });
  const { supportedEcosystems } = await import('../src/pages/home.js');
  const { MANIFEST_TYPES } = await import('../src/lib/manifests.js');
  const eco = supportedEcosystems();
  check('the hero lists every lockfile the parser reads, grouped by ecosystem', eco.flatMap((e) => e.files).length === Object.keys(MANIFEST_TYPES).length && ['Python', 'Go', 'Rust'].every((l) => eco.some((e) => e.label === l)) && Object.keys(MANIFEST_TYPES).every((f) => home.includes(`<code>${f}</code>`)));
  check('the hero has a lockfile box that needs no account', home.includes('id="home-try-form"') && home.includes('/assets/homeTry.js') && home.includes('No account needed'));
  check('the open-source client is linked from the hero', home.includes('href="https://github.com/d0gra/cvefeed-client"') && home.includes('d0gra/cvefeed-client</strong>'));
  const unscored = homePage({ origin: 'https://x.test', canonical: 'https://x.test/', dueSoon: [{ cveId: 'CVE-2026-142119', vendor: 'ONLYOFFICE', product: 'Workspace', score: null, exploited: true, kev: { dueDate: '2026-12-18' } }] });
  check('a CVE NVD has not scored says so instead of a bare dash, and the source is named', unscored.includes('Not yet scored') && unscored.includes("CISA's Known Exploited Vulnerabilities catalog"));
  const { plausibleCveId, dueSoonest: due } = await import('../src/routes/pages.js');
  const at = Date.parse('2026-12-19T09:00:00Z');
  check('a malformed or future CVE ID never reaches the due-now list', plausibleCveId('CVE-2026-142119', at) && !plausibleCveId('CVE-2027-0001', at) && !plausibleCveId('CVE-2026-0000', at) && !plausibleCveId('CVE-XXXX-1234', at)
    && due([{ cveId: 'CVE-2099-12345', kev: { dateAdded: '2026-12-18', dueDate: '2026-12-21' } }, { cveId: 'CVE-2026-1234', kev: { dateAdded: '2026-12-18', dueDate: '2026-12-21' } }], at).map((r) => r.cveId).join() === 'CVE-2026-1234');
  const { shellHeader: header } = await import('../src/pages/layout.js');
  const hdr = header('/feed');
  check('the header has a menu button wired to the section nav', hdr.includes('class="nav-toggle" aria-controls="site-nav" aria-expanded="false"') && hdr.includes('id="site-nav"') && ['/pricing', '/docs', '/mcp'].every((h) => hdr.match(new RegExp(`id="site-nav"[^]*?class="nav-aux" href="${h}"`))));
  check('the homepage no longer calls the whole service free', !/free account|stay free|Is it free|\. Free, in the browser|Free live feed/i.test(home) && home.includes('href="/pricing"'));
}

console.log(`\n${pass}/${pass + fail} passed`);
process.exit(fail ? 1 : 0);
