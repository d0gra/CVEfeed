/**
 * One page per vendor, product and package.
 *
 * These exist because "microsoft vulnerabilities" and "log4j cve" are asked
 * far more often than any single CVE identifier, and until the registers'
 * structured names were kept rather than flattened into prose there was
 * nothing to build such a page from.
 *
 * They are also the fix for crawl depth. The site has thousands of CVE pages
 * reachable only from a sitemap and a client-rendered dashboard; a hub per
 * name gives every one of them a real, topical link from a page that is
 * itself worth indexing.
 *
 * The line this must not cross is the one between an aggregation and a
 * doorway. A hub is only generated for a name that appears on more than one
 * record, it lists those records in full, and it says plainly what it does
 * and does not cover. A page per one-off name would be the mass-produced,
 * answers-nothing surface that search engines demote whole domains for.
 */
import { breadcrumbJsonLd, escapeHtml, layout, truncate } from './layout.js';
import {
  barCard, copyButton, daysUntil, deadlineHtml, exploitPills, fmt, idOf, LIST_SCRIPT,
  pageHead, rowData, scoreCell, statCards, vulnCell,
} from './rows.js';

const KINDS = {
  vendor: {
    path: 'vendor',
    label: 'Vendor',
    plural: 'vendors',
    // What the page claims to be about, in the words people search with.
    heading: (name) => `${name} vulnerabilities`,
    lede: (name) =>
      `Every vulnerability this feed holds for ${name}, ordered by what warrants attention first — exploited in the wild, newest on CISA KEV first, then CVSS, then recency.`,
  },
  product: {
    path: 'product',
    label: 'Product',
    plural: 'products',
    heading: (name) => `${name} vulnerabilities and CVEs`,
    lede: (name) =>
      `Known vulnerabilities affecting ${name}, with exploit availability attached to each one, so you can tell a flaw someone has written code for from one nobody has.`,
  },
  package: {
    path: 'package',
    label: 'Package',
    plural: 'packages',
    heading: (name) => `${name} package vulnerabilities`,
    lede: (name) =>
      `Advisories affecting the ${name} package. A list cannot tell you whether <em>your</em> installed version is affected — the dependency check can.`,
  },
};

/** A name becomes a URL segment; the lookup back is case-insensitive. */
export const slugFor = (value) => encodeURIComponent(String(value).trim().toLowerCase());

export const hubPath = (kind, value) => `/${KINDS[kind].path}/${slugFor(value)}`;

const evidencePill = (item) =>
  item.exploited
    ? '<span class="pill pill-crit"><span class="dot dot-crit"></span>In the wild</span>'
    : '<span class="pill pill-quiet">Not on KEV</span>';

/**
 * One hub.
 *
 * `total` is the real count and `items` the page of them actually rendered,
 * so a hub never implies it is showing more than it is.
 */
export function hubPage({ kind, name, items, total, origin, canonical, assetVersion, related = [] }) {
  const spec = KINDS[kind];
  const exploited = items.filter((i) => i.exploited).length;
  const withCode = items.filter((i) => i.exploitation?.weaponized || i.exploitation?.publicExploit || i.exploitation?.publicPoc || i.exploitation?.scannable).length;
  const critical = items.filter((i) => i.severity === 'critical').length;
  const dueSoon = items
    .map((i) => ({ i, n: daysUntil(i.kev?.dueDate) }))
    .filter(({ n }) => n !== null && n >= 0 && n <= 7)
    .sort((a, b) => a.n - b.n);

  const products = new Map();
  for (const item of items) {
    const names = kind === 'package' ? (item.packages ?? []).map((p) => p.ecosystem).filter(Boolean) : item.products ?? [];
    for (const p of new Set(names)) products.set(p, (products.get(p) ?? 0) + 1);
  }
  const productBars = [...products.entries()]
    .filter(([p]) => p.toLowerCase() !== name.toLowerCase())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([p, n]) => [p, n, kind === 'package' ? '' : hubPath('product', p)]);

  const rows = items
    .map(
      (item, i) => `<tr ${rowData(item, { order: i })}>
        <td>${scoreCell(item)}</td>
        <td>${vulnCell(item)}</td>
        <td>${evidencePill(item)}</td>
        <td>${exploitPills(item, { inWild: false })}</td>
        <td class="nowrap">${deadlineHtml(item)}</td>
      </tr>`,
    )
    .join('');

  const initial = name.trim().charAt(0).toUpperCase();
  const apiQuery = `curl "${origin}/api/feed?q=${encodeURIComponent(name)}&days=0"`;

  const body = `
  <nav class="crumbs" aria-label="Breadcrumb"><a href="/feed">Feed</a><span>/</span><a href="/${spec.path}">${spec.label}s</a><span>/</span><span>${escapeHtml(name)}</span></nav>
  <div class="row" style="gap:16px;align-items:flex-start">
    <span class="hub-mark" aria-hidden="true">${escapeHtml(initial)}</span>
    <div class="grow">${pageHead({
      title: escapeHtml(spec.heading(name)),
      sub: spec.lede(escapeHtml(name)),
      actions: copyButton('Copy API query', apiQuery, 'API query copied'),
    })}</div>
  </div>
  ${statCards([
    ['Records', fmt(total), kind === 'package' ? `${spec.label.toLowerCase()} advisories` : products.size ? `across ${fmt(products.size)} ${products.size === 1 ? 'product' : 'products'}` : ''],
    ['Exploited in the wild', fmt(exploited), exploited ? 'on CISA KEV' : 'Nothing on CISA KEV', exploited ? 'crit' : ''],
    ['Public exploit code', fmt(withCode), 'PoC, Metasploit or Nuclei', withCode ? 'high' : ''],
    ['Due this week', fmt(dueSoon.length), dueSoon.length ? `${dueSoon[0].i.product || idOf(dueSoon[0].i)} · ${dueSoon[0].n === 0 ? 'today' : `in ${dueSoon[0].n} days`}` : 'No federal deadlines'],
  ])}

  ${
    kind === 'package'
      ? `<div class="caveat info" style="margin-top:20px">This lists advisories for the package. Only a version check can tell you whether yours is affected. <a href="/dependencies?pkg=${slugFor(name)}">Check a version →</a></div>`
      : ''
  }

  <div class="split">
    <section>
      <div class="list-bar">
        <div class="tabs flush">
          <a href="#" class="on" data-list-sort="">All <span class="n">${fmt(items.length)}</span></a>
          <a href="#" data-list-filter="inwild">Exploited <span class="n">${fmt(exploited)}</span></a>
          <a href="#" data-list-filter="hascode">Public exploit <span class="n">${fmt(items.filter((i) => i.exploitation?.weaponized || i.exploitation?.publicExploit || i.exploitation?.publicPoc).length)}</span></a>
          <a href="#" data-list-filter="critical">Critical <span class="n">${fmt(critical)}</span></a>
        </div>
        <div class="seg" role="group" aria-label="Order">
          <button type="button" class="on" aria-pressed="true" data-list-sort="priority">Priority</button>
          <button type="button" data-list-sort="score">Highest score</button>
          <button type="button" data-list-sort="published">Newest</button>
        </div>
      </div>
      ${
        items.length
          ? `<div class="tablewrap scroll"><table class="t" data-list data-sort="priority" data-step="30"><thead><tr><th>Score</th><th>Vulnerability</th><th>Evidence</th><th>Exploit code</th><th>Deadline</th></tr></thead><tbody>${rows}</tbody></table></div>
            <div class="empty-box" data-list-empty hidden style="margin-top:12px"><strong>Nothing in this view</strong><p>Switch to All to see every record listed here.</p></div>
            <div class="pager"><span data-list-count></span><button type="button" class="btn2 sm" data-list-more hidden>Load more</button></div>
            ${LIST_SCRIPT}`
          : '<div class="empty-box"><strong>Nothing currently tracked</strong></div>'
      }
      ${
        total > items.length
          ? `<p class="small faint" style="margin-top:12px">These are the ${fmt(items.length)} that warrant attention first, of ${fmt(total)}. <a href="/feed?q=${slugFor(name)}&amp;days=0">Search the feed for ${escapeHtml(name)}</a> for the rest.</p>`
          : ''
      }
      <div class="caveat info" style="margin-top:20px">This feed accumulates forward from the day it started storing records, and a name search that finds nothing here is also looked up at the registers directly. It is a reading view, not a substitute for the vendor's own advisory, and absence from this page is not a statement that ${escapeHtml(name)} is free of vulnerabilities.</div>
    </section>
    <aside class="side right">
      ${barCard(kind === 'package' ? 'Ecosystems' : 'Products', productBars)}
      <div class="card card-pad"><div class="lbl">Watch this ${escapeHtml(spec.label.toLowerCase())}</div>
        <p class="small muted" style="margin:8px 0 10px">Poll the feed for new records that name ${escapeHtml(name)}.</p>
        <pre class="code wrap">${escapeHtml(apiQuery)}</pre>
        <a class="small" style="display:inline-block;margin-top:10px" href="/mcp">Or ask an agent over MCP →</a>
      </div>
      ${
        related.length
          ? `<div class="card card-pad"><div class="lbl">Other ${escapeHtml(spec.plural)}</div><div class="linkrow">${related
              .slice(0, 16)
              .map((r) => `<a class="chip" href="${hubPath(kind, r.value)}">${escapeHtml(r.value)}</a>`)
              .join('')}</div></div>`
          : ''
      }
    </aside>
  </div>`;

  const listed = items.slice(0, 50);

  return layout({
    title: `${spec.heading(name)} — ${total} known | cvefeed`,
    description: truncate(
      `${total} known ${name} ${total === 1 ? 'vulnerability' : 'vulnerabilities'}` +
        `${exploited ? `, ${exploited} actively exploited` : ''}` +
        `${withCode ? `, ${withCode} with public exploit code` : ''}. ` +
        'Ranked by exploitation, with exploit availability, CVSS and EPSS on every record.',
      158,
    ),
    canonical,
    body,
    current: '/vendor',
    assetVersion,
    jsonLd: [
      breadcrumbJsonLd(origin, [
        ['Feed', '/feed'],
        [`${spec.label}s`, `/${spec.path}`],
        [name, hubPath(kind, name)],
      ]),
      {
        '@context': 'https://schema.org',
        '@type': 'ItemList',
        name: spec.heading(name),
        numberOfItems: total,
        itemListElement: listed.map((item, i) => ({
          '@type': 'ListItem',
          position: i + 1,
          url: `${origin}/cve/${encodeURIComponent(item.cveId ?? item.id)}`,
          name: `${item.cveId ?? item.id}: ${truncate(item.title ?? '', 90)}`,
        })),
      },
    ],
  });
}

/**
 * A name with no hub of its own.
 *
 * Hubs need two records that carry the name as a structured field, and most
 * records only have one source's fields: lodash has twenty NVD records and no
 * package coordinates on any of them. A bare "no record for this identifier"
 * was wrong for a name and left the visitor nowhere, so this lists what does
 * mention it and, for a package, points at the check that can actually
 * answer. Served as a 404 and noindex: there is still no page here to rank.
 */
export function hubMissingPage({ kind, name, matches = [], total = 0, origin, canonical, assetVersion }) {
  const spec = KINDS[kind];
  const what = spec.label.toLowerCase();
  const n = matches.length;
  const pkgQuery = new URLSearchParams({ pkg: name }).toString();
  const searchHref = `/feed?${new URLSearchParams({ q: name, days: '0' })}`;

  const why =
    total === 1
      ? `A ${what} gets a page once two or more records list it as the ${what}. Only one lists ${escapeHtml(name)}.`
      : `A ${what} gets a page once two or more records list it as the ${what}. None list ${escapeHtml(name)} that way.`;
  const lede = n
    ? `${why} ${n === 1 ? 'One record mentions' : `${fmt(n)} records mention`} it, below.`
    : `${why} Nothing in the feed mentions it either.`;

  const rows = matches
    .map(
      (item, i) => `<tr ${rowData(item, { order: i })}>
        <td>${scoreCell(item)}</td>
        <td>${vulnCell(item)}</td>
        <td>${evidencePill(item)}</td>
        <td>${exploitPills(item, { inWild: false })}</td>
      </tr>`,
    )
    .join('');

  const versionCard =
    kind === 'package'
      ? `<div class="card card-pad"><div class="lbl">Check a version</div>
          <p class="small muted" style="margin:8px 0 12px">The dependency check asks OSV.dev for every advisory against ${escapeHtml(name)}, not only the ones in this feed, and orders them by exploit code.</p>
          <a class="btn" href="/dependencies?${pkgQuery}">Check ${escapeHtml(name)} by version</a></div>`
      : '';

  const body = `
  <nav class="crumbs" aria-label="Breadcrumb"><a href="/feed">Feed</a><span>/</span><a href="/${spec.path}">${spec.label}s</a><span>/</span><span>${escapeHtml(name)}</span></nav>
  ${pageHead({
    title: n ? `${escapeHtml(name)} has records, but no ${what} page` : `No ${what} page for ${escapeHtml(name)}`,
    sub: lede,
  })}
  <div class="split" style="margin-top:24px">
    <section>
      ${
        n
          ? `<div class="sec-head"><h2 class="sec-title">Records that mention ${escapeHtml(name)}</h2><a class="small" href="${searchHref}">Search all →</a></div>
             <div class="tablewrap scroll"><table class="t" data-list data-sort="priority" data-step="30"><thead><tr><th>Score</th><th>Vulnerability</th><th>Evidence</th><th>Exploit code</th></tr></thead><tbody>${rows}</tbody></table></div>`
          : `<div class="empty-box"><strong>Nothing mentions ${escapeHtml(name)}</strong><p>Check the spelling, or search the feed for part of the name.</p></div>`
      }
      <div class="row" style="gap:10px;margin-top:20px;flex-wrap:wrap">
        <a class="btn2" href="${searchHref}">Search the feed</a>
        <a class="btn2" href="/${spec.path}">All ${escapeHtml(spec.plural)}</a>
      </div>
    </section>
    ${versionCard ? `<aside class="side right">${versionCard}</aside>` : ''}
  </div>
  ${n ? LIST_SCRIPT : ''}`;

  return layout({
    title: `${name}: no ${what} page | cvefeed`,
    description: `${name} has no ${what} page on cvefeed. Records that mention it, and how to check it.`,
    canonical,
    body,
    noindex: true,
    current: '/vendor',
    assetVersion,
  });
}

/** The directory: every hub of one kind, so they are reachable without a sitemap. */
export function hubIndexPage({ kind, names, origin, canonical, assetVersion, unavailable = false }) {
  const spec = KINDS[kind];
  const max = Math.max(1, ...names.map((n) => n.count));

  const rows = names
    .map(
      (n, i) => `<tr data-id="${escapeHtml(n.value)}" data-title="${escapeHtml(n.value)}" data-score="" data-count="${n.count}" data-order="${i}" data-text="${escapeHtml(String(n.value).toLowerCase())}">
        <td class="mono faint" style="width:56px">${i + 1}</td>
        <td><a href="${hubPath(kind, n.value)}">${escapeHtml(n.value)}</a></td>
        <td style="width:40%"><div class="row" style="gap:10px"><span class="meter grow"><i style="width:${Math.max(2, Math.round((n.count / max) * 100))}%"></i></span><span class="mono small" style="min-width:48px;text-align:right">${fmt(n.count)}</span></div></td>
      </tr>`,
    )
    .join('');

  const body = `
  ${pageHead({
    crumbs: [['Feed', '/feed'], [`${spec.label}s`]],
    title: 'Vendors, products and packages',
    sub: 'Every vendor, product and package the feed holds more than one record for. Names on a single record do not get a page of their own: there would be nothing on it worth reading.',
  })}
  <section style="margin-top:24px">
    <div class="list-bar">
      <div class="tabs flush">${Object.values(KINDS)
        .map((k) => `<a href="/${k.path}"${k.path === spec.path ? ' class="on" aria-current="page"' : ''}>${escapeHtml(k.label)}s</a>`)
        .join('')}</div>
      <div class="row" style="gap:10px">
        <input class="in" style="width:240px" type="search" placeholder="Filter ${escapeHtml(spec.plural)}" aria-label="Filter ${escapeHtml(spec.plural)}" data-list-text>
        <div class="seg" role="group" aria-label="Order">
          <button type="button" class="on" aria-pressed="true" data-list-sort="count">Most records</button>
          <button type="button" data-list-sort="name">A–Z</button>
        </div>
      </div>
    </div>
    ${
      names.length
        ? `<div class="tablewrap"><table class="t" data-list data-sort="count" data-step="100"><thead><tr><th>#</th><th>${escapeHtml(spec.label)}</th><th>Records</th></tr></thead><tbody>${rows}</tbody></table></div>
          <div class="empty-box" data-list-empty hidden style="margin-top:12px"><strong>No ${escapeHtml(spec.plural)} match</strong><p>Try fewer letters, or search everything with ⌘K.</p></div>
          <div class="pager"><span data-list-count></span><button type="button" class="btn2 sm" data-list-more hidden>Show more</button></div>
          ${LIST_SCRIPT}`
        : unavailable
          ? `<div class="empty-box"><strong>The directory is not available on this server</strong><p>It is built from the record store, which this server is running without. <button type="button" class="filter-more" data-palette-open>Search with ⌘K</button> or browse the <a href="/feed">feed</a>.</p></div>`
          : `<div class="empty-box"><strong>No ${escapeHtml(spec.plural)} yet</strong><p>The directory fills in as records are stored.</p></div>`
    }
  </section>`;

  return layout({
    title: `Vulnerabilities by ${spec.label.toLowerCase()} | cvefeed`,
    description: `Browse known vulnerabilities by ${spec.label.toLowerCase()} — ${names.length} tracked, each with exploit availability, CVSS and EPSS, ranked by what attackers are using.`,
    canonical,
    body,
    current: '/vendor',
    assetVersion,
    jsonLd: [breadcrumbJsonLd(origin, [['Feed', '/feed'], [`${spec.label}s`, `/${spec.path}`]])],
  });
}

export const HUB_KINDS = KINDS;
export default { hubPage, hubIndexPage, hubPath, slugFor, HUB_KINDS };
