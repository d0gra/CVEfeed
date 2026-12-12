/**
 * Landing pages: the AI-stack overview, one page per category, and the
 * exploited list. These exist to be found - "vLLM CVE", "MCP server
 * vulnerability", "actively exploited CVEs" - and each one is a real list with
 * real content, not a doorway.
 */
import { breadcrumbJsonLd, escapeHtml, layout, truncate } from './layout.js';
import { STACK_CATEGORIES } from '../stack.js';
import {
  barCard, copyButton, daysUntil, deadlineHtml, epssCell, exploitPills, fmt, idOf, LIST_SCRIPT,
  pageHead, rowData, scoreCell, shortDate, statCards, vulnCell,
} from './rows.js';

const listJsonLd = (name, items) => ({
  '@context': 'https://schema.org',
  '@type': 'ItemList',
  name,
  numberOfItems: items.length,
  itemListElement: items.slice(0, 50).map((item, i) => ({
    '@type': 'ListItem',
    position: i + 1,
    url: `/cve/${encodeURIComponent(idOf(item))}`,
    name: `${idOf(item)}: ${truncate(item.title ?? '', 90)}`,
  })),
});

const SHORT_CAT = { inference: 'Inference', agents: 'Agents', mcp: 'MCP', retrieval: 'Retrieval', mlops: 'MLOps', runtime: 'Runtimes', apps: 'Apps' };

const isCritical = (i) => i.severity === 'critical';
const thisWeek = (i) => {
  const t = Date.parse(i.published ?? '');
  return Number.isFinite(t) && Date.now() - t < 7 * 86_400_000;
};

/* ---------- the AI stack ---------- */

export function stackIndexPage({ stats, stackStats, newest, exploitedItems = [], origin, canonical, assetVersion, exploited }) {
  const total = stats?.inStack ?? 0;
  const critical = stackStats?.bySeverity?.critical ?? 0;

  const perCat = (id) => exploitedItems.filter((i) => i.stack?.categories?.includes(id)).length;
  const ordered = [...STACK_CATEGORIES].sort((a, b) => (stats?.byStack?.[b.id] ?? 0) - (stats?.byStack?.[a.id] ?? 0));

  const cards = ordered
    .map((cat) => {
      const n = perCat(cat.id);
      const names = [...new Set(exploitedItems.filter((i) => i.stack?.categories?.includes(cat.id)).flatMap((i) => i.stack.subjects ?? []))].slice(0, 3);
      return `<a class="card card-pad cat-card" href="/ai-stack/${encodeURIComponent(cat.id)}">
        <div class="row between"><span class="cat-name">${escapeHtml(cat.name)}</span><span class="mono cat-count">${fmt(stats?.byStack?.[cat.id] ?? 0)}</span></div>
        <div class="cat-blurb">${escapeHtml(cat.blurb)}</div>
        <div class="row between cat-foot"><span class="faint small">${escapeHtml(names.join(', '))}</span>${
          n ? `<span class="pill pill-crit sm"><span class="dot dot-crit"></span>${n} exploited</span>` : '<span class="pill pill-quiet sm">None exploited</span>'
        }</div>
      </a>`;
    })
    .join('');

  const rows = exploitedItems
    .map(
      (item) => `<tr>
        <td>${scoreCell(item)}</td>
        <td>${vulnCell(item, { showStack: false })}</td>
        <td>${(item.stack?.categories ?? []).slice(0, 2).map((c) => `<a class="pill pill-ai sm" href="/ai-stack/${encodeURIComponent(c)}">${escapeHtml(SHORT_CAT[c] ?? c)}</a>`).join(' ')}</td>
        <td><span class="pill pill-crit"><span class="dot dot-crit"></span>In the wild</span></td>
        <td>${exploitPills(item, { inWild: false })}</td>
      </tr>`,
    )
    .join('');

  const body = `
  ${pageHead({
    crumbs: [['Feed', '/feed'], ['AI stack']],
    title: 'AI and agent stack',
    sub: 'Inference servers, agent frameworks, MCP servers, vector stores, MLOps and model runtimes: young code shipping fast, and the part of your stack attackers are watching most closely.',
    actions: copyButton('Copy API query', `curl "${origin}/api/feed?stack=any&days=0"`, 'API query copied'),
  })}
  ${statCards([
    ['Disclosures in the window', fmt(total), `across ${STACK_CATEGORIES.length} categories`],
    ['Exploited in the wild', fmt(exploited ?? 0), 'all on CISA KEV', 'crit', '/feed?stack=any&exploit=observed&days=0'],
    ['Critical', fmt(critical), 'CVSS 9.0 or higher', critical ? 'high' : ''],
    ['Newest', newest ? shortDate(newest.published) || '–' : '–', newest ? truncate(newest.title ?? '', 48) : 'Nothing yet', '', newest ? `/cve/${encodeURIComponent(idOf(newest))}` : ''],
  ])}

  <section class="sec">
    <div class="sec-head"><h2 class="sec-title">Categories</h2></div>
    <div class="cat-grid">
      ${cards}
      <div class="card card-pad cat-card method-card" id="method">
        <span class="cat-name">How records are classified</span>
        <div class="cat-blurb">By exact package and vendor names, not keywords. Searching descriptions for <code class="inline">ray</code> would match <em>array</em>, <code class="inline">dify</code> would match <em>modify</em>, and <code class="inline">agent</code> would match <em>user agent</em>.</div>
        <div class="cat-blurb">Exact package names from GitHub advisories and vendor names from CISA KEV and EUVD decide most records. Word-bounded prose is a fallback for the ones carrying neither, and ambiguous names require a qualifier.</div>
      </div>
    </div>
  </section>

  <section class="sec">
    <div class="sec-head"><h2 class="sec-title">Exploited in the AI stack</h2><a class="small" href="/exploited">All exploited →</a></div>
    ${
      rows
        ? `<div class="tablewrap scroll"><table class="t"><thead><tr><th>Score</th><th>Vulnerability</th><th>Component</th><th>Evidence</th><th>Exploit code</th></tr></thead><tbody>${rows}</tbody></table></div>`
        : '<div class="empty-box"><strong>Nothing in the AI stack is on CISA KEV right now</strong><p>That is a statement about observed exploitation, not about the software.</p></div>'
    }
  </section>

  <section class="sec">
    <div class="sec-head"><h2 class="sec-title">For agents</h2></div>
    <p class="prose">Agents read this through <a href="/mcp">the MCP endpoint</a>: ask <code class="inline">search_cves</code> with a <code class="inline">stack</code> filter, or <code class="inline">list_exploited</code> to get straight to what is burning.</p>
  </section>`;

  return layout({
    title: 'AI and agent stack vulnerabilities | cvefeed',
    description:
      'Current CVEs in inference servers, agent frameworks, MCP servers, vector stores and MLOps platforms, ranked by evidence of exploitation.',
    canonical,
    body,
    current: '/ai-stack',
    assetVersion,
    jsonLd: [breadcrumbJsonLd(origin, [['Feed', '/feed'], ['AI stack', '/ai-stack']])],
  });
}

export function stackCategoryPage({ category, items, stats, byStack = {}, origin, canonical, assetVersion }) {
  // Counted over the category's whole window, not just the rows listed: the
  // table stops at 200, and a card should not change meaning past that.
  const exploited = stats?.exploited ?? items.filter((i) => i.exploited).length;
  const critical = stats?.bySeverity?.critical ?? items.filter(isCritical).length;
  const week = items.filter(thisWeek).length;
  const disclosed = stats?.total ?? byStack[category.id] ?? items.length;

  const rows = items
    .map(
      (item) => `<tr ${rowData(item)}>
        <td>${scoreCell(item)}</td>
        <td>${vulnCell(item, { showStack: false })}</td>
        <td>${exploitPills(item)}</td>
        <td class="muted nowrap">${escapeHtml(shortDate(item.published))}</td>
      </tr>`,
    )
    .join('');

  const body = `
  ${pageHead({
    crumbs: [['Feed', '/feed'], ['AI stack', '/ai-stack'], [category.name]],
    title: escapeHtml(category.name),
    sub: `${escapeHtml(category.blurb)}. Every record links through to the merged CVE.`,
    actions: copyButton('Copy API query', `curl "${origin}/api/feed?stack=${category.id}&days=0"`, 'API query copied'),
  })}
  ${statCards([
    ['Disclosed', fmt(disclosed), items.length < disclosed ? `${fmt(items.length)} listed here` : 'in the current window'],
    ['Exploited in the wild', fmt(exploited), exploited ? 'on CISA KEV' : 'Nothing on CISA KEV yet', exploited ? 'crit' : ''],
    ['Critical', fmt(critical), 'CVSS 9.0 or higher', critical ? 'high' : ''],
    ['This week', fmt(week), 'new disclosures'],
  ])}

  <div class="tabs scroll-tabs" style="margin-top:28px">${STACK_CATEGORIES.map(
    (c) => `<a href="/ai-stack/${encodeURIComponent(c.id)}"${c.id === category.id ? ' class="on" aria-current="page"' : ''}>${escapeHtml(c.name)} <span class="n">${fmt(byStack[c.id] ?? 0)}</span></a>`,
  ).join('')}</div>

  <div class="list-bar">
    <input class="in" style="max-width:280px" type="search" placeholder="Filter by package or product" aria-label="Filter this list" data-list-text>
    <div class="seg" role="group" aria-label="Order">
      <button type="button" class="on" aria-pressed="true" data-list-sort="published">Newest</button>
      <button type="button" data-list-sort="score">Highest score</button>
      <button type="button" data-list-sort="exploit" data-list-filter="hascode">Has exploit code</button>
    </div>
  </div>

  ${
    items.length
      ? `<div class="tablewrap scroll"><table class="t" data-list data-sort="published" data-step="50"><thead><tr><th>Score</th><th>Vulnerability</th><th>Exploit</th><th>Published</th></tr></thead><tbody>${rows}</tbody></table></div>
        <div class="empty-box" data-list-empty hidden style="margin-top:12px"><strong>Nothing matches</strong><p>Clear the filter to see every record in ${escapeHtml(category.name)}.</p></div>
        <div class="pager"><span data-list-count></span><button type="button" class="btn2 sm" data-list-more hidden>Load more</button></div>
        ${LIST_SCRIPT}`
      : '<div class="empty-box"><strong>Nothing disclosed in this category right now</strong><p>That is a statement about the current window, not about the software.</p></div>'
  }
  <p class="small faint" style="margin-top:16px"><a href="/feed?stack=${encodeURIComponent(category.id)}">Open this in the feed</a> to filter further, or query it with <code class="inline">search_cves</code> over <a href="/mcp">MCP</a>.</p>`;

  return layout({
    title: `${category.name} CVEs | cvefeed`,
    // Never lowercase the category name: it turns "MCP & tool servers" into
    // "mcp & tool servers".
    description: truncate(
      `Current CVEs affecting ${category.name}: ${category.blurb}. ${items.length} disclosed now, ranked by evidence of exploitation.`,
      158,
    ),
    canonical,
    body,
    current: '/ai-stack',
    assetVersion,
    jsonLd: [
      breadcrumbJsonLd(origin, [['Feed', '/feed'], ['AI stack', '/ai-stack'], [category.name, `/ai-stack/${category.id}`]]),
      listJsonLd(`${category.name} vulnerabilities`, items),
    ],
  });
}

/* ---------- exploited ---------- */

/** Which deadline group a record falls in, and the order within the list. */
function deadlineGroup(item) {
  const n = daysUntil(item.kev?.dueDate);
  if (n === null) return ['none', 4, 1e9];
  if (n >= 0 && n <= 7) return ['soon', 0, n];
  if (n < 0 && n >= -30) return ['overdue', 1, -n];
  if (n > 7) return ['later', 2, n];
  return ['older', 3, -n];
}

const GROUP_LABEL = {
  soon: 'Due in the next 7 days',
  overdue: 'Past deadline in the last 30 days',
  later: 'Due later',
  older: 'Past deadline, more than 30 days ago',
  none: 'No federal deadline',
};

export function exploitedPage({ items, origin, canonical, assetVersion, inStack }) {
  const sorted = items
    .map((item) => ({ item, g: deadlineGroup(item) }))
    .sort((a, b) => a.g[1] - b.g[1] || a.g[2] - b.g[2] || (b.item.score ?? 0) - (a.item.score ?? 0));

  const counts = {};
  for (const { g } of sorted) counts[g[0]] = (counts[g[0]] ?? 0) + 1;

  const today = items.filter((i) => daysUntil(i.kev?.dueDate) === 0);
  const ransomware = items.filter((i) => i.kev?.ransomware).length;
  const stackItems = items.filter((i) => i.stack?.categories?.length);

  let lastGroup = '';
  const rows = sorted
    .map(({ item, g }, i) => {
      const head = g[0] !== lastGroup
        ? `<tr class="group-row" data-group="${g[0]}"><td class="group" colspan="6">${escapeHtml(GROUP_LABEL[g[0]])} · ${fmt(counts[g[0]])}</td></tr>`
        : '';
      lastGroup = g[0];
      return `${head}<tr ${rowData(item, { group: g[0], order: i })}>
        <td>${scoreCell(item)}</td>
        <td>${vulnCell(item)}</td>
        <td class="nowrap">${deadlineHtml(item)}</td>
        <td class="muted nowrap">${escapeHtml(shortDate(item.kev?.dateAdded) || '–')}</td>
        <td>${exploitPills(item, { inWild: false })}</td>
        <td class="r">${epssCell(item)}</td>
      </tr>`;
    })
    .join('');

  // The sidebar: who is being exploited, how bad, and what else is public.
  const vendorCounts = new Map();
  for (const item of items) {
    const v = (item.vendors ?? [])[0] ?? item.vendor;
    if (v) vendorCounts.set(v, (vendorCounts.get(v) ?? 0) + 1);
  }
  const topVendors = [...vendorCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8)
    .map(([v, n]) => [v, n, `/vendor/${encodeURIComponent(String(v).trim().toLowerCase())}`]);
  const sev = (s) => items.filter((i) => i.severity === s).length;
  const x = (k) => items.filter((i) => i.exploitation?.[k]).length;

  const body = `
  ${pageHead({
    crumbs: [['Feed', '/feed'], ['Exploited']],
    title: 'Exploited in the wild',
    sub: "Every CVE in CISA's Known Exploited Vulnerabilities catalog for the current window, ordered by the federal deadline: the date an auditor will ask about.",
    actions: `${copyButton('Subscribe via API', `curl "${origin}/api/feed?exploited=1&sort=kevAdded&days=0"`, 'API query copied')}<button type="button" class="btn2" data-list-export="cvefeed-exploited">Export CSV</button>`,
  })}
  ${statCards([
    ['Due today', fmt(today.length), today.slice(0, 2).map((i) => i.product || i.vendor || idOf(i)).join(', ') || 'Nothing due today', today.length ? 'crit' : ''],
    ['Due in 7 days', fmt(counts.soon ?? 0), 'Including today', counts.soon ? 'high' : ''],
    ['Past deadline, last 30 days', fmt(counts.overdue ?? 0), 'Still worth checking'],
    ['Known ransomware use', fmt(ransomware), `of ${fmt(items.length)} exploited`],
    ['In the AI stack', fmt(inStack ?? stackItems.length), [...new Set(stackItems.flatMap((i) => i.stack.subjects ?? []))].slice(0, 4).join(', ') || 'None right now', 'ai', '/ai-stack'],
  ])}

  <div class="split">
    <section>
      <div class="list-bar">
        <div class="tabs flush">
          <a href="#" class="on" data-list-sort="due">By deadline</a>
          <a href="#" data-list-sort="added">Recently added</a>
          <a href="#" data-list-sort="score">Highest score</a>
          <a href="#" data-list-sort="due" data-list-filter="ransomware">Ransomware <span class="n">${fmt(ransomware)}</span></a>
          <a href="#" data-list-sort="due" data-list-filter="ai">AI stack <span class="n">${fmt(stackItems.length)}</span></a>
        </div>
        <input class="in" style="max-width:260px" type="search" placeholder="Filter by vendor or product" aria-label="Filter this list" data-list-text>
      </div>
      ${
        items.length
          ? `<div class="tablewrap scroll"><table class="t" data-list data-sort="due" data-step="50"><thead><tr><th>Score</th><th>Vulnerability</th><th>Federal deadline</th><th>Added</th><th>Exploit code</th><th class="r">EPSS</th></tr></thead><tbody>${rows}</tbody></table></div>
            <div class="empty-box" data-list-empty hidden style="margin-top:12px"><strong>Nothing matches</strong><p>Clear the filter to see the whole list.</p></div>
            <div class="pager"><span data-list-count></span><button type="button" class="btn2 sm" data-list-more hidden>Load more</button></div>
            ${LIST_SCRIPT}`
          : '<div class="empty-box"><strong>Nothing in the current window</strong><p>CISA has not added anything recently.</p></div>'
      }
      <p class="small faint" style="margin-top:16px">Absence from this list means exploitation has not been observed, not that a vulnerability is safe. <a href="/feed">Feed</a> has everything else.</p>
    </section>
    <aside class="side right">
      ${barCard('Most exploited vendors', topVendors)}
      ${barCard('Severity of what is exploited', [
        ['Critical', sev('critical'), '/feed?exploit=observed&severity=critical&days=0', 'var(--crit)'],
        ['High', sev('high'), '/feed?exploit=observed&severity=high&days=0', 'var(--high)'],
        ['Medium', sev('medium'), '/feed?exploit=observed&severity=medium&days=0', 'var(--med)'],
        ['Low', sev('low'), '/feed?exploit=observed&severity=low&days=0', 'var(--low)'],
      ].filter(([, n]) => n))}
      ${barCard('Exploit code also public', [
        ['Metasploit', x('weaponized'), '', 'var(--high)'],
        ['Exploit-DB', x('publicExploit'), '', 'var(--high)'],
        ['Public PoC', x('publicPoc'), '', 'var(--med)'],
        ['Nuclei', x('scannable'), '', 'var(--faint)'],
      ].filter(([, n]) => n))}
    </aside>
  </div>`;

  return layout({
    title: 'Actively exploited vulnerabilities | cvefeed',
    description:
      'Vulnerabilities confirmed exploited in the wild, from the CISA KEV catalog, ordered by federal remediation deadline, with exploit code, CVSS and EPSS.',
    canonical,
    body,
    current: '/exploited',
    assetVersion,
    jsonLd: [
      breadcrumbJsonLd(origin, [['Feed', '/feed'], ['Exploited', '/exploited']]),
      listJsonLd('Actively exploited vulnerabilities', items),
    ],
  });
}

/** A real 404, so unknown paths are not indexable copies of the dashboard. */
export function missingPage({ canonical, assetVersion, path }) {
  return layout({
    title: 'Page not found | cvefeed',
    description: 'No page at this address.',
    canonical,
    noindex: true,
    assetVersion,
    width: 'narrow',
    body: `<div class="lost">
      <span class="pill">404</span>
      <h1 class="page-title" style="margin-top:12px">Nothing at this address</h1>
      <p class="page-sub">No page at <code class="inline">${escapeHtml(path)}</code>. If you were after a vulnerability, a vendor or a package, search for it.</p>
      <div class="row" style="gap:10px;margin-top:20px;flex-wrap:wrap">
        <button type="button" class="btn" data-palette-open>Search</button>
        <a class="btn2" href="/feed">Back to the feed</a>
        <a class="btn2" href="/exploited">Exploited</a>
        <a class="btn2" href="/ai-stack">AI stack</a>
        <a class="btn2" href="/mcp">API &amp; MCP</a>
      </div>
    </div>`,
  });
}
