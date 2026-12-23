/**
 * The shared chrome for server-rendered pages.
 *
 * These pages exist because the dashboard is client-rendered: useful to a
 * person, invisible to a crawler and to anything that reads HTML rather than
 * running it. Every page here is complete in its markup, needs no JavaScript
 * to be read, and carries the metadata that makes it worth indexing.
 */
import config from '../config.js';

export const escapeHtml = (value) =>
  String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

/** JSON-LD goes in a script tag, where `</script>` in a string would end it. */
export const jsonLdScript = (data) =>
  `<script type="application/ld+json">${JSON.stringify(data).replace(/</g, '\\u003c')}</script>`;

export const SITE_NAME = 'cvefeed';

/** The public source and its issue tracker: the contact route that always exists. */
export const REPO_URL = 'https://github.com/d0gra/CVEfeed';
export const ISSUES_URL = `${REPO_URL}/issues`;

/** Trust SITE_URL when set; otherwise believe the request, which dev needs. */
export function originFor(req) {
  if (config.siteUrl) return config.siteUrl;
  return `${req.protocol}://${req.get('host')}`;
}

export const truncate = (text, max = 155) => {
  const clean = String(text ?? '').replace(/\s+/g, ' ').trim();
  if (clean.length <= max) return clean;
  return `${clean.slice(0, max - 1).replace(/[\s,;:.-]+\S*$/, '')}…`;
};

/**
 * The places people work, on the left. The developer surface sits apart on
 * the right, beside search and the account, where products put docs; the
 * payout guide (/earn) is a reference page and lives in the footer.
 * public/index.html carries the same markup for the home page.
 */
export const NAV = [
  ['/feed', 'Feed'],
  ['/exploited', 'Exploited'],
  ['/ai-stack', 'AI stack'],
  ['/vendor', 'Vendors'],
];

/** Ways into the corpus besides the feed itself, grouped under one menu. */
export const EXPLORE_LINKS = [
  ['/exploited', 'Exploited', 'Known to be used in attacks, newest first'],
  ['/ai-stack', 'AI stack', 'Model servers, agent frameworks, MCP'],
  ['/vendor', 'Vendors', 'Every vendor and product, by exposure'],
];

/**
 * Everything for builders, in one menu instead of four links across the bar:
 * the docs, the API, MCP, CI, and the no-account lockfile check.
 */
export const DEV_LINKS = [
  ['/docs', 'Documentation', 'Guides, concepts and quickstart'],
  ['/docs/api', 'API reference', 'REST endpoints with examples'],
  ['/mcp', 'MCP for AI agents', 'Connect Claude, Cursor and others'],
  ['/docs/ci', 'CI and GitHub Action', 'Fail a build on exploitable versions'],
  ['/dependencies', 'Lockfile check', 'Paste a lockfile, no account needed'],
];

/**
 * What cvefeed is and who it is for: the marketing pages (marketing.js and
 * site/), in three menus at the left of the bar, where a first-time visitor
 * looks. Grouped menus open wide, a column per group.
 */
export const PRODUCT_MENU = [
  ['Platform', [
    ['/platform', 'Platform overview', 'How it all fits together'],
    ['/platform/exploit-intelligence', 'Exploit-ranked feed', 'Every CVE, exploited first'],
    ['/platform/kev-tracking', 'KEV deadline tracking', 'Due dates and exploit code'],
    ['/platform/dependency-monitoring', 'Dependency monitoring', 'Lockfiles at installed versions'],
    ['/platform/alerts', 'Hourly watch and alerts', 'Slack, Teams or a webhook'],
    ['/platform/ai-stack', 'AI stack coverage', 'Model servers, agents, MCP'],
  ]],
  ['Workflow', [
    ['/platform/ci-gate', 'CI gate', 'Fail builds on exploit code'],
    ['/platform/github-app', 'GitHub App', 'Nothing to commit'],
    ['/platform/triage-vex', 'Triage and VEX', 'Decisions, exported'],
    ['/platform/mcp-server', 'MCP server', 'For coding agents'],
    ['/integrations', 'Integrations', 'GitHub, CI, Slack, Teams'],
    ['/enterprise', 'Enterprise', 'Watch, alerts and support'],
  ]],
];

export const SOLUTIONS_MENU = [
  ['By team', [
    ['/solutions/appsec', 'Application security', ''],
    ['/solutions/vulnerability-management', 'Vulnerability management', ''],
    ['/solutions/ai-engineering', 'AI engineering', ''],
    ['/solutions/platform-teams', 'Platform and DevOps', ''],
  ]],
  ['By need', [
    ['/solutions/kev-remediation', 'KEV remediation', ''],
    ['/solutions/cyber-resilience-act', 'EU Cyber Resilience Act', ''],
    ['/solutions/vex-for-customers', 'Answer customers with VEX', ''],
    ['/solutions/secure-ai-coding', 'Secure AI coding', ''],
  ]],
  ['By industry', [
    ['/industries/saas', 'SaaS and software', ''],
    ['/industries/fintech', 'Fintech', ''],
    ['/industries/healthcare', 'Healthcare', ''],
    ['/industries/public-sector', 'Public sector', ''],
    ['/industries/ai-companies', 'AI companies', ''],
  ]],
];

export const RESOURCES_MENU = [
  ['/customers', 'Customer stories', 'How teams put it to work'],
  ['/blog', 'Blog', 'Vulnerability intelligence, explained'],
  ['/glossary', 'Glossary', 'CVE, EPSS, KEV, VEX and more'],
  ['/compare', 'Compare', 'Against NVD, Dependabot, Snyk'],
  ['/changelog', 'Changelog', 'What shipped'],
  ['/trust', 'Trust center', 'What we keep, and who processes it'],
];

/** The hubs, for the phone menu, where the grouped menus fold away. */
export const PRODUCT_LINKS = [
  ['/platform', 'Platform', ''],
  ['/solutions', 'Solutions', ''],
  ['/integrations', 'Integrations', ''],
  ['/customers', 'Customers', ''],
  ['/resources', 'Resources', ''],
  ['/enterprise', 'Enterprise', ''],
];


/**
 * Yours, once signed in: the workspace with your findings, projects, runs and
 * account. Not one section among the public ones but where you work, so it is
 * its own highlighted button beside the account rather than a nav tab.
 */
export const DASHBOARD_ICON = `<svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><rect x="2" y="2" width="5" height="6" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.4"/><rect x="9" y="2" width="5" height="3.5" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.4"/><rect x="9" y="7.5" width="5" height="6.5" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.4"/><rect x="2" y="10" width="5" height="4" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>`;
export const dashboardButton = (active = false) =>
  `<a class="nav-dash" href="/scans" data-when="in"${active ? ' aria-current="page"' : ''}>${DASHBOARD_ICON}<span>Dashboard</span></a>`;
const inWorkspace = (current) => /^\/(scans|account)(\/|$)/.test(current ?? '');
export const NAV_AUX = ['/mcp', 'API & MCP'];
export const NAV_DOCS = ['/docs', 'Docs'];
export const NAV_PRICING = ['/pricing', 'Pricing'];

/** Which nav entry a path belongs to: /ai-stack/mcp is still the AI stack. */
const sectionOf = (current) => {
  if (!current) return '';
  if (['/vendor', '/product', '/package'].some((p) => current === p || current.startsWith(`${p}/`))) return 'explore';
  if (EXPLORE_LINKS.some(([href]) => current === href || current.startsWith(`${href}/`)) || ['/product', '/package'].some((p) => current.startsWith(`${p}/`))) return 'explore';
  if (DEV_LINKS.some(([href]) => current === href || current.startsWith(`${href}/`))) return 'dev';
  const under = (href) => current === href || current.startsWith(`${href}/`);
  if (['/platform', '/integrations', '/enterprise'].some(under)) return 'product';
  if (['/solutions', '/industries'].some(under)) return 'solutions';
  if (['/customers', '/blog', '/glossary', '/compare', '/changelog', '/trust', '/resources'].some(under)) return 'resources';
  const hit = [...NAV, NAV_PRICING, NAV_DOCS, NAV_AUX].map(([href]) => href).filter((href) => current.startsWith(href));
  return hit[0] ?? '';
};

/** The favicon's pulse mark, so the tab and the page carry one logo. */
export const BRAND_MARK = `<svg width="24" height="24" viewBox="0 0 32 32" aria-hidden="true"><rect width="32" height="32" rx="7" fill="#0c0d10" stroke="#2A2F38"/><g fill="none" stroke="#e8e6e3" stroke-linecap="round" stroke-width="2.2"><path d="M11.4 22.1a8.6 8.6 0 0 1 0-12.2" opacity=".62"/><path d="M20.6 9.9a8.6 8.6 0 0 1 0 12.2" opacity=".62"/><path d="M7.6 26a13.3 13.3 0 0 1 0-20" opacity=".3"/><path d="M24.4 6a13.3 13.3 0 0 1 0 20" opacity=".3"/></g><circle cx="16" cy="16" r="5" fill="#d2694f"/></svg>`;

export const ICON_CARET = `<svg width="10" height="10" viewBox="0 0 12 12" aria-hidden="true"><path d="M3 4.5l3 3 3-3" fill="none" stroke="currentColor" stroke-width="1.5"/></svg>`;
export const ICON_SEARCH = `<svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><circle cx="7" cy="7" r="5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M11 11l3.5 3.5" stroke="currentColor" stroke-width="1.5"/></svg>`;
export const ICON_COPY = `<svg width="13" height="13" viewBox="0 0 16 16" aria-hidden="true"><rect x="5" y="5" width="9" height="9" rx="2" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M3 11V3a1 1 0 0 1 1-1h7" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>`;
export const ICON_OUT = `<svg width="11" height="11" viewBox="0 0 12 12" aria-hidden="true"><path d="M4 2h6v6M10 2L4 8" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>`;
export const ICON_CHECK = `<svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><path d="M3 8.5l3 3 7-7" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>`;

/**
 * Whether this browser holds a live session, decided before the first paint.
 *
 * The session lives in localStorage, which the server cannot see, so every
 * page used to arrive signed out and switch once a script ran: a "Sign in"
 * button that turned into the account, a sign-in prompt that turned into
 * keys. This runs in <head>, ahead of any markup, and marks <html> with
 * data-auth="in" or "out"; the stylesheet shows [data-when="in"] or
 * [data-when="out"] to match. session.js keeps the mark current when a
 * session is claimed, ends or is refused by the server.
 *
 * It mirrors CvefeedSession.getToken(): the same key, the same minute of
 * grace before expiry, and a token arriving in the URL fragment from GitHub
 * counts as signed in. public/index.html carries a copy; keep them in step.
 */
export const AUTH_HINT = `<script>(function(){var d=document.documentElement,a='out';try{if(/[#&]access_token=/.test(location.hash))a='in';else{var s=JSON.parse(localStorage.getItem('cvefeed.sb.token')||sessionStorage.getItem('cvefeed.sb.token')||'null');if(s&&s.token&&(!s.expiresAt||Date.now()<s.expiresAt-60000))a='in';}}catch(e){}d.setAttribute('data-auth',a);})();</script>`;

/**
 * Both states of the header's account corner, server-rendered; the auth hint
 * picks one before paint, so neither appears and then swaps for the other.
 */
export const ACCOUNT_SLOT = `<div class="account-slot" data-account>
      <a class="btn" style="height:34px" href="/signin" data-when="out" data-signin>Sign in</a>
      <div class="account-menu" data-when="in">
        <button type="button" class="account-chip" aria-haspopup="menu" aria-expanded="false" aria-controls="account-menu" title="Your account">
          <span class="avatar" data-account-initial><svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="5.5" r="2.75" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M2.75 14c.6-2.7 2.7-4.25 5.25-4.25s4.65 1.55 5.25 4.25" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg></span>
          <svg width="10" height="10" viewBox="0 0 12 12" aria-hidden="true"><path d="M3 4.5l3 3 3-3" fill="none" stroke="currentColor" stroke-width="1.5"/></svg>
        </button>
        <div class="account-pop" id="account-menu" role="menu" hidden>
          <div class="account-pop-head"><span class="avatar" data-account-initial><svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="5.5" r="2.75" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M2.75 14c.6-2.7 2.7-4.25 5.25-4.25s4.65 1.55 5.25 4.25" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg></span><div><div class="account-pop-email" data-account-email>Signed in</div><div class="account-pop-sub" data-account-provider></div></div></div>
          <a role="menuitem" href="/scans">Dashboard</a>
          <a role="menuitem" href="/account/keys">API keys</a>
          <a role="menuitem" href="/account">Usage &amp; profile</a>
          <a role="menuitem" href="/mcp">Connect an AI agent</a>
          <a role="menuitem" href="/pricing">Plans and pricing</a>
          <button type="button" role="menuitem" class="account-pop-out" data-signout>Sign out</button>
        </div>
      </div>
    </div>`;

/**
 * The header every page shares: brand, sections, the ⌘K search and the
 * account. public/index.html carries a copy of this markup, because the
 * dashboard is a static file; keep the two in step.
 */
export function shellHeader(current = '') {
  const section = sectionOf(current);
  const here = (href) => (href === section ? ' aria-current="page"' : '');
  const item = ([href, label, hint]) =>
    `<a role="menuitem" href="${href}"${current === href ? ' aria-current="page"' : ''}><span class="nm-t">${escapeHtml(label)}</span>${hint ? `<span class="nm-d">${escapeHtml(hint)}</span>` : ''}</a>`;
  const group = ([title, list]) => `<div class="nm-group"><p class="nm-h">${escapeHtml(title)}</p>${list.map(item).join('')}</div>`;
  const wide = (id, label, key, groups, cls = '') => `<div class="nav-menu${cls}" data-nav-menu>
      <button type="button" class="shell-link nav-menu-btn" aria-haspopup="menu" aria-expanded="false" aria-controls="${id}"${section === key ? ' aria-current="page"' : ''}>${label} ${ICON_CARET}</button>
      <div class="nav-menu-pop is-wide cols-${groups.length}" id="${id}" role="menu" hidden>${groups.map(group).join('')}</div>
    </div>`;
  const menu = (id, label, key, list, cls = '') => `<div class="nav-menu${cls}" data-nav-menu>
      <button type="button" class="shell-link nav-menu-btn" aria-haspopup="menu" aria-expanded="false" aria-controls="${id}"${section === key ? ' aria-current="page"' : ''}>${label} ${ICON_CARET}</button>
      <div class="nav-menu-pop" id="${id}" role="menu" hidden>${list.map(item).join('')}</div>
    </div>`;
  // On phones the menus fold away and their links join the section list in
  // the panel, since the right-hand cluster only has room for search and the
  // account.
  const links =
    wide('product-menu', 'Product', 'product', PRODUCT_MENU) +
    wide('solutions-menu', 'Solutions', 'solutions', SOLUTIONS_MENU, ' nav-mk') +
    menu('resources-menu', 'Resources', 'resources', RESOURCES_MENU, ' nav-mk') +
    `<a href="/feed"${here('/feed')}>Feed</a>` +
    menu('explore-menu', 'Explore', 'explore', EXPLORE_LINKS) +
    `<a class="nav-mine" href="/feed?mine=1" data-when="in" data-nav-mine><span class="nav-dot" aria-hidden="true"></span>My dependencies</a>` +
    EXPLORE_LINKS.map(([href, label]) => `<a class="nav-aux nav-sub" href="${href}"${here(href)}>${escapeHtml(label)}</a>`).join('') +
    DEV_LINKS.map(([href, label]) => `<a class="nav-aux" href="${href}"${current === href ? ' aria-current="page"' : ''}>${escapeHtml(label)}</a>`).join('') +
    PRODUCT_LINKS.map(([href, label]) => `<a class="nav-aux" href="${href}"${current === href ? ' aria-current="page"' : ''}>${escapeHtml(label)}</a>`).join('') +
    `<a class="nav-aux" href="/pricing"${here('/pricing')}>Pricing</a>`;

  return `<header class="shell-header">
  <div class="shell-bar">
    <a class="brand" href="/">${BRAND_MARK}<span>cvefeed</span></a>
    <nav class="nav" id="site-nav" aria-label="Sections">${links}</nav>
    <div class="shell-spacer"></div>
    <button type="button" class="search-trigger" data-palette-open aria-label="Search CVEs and packages">${ICON_SEARCH}<span>Search CVEs</span><span class="kbd">⌘K</span></button>
    ${menu('dev-menu', 'Developers', 'dev', DEV_LINKS)}
    <a class="shell-link" href="/pricing" data-when="out"${here('/pricing')}>Pricing</a>
    ${dashboardButton(inWorkspace(current))}
    ${ACCOUNT_SLOT}
    <button type="button" class="nav-toggle" aria-controls="site-nav" aria-expanded="false" aria-label="Open menu"><svg width="18" height="18" viewBox="0 0 18 18" aria-hidden="true"><path d="M2.5 5h13M2.5 9h13M2.5 13h13" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg></button>
  </div>
</header>`;
}

/** The footer's columns: every page a visitor or a reviewer looks for, grouped. */
export const FOOTER_COLUMNS = [
  ['Product', [['/platform', 'Platform'], ['/platform/exploit-intelligence', 'Exploit-ranked feed'], ['/platform/dependency-monitoring', 'Dependency monitoring'], ['/platform/alerts', 'Alerts'], ['/platform/mcp-server', 'MCP server'], ['/integrations', 'Integrations'], ['/enterprise', 'Enterprise'], ['/pricing', 'Pricing']]],
  ['Solutions', [['/solutions/appsec', 'Application security'], ['/solutions/vulnerability-management', 'Vulnerability management'], ['/solutions/ai-engineering', 'AI engineering'], ['/solutions/platform-teams', 'Platform and DevOps'], ['/solutions/cyber-resilience-act', 'EU Cyber Resilience Act'], ['/industries', 'Industries']]],
  ['Resources', [['/customers', 'Customer stories'], ['/blog', 'Blog'], ['/glossary', 'Glossary'], ['/compare', 'Compare'], ['/changelog', 'Changelog'], ['/docs', 'Docs'], ['/developers', 'Developers']]],
  ['Data', [['/feed', 'Feed'], ['/exploited', 'Exploited'], ['/ai-stack', 'AI stack'], ['/vendor', 'Vendors'], ['/ai-stack#method', 'Methodology'], ['/dependencies', 'Lockfile check'], ['/earn', 'Get paid for research']]],
  ['Company', [['/about', 'About'], ['/careers', 'Careers'], ['/partners', 'Partners'], ['/press', 'Press'], ['/contact', 'Contact'], ['/trust', 'Trust center'], ['/security', 'Security'], ['/terms', 'Terms'], ['/privacy', 'Privacy']]],
];

export function shellFooter() {
  const col = ([title, links]) =>
    `<div><h2>${escapeHtml(title)}</h2><ul>${links.map(([href, label]) => `<li><a href="${href}">${escapeHtml(label)}</a></li>`).join('')}</ul></div>`;
  return `<footer class="shell-footer">
  <nav class="shell-footer-cols" aria-label="Footer">${FOOTER_COLUMNS.map(col).join('')}</nav>
  <div class="shell-footer-inner">
    <span>cvefeed · Vulnerability intelligence ranked by real-world exploitation.</span>
    <nav aria-label="Elsewhere"><a href="/healthz">Status</a><a href="/.well-known/security.txt">security.txt</a><a href="${REPO_URL}" rel="noopener">GitHub</a></nav>
  </div>
</footer>`;
}

/**
 * Microsoft Clarity, loaded from the @microsoft/clarity package (see
 * /assets/clarity.js in server.js). Empty when no project ID is configured.
 */
export const clarityTag = () =>
  config.clarityProjectId ? '<script src="/assets/clarity.js" type="module"></script>' : '';

export const FONTS = `<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap">`;

/**
 * @param {object} page
 * @param {string} page.title      Used verbatim as <title>; already specific.
 * @param {string} page.description Meta description and OG description.
 * @param {string} page.canonical  Absolute URL this page should be indexed as.
 * @param {string} page.body       The page's own markup.
 * @param {object[]} [page.jsonLd] Structured data blocks.
 * @param {string} [page.current]  Nav path to mark as current.
 * @param {boolean} [page.noindex] For pages that should not be indexed.
 * @param {boolean} [page.bare]    No header or footer: sign-in and consent.
 * @param {string} [page.width]    'narrow' for reading pages.
 */
export function layout({ title, description, canonical, body, jsonLd = [], current = '', noindex = false, assetVersion = '', bare = false, width = '' }) {
  const v = assetVersion ? `?v=${encodeURIComponent(assetVersion)}` : '';
  // One share image for the site; it needs an absolute URL, and the canonical
  // is the one absolute URL every page already has.
  let ogImage = '';
  try {
    ogImage = canonical ? `${new URL(canonical).origin}/og.png` : '';
  } catch {
    ogImage = '';
  }

  const content = bare
    ? `<div class="solo">
  <div class="solo-head"><a class="brand" href="/">${BRAND_MARK}<span>cvefeed</span></a></div>
  <main class="solo-body">${body}</main>
  <div class="solo-foot"><a href="/terms">Terms</a> · <a href="/privacy">Privacy</a> · <a href="/mcp">API &amp; MCP</a> · <a href="/feed">Feed</a></div>
</div>`
    : `<a class="skip" href="#main">Skip to content</a>
${shellHeader(current)}
<main id="main" class="shell-main${width ? ` ${width}` : ''}">${body}</main>
${shellFooter()}`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
${AUTH_HINT}
<title>${escapeHtml(title)}</title>
<meta name="description" content="${escapeHtml(description)}">
<link rel="canonical" href="${escapeHtml(canonical)}">
${noindex ? '<meta name="robots" content="noindex,follow">' : '<meta name="robots" content="index,follow,max-snippet:-1,max-image-preview:large">'}

<meta property="og:type" content="website">
<meta property="og:site_name" content="${escapeHtml(SITE_NAME)}">
<meta property="og:title" content="${escapeHtml(title)}">
<meta property="og:description" content="${escapeHtml(description)}">
<meta property="og:url" content="${escapeHtml(canonical)}">
${ogImage ? `<meta property="og:image" content="${escapeHtml(ogImage)}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="The cvefeed feed: vulnerabilities ranked by exploitation">
<meta name="twitter:image" content="${escapeHtml(ogImage)}">` : ''}
<meta name="twitter:card" content="${ogImage ? 'summary_large_image' : 'summary'}">
<meta name="twitter:title" content="${escapeHtml(title)}">
<meta name="twitter:description" content="${escapeHtml(description)}">

<link rel="icon" href="/favicon.ico" sizes="32x32">
<link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<meta name="color-scheme" content="dark">
<meta name="theme-color" content="#0A0B0D">
${FONTS}
<link rel="stylesheet" href="/assets/styles.css${v}">
<link rel="stylesheet" href="/assets/pages.css${v}">
${jsonLd.map(jsonLdScript).join('\n')}
</head>
<body>
${content}
<script src="/assets/shell.js${v}" defer></script>${body.includes('id="ws-watch"') ? `
<script src="/assets/watch.js${v}" defer></script>` : ''}
${clarityTag()}
</body>
</html>`;
}

/**
 * The organisation behind the site. sameAs names the profiles an agent can
 * check it against; contactPoint names the routes a person can use. The email
 * is present only when CONTACT_EMAIL is set - no address is guessed.
 */
export const organizationJsonLd = (origin) => ({
  '@context': 'https://schema.org',
  '@type': 'Organization',
  '@id': `${origin}/#organization`,
  name: SITE_NAME,
  url: `${origin}/`,
  logo: `${origin}/apple-touch-icon.png`,
  description: 'Operator of cvefeed, a vulnerability feed ranked by real-world exploitation, with a dependency check and an MCP server for AI agents.',
  sameAs: [REPO_URL],
  contactPoint: [
    {
      '@type': 'ContactPoint',
      contactType: 'technical support',
      url: `${origin}/about#contact`,
      availableLanguage: 'en',
      ...(config.contactEmail ? { email: config.contactEmail } : {}),
    },
  ],
  subjectOf: { '@id': `${origin}/#website` },
});

/** The site-level structured data every page carries. */
export const websiteJsonLd = (origin) => ({
  '@context': 'https://schema.org',
  '@type': 'WebSite',
  '@id': `${origin}/#website`,
  name: SITE_NAME,
  url: `${origin}/`,
  publisher: { '@id': `${origin}/#organization` },
  description:
    'Vulnerability intelligence ranked by real-world exploitation, with a dependency check and a dedicated view of the AI and agent stack.',
  potentialAction: {
    '@type': 'SearchAction',
    target: { '@type': 'EntryPoint', urlTemplate: `${origin}/feed?q={search_term_string}` },
    'query-input': 'required name=search_term_string',
  },
});

export const breadcrumbJsonLd = (origin, trail) => ({
  '@context': 'https://schema.org',
  '@type': 'BreadcrumbList',
  itemListElement: trail.map(([name, path], i) => ({
    '@type': 'ListItem',
    position: i + 1,
    name,
    item: `${origin}${path}`,
  })),
});
