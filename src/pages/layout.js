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

export const NAV = [
  ['/', 'Triage'],
  ['/exploited', 'Exploited'],
  ['/ai-stack', 'AI stack'],
  ['/vendor', 'Directory'],
  ['/dependencies', 'Dependency check'],
  ['/earn', 'Research'],
  ['/mcp', 'API & MCP'],
];

/** Which nav entry a path belongs to: /ai-stack/mcp is still the AI stack. */
const sectionOf = (current) => {
  if (!current) return '';
  if (['/vendor', '/product', '/package'].some((p) => current === p || current.startsWith(`${p}/`))) return '/vendor';
  const hit = NAV.map(([href]) => href).filter((href) => href !== '/' && current.startsWith(href));
  return hit[0] ?? (current === '/' ? '/' : '');
};

export const BRAND_MARK = `<svg width="22" height="22" viewBox="0 0 22 22" aria-hidden="true"><rect x="1" y="1" width="20" height="20" rx="5" fill="none" stroke="#7C9CFF" stroke-width="1.5"/><path d="M6 14l3-6 3 4 2-3 2 5" fill="none" stroke="#7C9CFF" stroke-width="1.5" stroke-linejoin="round"/></svg>`;

export const ICON_SEARCH = `<svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><circle cx="7" cy="7" r="5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M11 11l3.5 3.5" stroke="currentColor" stroke-width="1.5"/></svg>`;
export const ICON_COPY = `<svg width="13" height="13" viewBox="0 0 16 16" aria-hidden="true"><rect x="5" y="5" width="9" height="9" rx="2" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M3 11V3a1 1 0 0 1 1-1h7" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>`;
export const ICON_OUT = `<svg width="11" height="11" viewBox="0 0 12 12" aria-hidden="true"><path d="M4 2h6v6M10 2L4 8" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>`;
export const ICON_CHECK = `<svg width="14" height="14" viewBox="0 0 16 16" aria-hidden="true"><path d="M3 8.5l3 3 7-7" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>`;

/**
 * The header every page shares: brand, sections, the ⌘K search and the
 * account. public/index.html carries a copy of this markup, because the
 * dashboard is a static file; keep the two in step.
 */
export function shellHeader(current = '') {
  const section = sectionOf(current);
  const links = NAV.map(
    ([href, label]) =>
      `<a href="${href}"${href === section ? ' aria-current="page"' : ''}>${escapeHtml(label)}</a>`,
  ).join('');

  return `<header class="shell-header">
  <div class="shell-bar">
    <a class="brand" href="/">${BRAND_MARK}<span>cvefeed</span></a>
    <nav class="nav" aria-label="Sections">${links}</nav>
    <div class="shell-spacer"></div>
    <button type="button" class="search-trigger" data-palette-open aria-label="Search CVEs and packages">${ICON_SEARCH}<span>Search CVEs, packages</span><span class="kbd">⌘K</span></button>
    <div class="account-slot" data-account><a class="btn" style="height:34px" href="/signin">Sign in</a></div>
  </div>
</header>`;
}

export function shellFooter() {
  return `<footer class="shell-footer">
  <div class="shell-footer-inner">
    <span>Data from NVD, CISA KEV, CISA advisories, GitHub Advisories and ENISA EUVD. Check the source advisory before you act.</span>
    <nav aria-label="Footer"><a href="/ai-stack#method">Methodology</a><a href="/mcp">API</a><a href="/llms.txt">llms.txt</a><a href="/terms">Terms</a><a href="https://github.com/d0gra/CVEfeed" rel="noopener">GitHub</a></nav>
  </div>
</footer>`;
}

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

  const content = bare
    ? `<div class="solo">
  <div class="solo-head"><a class="brand" href="/">${BRAND_MARK}<span>cvefeed</span></a></div>
  <main class="solo-body">${body}</main>
  <div class="solo-foot"><a href="/terms">Terms</a> · <a href="/mcp">API &amp; MCP</a> · <a href="/">Triage</a></div>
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
<title>${escapeHtml(title)}</title>
<meta name="description" content="${escapeHtml(description)}">
<link rel="canonical" href="${escapeHtml(canonical)}">
${noindex ? '<meta name="robots" content="noindex,follow">' : '<meta name="robots" content="index,follow,max-snippet:-1,max-image-preview:large">'}

<meta property="og:type" content="website">
<meta property="og:site_name" content="${escapeHtml(SITE_NAME)}">
<meta property="og:title" content="${escapeHtml(title)}">
<meta property="og:description" content="${escapeHtml(description)}">
<meta property="og:url" content="${escapeHtml(canonical)}">
<meta name="twitter:card" content="summary">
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
<script src="/assets/shell.js${v}" defer></script>
</body>
</html>`;
}

/** The site-level structured data every page carries. */
export const websiteJsonLd = (origin) => ({
  '@context': 'https://schema.org',
  '@type': 'WebSite',
  name: SITE_NAME,
  url: `${origin}/`,
  description:
    'Current vulnerability disclosures merged from five public registers, with a dedicated view of the AI and agent stack.',
  potentialAction: {
    '@type': 'SearchAction',
    target: { '@type': 'EntryPoint', urlTemplate: `${origin}/?q={search_term_string}` },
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
