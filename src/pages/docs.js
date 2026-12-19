/**
 * /docs: the product's documentation, server-rendered like every other page
 * here, so it reads without JavaScript and is indexed whole.
 *
 * The content lives in docsContent.js as plain data (pages of sections of
 * HTML built with the helpers below); this file owns the chrome: the left
 * navigation, the "On this page" outline, previous and next, and the small
 * components the content is written in - code blocks with tabs and copy,
 * endpoint headers, parameter tables, callouts and cards.
 */
import { breadcrumbJsonLd, escapeHtml as esc, ICON_COPY, ISSUES_URL, layout } from './layout.js';

/* ---------- syntax highlighting, server-side and tiny ---------- */

// One alternation per language; each named group becomes a class. Anything
// the pattern does not match is escaped and emitted as plain text.
const GRAMMARS = {
  json: /(?<key>"(?:[^"\\\n]|\\.)*"(?=\s*:))|(?<str>"(?:[^"\\\n]|\\.)*")|(?<kw>\b(?:true|false|null)\b)|(?<num>-?\b\d+(?:\.\d+)?\b)|(?<com>\/\/[^\n]*)/g,
  bash: /(?<com>(?<=^|\s)#[^\n]*)|(?<str>"(?:[^"\\]|\\.)*"|'[^']*')|(?<var>\$\{?\w+\}?)|(?<flag>(?<=\s)--?[a-zA-Z][\w-]*)|(?<cmd>(?<=^|\n|&& |\| )(?:curl|npx|export|claude|npm|node|git|copilot|codex|opencode)\b)/g,
  js: /(?<com>\/\/[^\n]*)|(?<str>`(?:[^`\\]|\\.)*`|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')|(?<kw>\b(?:const|let|await|async|import|from|export|return|if|else|new|for|of|throw|function)\b)|(?<num>\b\d+\b)/g,
  python: /(?<com>#[^\n]*)|(?<str>f?"(?:[^"\\\n]|\\.)*"|f?'(?:[^'\\\n]|\\.)*')|(?<kw>\b(?:import|from|for|in|if|else|print|def|return|with|as|True|False|None|raise)\b)|(?<num>\b\d+\b)/g,
  yaml: /(?<com>(?<=^|\s)#[^\n]*)|(?<var>\$\{\{[^}]*\}\})|(?<key>(?<=^|\n)[ \t]*-?[ \t]*[\w.-]+(?=:))|(?<str>"[^"\n]*"|'[^'\n]*')/g,
  http: /(?<kw>^(?:GET|POST|PUT|PATCH|DELETE)\b)|(?<key>(?<=\n)[\w-]+(?=:))|(?<str>"(?:[^"\\\n]|\\.)*")/g,
};
GRAMMARS.sh = GRAMMARS.bash;
GRAMMARS.javascript = GRAMMARS.js;

export function highlight(code, lang) {
  const grammar = GRAMMARS[lang];
  if (!grammar) return esc(code);
  grammar.lastIndex = 0;
  let out = '';
  let at = 0;
  for (const match of code.matchAll(grammar)) {
    const kind = Object.entries(match.groups ?? {}).find(([, v]) => v !== undefined)?.[0];
    if (!kind || !match[0]) continue;
    out += esc(code.slice(at, match.index));
    out += `<span class="tk-${kind}">${esc(match[0])}</span>`;
    at = match.index + match[0].length;
  }
  return out + esc(code.slice(at));
}

/* ---------- components the content is written in ---------- */

const LANG_LABEL = { bash: 'Shell', sh: 'Shell', json: 'JSON', js: 'JavaScript', javascript: 'JavaScript', python: 'Python', yaml: 'YAML', http: 'HTTP', text: 'Text' };
let blockSeq = 0;

/** A code block with a copy button; `title` names the file or the command. */
export function code(source, { lang = 'text', title = '' } = {}) {
  const id = `code-${++blockSeq}`;
  return `<div class="dc-code">
  <div class="dc-code-head"><span class="dc-code-title">${esc(title || LANG_LABEL[lang] || lang)}</span>${copyButton(id)}</div>
  <pre id="${id}" class="lang-${esc(lang)}"><code>${highlight(source.replace(/^\n+|\s+$/g, ''), lang)}</code></pre>
</div>`;
}

const copyButton = (target) =>
  `<button type="button" class="dc-copy" data-doc-copy="${target}" aria-label="Copy code">${ICON_COPY}<span>Copy</span></button>`;

/**
 * The same example in several languages. The choice is remembered across the
 * page (and the next visit), as API docs do, so picking Python once sticks.
 */
export function tabs(list) {
  const group = `tabs-${++blockSeq}`;
  const heads = list
    .map((t, i) => `<button type="button" role="tab" class="dc-tab" data-lang-tab="${esc(t.label)}" aria-selected="${i === 0}" aria-controls="${group}-${i}">${esc(t.label)}</button>`)
    .join('');
  const panes = list
    .map((t, i) => {
      const id = `${group}-${i}`;
      return `<div class="dc-pane" id="${id}" role="tabpanel" data-lang-pane="${esc(t.label)}"${i ? ' hidden' : ''}><pre id="${id}-pre" class="lang-${esc(t.lang)}"><code>${highlight(t.code.replace(/^\n+|\s+$/g, ''), t.lang)}</code></pre></div>`;
    })
    .join('');
  return `<div class="dc-code dc-tabs" data-tabs>
  <div class="dc-code-head"><div class="dc-tablist" role="tablist">${heads}</div>${copyButton(`${group}-0-pre`).replace('data-doc-copy', 'data-doc-copy-active data-doc-copy')}</div>
  ${panes}
</div>`;
}

const METHOD_CLASS = { GET: 'get', POST: 'post', PUT: 'put', PATCH: 'patch', DELETE: 'delete' };

/** The header of one endpoint: method, path, who may call it. */
export function endpoint(method, path, { auth = 'none', id = '' } = {}) {
  const authLabel = {
    none: ['Public', 'No authentication'],
    key: ['API key', 'Authorization: Bearer cvf_live_…'],
    session: ['Session', 'Signed-in browser session token'],
    token: ['Token', 'Operator token header'],
  }[auth] ?? [auth, ''];
  return `<div class="dc-endpoint"${id ? ` id="${esc(id)}"` : ''}>
  <span class="dc-method m-${METHOD_CLASS[method] ?? 'get'}">${esc(method)}</span>
  <code class="dc-path">${esc(path).replace(/(:\w+|\{\w+\})/g, '<span class="dc-path-var">$1</span>')}</code>
  <span class="dc-auth a-${esc(auth)}" title="${esc(authLabel[1])}">${esc(authLabel[0])}</span>
</div>`;
}

/**
 * Parameters: [name, type, required|default, description]. A third column of
 * true means required; a string is the default.
 */
export function params(rows, { title = 'Parameters' } = {}) {
  return `<div class="dc-params">
  <div class="dc-params-title">${esc(title)}</div>
  ${rows
    .map(([name, type, req, desc]) => `<div class="dc-param">
    <div class="dc-param-head"><code class="dc-param-name">${esc(name)}</code><span class="dc-param-type">${esc(type)}</span>${
      req === true ? '<span class="dc-req">required</span>' : req ? `<span class="dc-default">default <code>${esc(req)}</code></span>` : ''
    }</div>
    <div class="dc-param-desc">${desc}</div>
  </div>`)
    .join('')}
</div>`;
}

/** A plain table: headers, then rows of HTML cells. */
export function table(headers, rows, { compact = false } = {}) {
  return `<div class="dc-table-wrap"><table class="dc-table${compact ? ' compact' : ''}">
  <thead><tr>${headers.map((h) => `<th>${esc(h)}</th>`).join('')}</tr></thead>
  <tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody>
</table></div>`;
}

const CALLOUT_ICON = {
  note: '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><circle cx="8" cy="8" r="6.3" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M8 7.2v4M8 4.8v.2" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>',
  tip: '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path d="M6 12.5h4M6.5 14.5h3M8 1.8a4.6 4.6 0 0 0-2.7 8.3c.5.4.7.9.7 1.4h4c0-.5.3-1 .7-1.4A4.6 4.6 0 0 0 8 1.8z" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round"/></svg>',
  warn: '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 2l6.5 11.5h-13z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><path d="M8 6.5v3.2M8 11.6v.2" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>',
  lock: '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><rect x="3" y="7" width="10" height="7" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" fill="none" stroke="currentColor" stroke-width="1.4"/></svg>',
};

export function callout(kind, title, html) {
  return `<div class="dc-callout c-${esc(kind)}">
  <div class="dc-callout-icon">${CALLOUT_ICON[kind] ?? CALLOUT_ICON.note}</div>
  <div class="dc-callout-body">${title ? `<div class="dc-callout-title">${esc(title)}</div>` : ''}${html}</div>
</div>`;
}

/** Link cards: [{ href, title, text, icon?, tag? }]. */
export function cards(list, { cols = 2 } = {}) {
  return `<div class="dc-cards cols-${cols}">${list
    .map((c) => `<a class="dc-card" href="${esc(c.href)}"${/^https?:/.test(c.href) ? ' target="_blank" rel="noopener noreferrer"' : ''}>
    ${c.icon ? `<span class="dc-card-icon">${c.icon}</span>` : ''}
    <span class="dc-card-title">${esc(c.title)}${c.tag ? ` <span class="dc-card-tag">${esc(c.tag)}</span>` : ''}</span>
    <span class="dc-card-text">${esc(c.text)}</span>
    <span class="dc-card-arrow" aria-hidden="true">→</span>
  </a>`)
    .join('')}</div>`;
}

/** Numbered steps: [{ title, html }]. */
export function steps(list) {
  return `<ol class="dc-steps">${list
    .map((s) => `<li class="dc-step"><div class="dc-step-title">${esc(s.title)}</div><div class="dc-step-body">${s.html}</div></li>`)
    .join('')}</ol>`;
}

/** A row of small facts under a heading: [[label, value]]. */
export function facts(list) {
  return `<dl class="dc-facts">${list.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${v}</dd></div>`).join('')}</dl>`;
}

/* ---------- the page ---------- */

const ICON_MENU = '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path d="M2.5 4h11M2.5 8h11M2.5 12h11" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>';
const ICON_FILTER = '<svg width="13" height="13" viewBox="0 0 16 16" aria-hidden="true"><circle cx="7" cy="7" r="5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M11 11l3.5 3.5" stroke="currentColor" stroke-width="1.5"/></svg>';

const hrefOf = (slug) => (slug ? `/docs/${slug}` : '/docs');

function sidebar(groups, current) {
  return `<aside class="docs-side" id="docs-side" aria-label="Documentation">
  <div class="docs-filter">${ICON_FILTER}<input type="search" id="docs-filter" placeholder="Filter pages" aria-label="Filter documentation pages" autocomplete="off"><span class="kbd">/</span></div>
  <nav class="docs-nav">
    ${groups
      .map((g) => `<div class="docs-group">
      <div class="docs-group-title">${esc(g.title)}</div>
      ${g.pages
        .map((p) => `<a href="${hrefOf(p.slug)}"${p.slug === current ? ' aria-current="page"' : ''} data-keywords="${esc(`${p.title} ${p.keywords ?? ''} ${(p.sections ?? []).map((s) => s.title).join(' ')}`.toLowerCase())}">${p.method ? `<span class="docs-nav-method m-${METHOD_CLASS[p.method]}">${esc(p.method === 'DELETE' ? 'DEL' : p.method)}</span>` : ''}${esc(p.nav ?? p.title)}</a>`)
        .join('')}
    </div>`)
      .join('')}
    <p class="docs-nav-empty" id="docs-nav-empty" hidden>No page matches.</p>
  </nav>
</aside>`;
}

function outline(sections) {
  const items = sections.filter((s) => s.id && s.title);
  if (items.length < 2) return '<aside class="docs-toc" aria-hidden="true"></aside>';
  return `<aside class="docs-toc" aria-label="On this page">
  <div class="docs-toc-title">On this page</div>
  <nav>${items.map((s) => `<a href="#${esc(s.id)}" data-toc="${esc(s.id)}"${s.level === 3 ? ' class="l3"' : ''}>${esc(s.title)}</a>`).join('')}</nav>
  <div class="docs-toc-foot">
    <a href="${ISSUES_URL}/new?title=${encodeURIComponent('Docs: ')}" target="_blank" rel="noopener noreferrer">Report an issue with this page</a>
    <a href="#main">Back to top ↑</a>
  </div>
</aside>`;
}

function pager(prev, next) {
  if (!prev && !next) return '';
  const link = (p, dir) =>
    p
      ? `<a class="docs-pager-link ${dir}" href="${hrefOf(p.slug)}"><span class="docs-pager-dir">${dir === 'prev' ? '← Previous' : 'Next →'}</span><span class="docs-pager-title">${esc(p.title)}</span></a>`
      : '<span></span>';
  return `<nav class="docs-pager" aria-label="Previous and next">${link(prev, 'prev')}${link(next, 'next')}</nav>`;
}

/**
 * @param {object} args
 * @param {Array<{title: string, pages: object[]}>} args.groups  every page, grouped, in reading order
 * @param {object} args.page  { slug, title, lead, eyebrow?, sections: [{ id, title, level?, html }] }
 */
export function docsPage({ groups, page, origin, canonical, assetVersion }) {
  const flat = groups.flatMap((g) => g.pages.map((p) => ({ ...p, group: g.title })));
  const at = flat.findIndex((p) => p.slug === page.slug);
  const group = flat[at]?.group ?? 'Docs';

  const body = page.sections
    .map((s) => {
      const heading = s.title
        ? s.level === 3
          ? `<h3 id="${esc(s.id)}"><a class="dc-anchor" href="#${esc(s.id)}" aria-hidden="true">#</a>${esc(s.title)}</h3>`
          : `<h2 id="${esc(s.id)}"><a class="dc-anchor" href="#${esc(s.id)}" aria-hidden="true">#</a>${esc(s.title)}</h2>`
        : '';
      return `<section class="dc-section${s.level === 3 ? ' l3' : ''}">${heading}${s.html}</section>`;
    })
    .join('\n');

  const markup = `<div class="docs" data-docs>
  <button type="button" class="docs-menu" id="docs-menu" aria-controls="docs-side" aria-expanded="false">${ICON_MENU}<span>${esc(group)}</span><span class="docs-menu-sep">/</span><strong>${esc(page.nav ?? page.title)}</strong></button>
  ${sidebar(groups, page.slug)}
  <article class="docs-main">
    <div class="docs-crumbs"><a href="/docs">Docs</a><span>/</span><span>${esc(group)}</span></div>
    <header class="docs-head">
      <h1>${esc(page.title)}</h1>
      ${page.lead ? `<p class="docs-lead">${page.lead}</p>` : ''}
      ${page.meta ? `<div class="docs-head-meta">${page.meta}</div>` : ''}
    </header>
    <div class="docs-body">${body}</div>
    ${pager(flat[at - 1], flat[at + 1])}
  </article>
  ${outline(page.sections)}
</div>
<script src="/assets/docs.js${assetVersion ? `?v=${encodeURIComponent(assetVersion)}` : ''}" defer></script>`;

  const trail = [['Docs', '/docs']];
  if (page.slug) trail.push([page.title, hrefOf(page.slug)]);

  return layout({
    title: page.slug ? `${page.title} · cvefeed docs` : 'cvefeed documentation: guides and API reference',
    description: page.description ?? page.leadText ?? 'Guides and API reference for cvefeed.',
    canonical,
    current: '/docs',
    assetVersion,
    width: 'wide',
    body: markup,
    jsonLd: [
      breadcrumbJsonLd(origin, trail),
      {
        '@context': 'https://schema.org',
        '@type': 'TechArticle',
        headline: page.title,
        description: page.description ?? '',
        url: canonical,
        isPartOf: { '@type': 'WebSite', name: 'cvefeed', url: origin },
      },
    ],
  });
}

export default { docsPage, highlight, code, tabs, endpoint, params, table, callout, cards, steps, facts };
