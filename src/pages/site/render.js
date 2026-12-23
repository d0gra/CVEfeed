/**
 * Renderers for the data-driven marketing pages under src/pages/site/.
 *
 * A landing page is a spec: hero, then a list of blocks. An article (blog
 * post, glossary entry) is a spec with prose sections. Keeping the pages as
 * data means a new feature, integration or industry page is an entry in a
 * list, not a new template, and every page shares one look.
 */
import { escapeHtml } from '../layout.js';
import { actions, arrow, band, checks, faq, faqJsonLd, grid, hero, page, sectionHead, steps } from '../marketing.js';
import { salesButton } from '../pricing.js';
import { mcpEndpoint } from '../agents.js';

const heroActions = (kind, secondary) => {
  if (kind === 'none') return '';
  if (kind === 'sales') return `<div class="hm-actions">${salesButton('Talk to sales', 'btn home-btn')}${secondary ? `<a class="btn2 home-btn" href="${secondary[0]}">${escapeHtml(secondary[1])}</a>` : ''}</div>`;
  return actions({ secondary });
};

const sec = (b, inner) => `<section class="mk-sec${b.tight ? ' mk-sec-tight' : ''}"${b.id ? ` id="${b.id}"` : ''}>${inner}</section>`;
const head = (b) => (b.title ? sectionHead(b.eyebrow ?? '', b.title, b.intro ?? '') : '');

/** One block of a landing page. Text fields are HTML the specs write themselves; none comes from input. */
export function block(b, ctx = {}) {
  switch (b.type) {
    case 'cards':
      return sec(b, head(b) + grid(b.items.map((i) => ({ ...i, text: i.text })), b.cols ?? 3));
    case 'steps':
      return sec(b, head(b) + steps(b.items));
    case 'split':
      return `<section class="mk-sec mk-split">
        <div>${sectionHead(b.eyebrow ?? '', b.title, b.intro ?? '')}${b.link ? arrow(b.link[0], b.link[1]) : ''}</div>
        ${b.checks ? checks(b.checks) : steps(b.items)}
      </section>`;
    case 'table':
      return sec(
        b,
        head(b) +
          `<div class="tablewrap scroll mk-table"><table class="t"><thead><tr>${b.headers.map((h) => `<th>${escapeHtml(h)}</th>`).join('')}</tr></thead><tbody>${b.rows
            .map((r) => `<tr>${r.map((c, i) => `<td${b.mono?.includes(i) ? ' class="mono"' : ''}>${c}</td>`).join('')}</tr>`)
            .join('')}</tbody></table></div>${b.caption ? `<p class="home-caption">${b.caption}</p>` : ''}`,
      );
    case 'code':
      return sec(b, head(b) + `<div class="mk-code">${b.label ? `<span class="mk-code-lbl">${escapeHtml(b.label)}</span>` : ''}<pre class="home-code">${escapeHtml(typeof b.code === 'function' ? b.code({ mcp: mcpEndpoint(ctx.origin ?? '') }) : b.code)}</pre></div>${b.caption ? `<p class="home-caption">${b.caption}</p>` : ''}`);
    case 'prose':
      return sec(b, head(b) + `<div class="mk-prose">${b.html}</div>`);
    case 'quote':
      return sec(b, `<figure class="mk-quote"><blockquote>${escapeHtml(b.text)}</blockquote><figcaption>${escapeHtml(b.by)}</figcaption></figure>`);
    case 'notice':
      return `<aside class="mk-notice${b.tone ? ` is-${b.tone}` : ''}"><strong>${escapeHtml(b.title)}</strong><p>${b.text}</p></aside>`;
    case 'facts':
      return `<dl class="mk-facts">${b.items.map(([k, v]) => `<div><dt>${escapeHtml(k)}</dt><dd>${v}</dd></div>`).join('')}</dl>`;
    case 'faq':
      return faq(b.title ?? 'Questions', b.items);
    case 'related':
      return sec(
        b,
        head(b) +
          `<ul class="mk-others">${b.items.map(([href, t, hint]) => `<li><a href="${href}"><strong>${escapeHtml(t)}</strong><span>${escapeHtml(hint ?? '')}</span></a></li>`).join('')}</ul>`,
      );
    case 'band':
      return band(b.title, b.text, { secondary: b.secondary ?? null, sales: b.sales !== false });
    default:
      throw new Error(`unknown block ${b.type}`);
  }
}

/**
 * @param spec {path, crumb, title, description, eyebrow, h1, lead, lede, cta, secondary, blocks, badge}
 */
export function landing(spec, { origin, canonical, assetVersion }) {
  const crumbs = spec.crumb.length > 1
    ? `<nav class="crumbs mk-crumbs">${spec.crumb
        .map(([name, href], i) => (i === spec.crumb.length - 1 ? `<span>${escapeHtml(name)}</span>` : `<a href="${href}">${escapeHtml(name)}</a> <span>/</span>`))
        .join(' ')}</nav>`
    : '';
  const faqs = spec.blocks.filter((b) => b.type === 'faq');
  const body = `${crumbs}
    ${hero({
      eyebrow: spec.eyebrow,
      title: spec.h1,
      lead: spec.lead ?? '',
      lede: spec.lede,
      body: (spec.badge ? `<p class="mk-badge">${escapeHtml(spec.badge)}</p>` : '') + heroActions(spec.cta ?? 'default', spec.secondary),
    })}
    ${spec.blocks.map((b) => block(b, { origin })).join('\n')}`;
  return page({
    title: spec.title,
    description: spec.description,
    origin,
    canonical,
    path: spec.nav ?? spec.path,
    crumb: spec.crumb,
    body,
    assetVersion,
    jsonLd: faqs.length ? [faqJsonLd(faqs.flatMap((f) => f.items))] : [],
  });
}

const longDate = (d) => new Date(`${d}T00:00:00Z`).toLocaleString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

/**
 * A long-form page: a blog post, a guide or a glossary entry.
 * @param spec {path, crumb, title, description, kicker, h1, dek, date, minutes, sections:[{h, html}], related:[[href,title,hint]], term}
 */
export function article(spec, { origin, canonical, assetVersion }) {
  const toc = spec.sections.length > 3
    ? `<nav class="mk-toc" aria-label="On this page"><p>On this page</p><ol>${spec.sections.map((s, i) => `<li><a href="#s${i + 1}">${escapeHtml(s.h)}</a></li>`).join('')}</ol></nav>`
    : '';
  const meta = [spec.date ? `<time datetime="${spec.date}">${escapeHtml(longDate(spec.date))}</time>` : '', spec.minutes ? `${spec.minutes} min read` : '', spec.author ?? '']
    .filter(Boolean)
    .join(' · ');
  const body = `<div class="mk-article-wrap">
    <article class="mk-article">
      <nav class="crumbs mk-crumbs">${spec.crumb
        .map(([name, href], i) => (i === spec.crumb.length - 1 ? '' : `<a href="${href}">${escapeHtml(name)}</a> <span>/</span>`))
        .join(' ')}</nav>
      <p class="home-eyebrow">${escapeHtml(spec.kicker)}</p>
      <h1 class="mk-article-h1">${escapeHtml(spec.h1)}</h1>
      ${spec.dek ? `<p class="mk-dek">${spec.dek}</p>` : ''}
      ${meta ? `<p class="mk-meta">${meta}</p>` : ''}
      ${toc}
      <div class="mk-prose">${spec.sections.map((s, i) => `${s.h ? `<h2 id="s${i + 1}">${escapeHtml(s.h)}</h2>` : ''}${s.html}`).join('\n')}</div>
      ${spec.cta === false ? '' : `<aside class="mk-article-cta"><strong>${escapeHtml(spec.ctaTitle ?? 'See it on your own dependencies.')}</strong><p>${spec.ctaText ?? 'Paste a lockfile on cvefeed and see which packages have known exploit code, with no account.'}</p><a class="btn home-btn" href="${spec.ctaHref ?? '/dependencies'}">${escapeHtml(spec.ctaLabel ?? 'Check a lockfile')}</a></aside>`}
    </article>
    ${spec.related?.length ? `<aside class="mk-article-side"><p class="home-eyebrow">Related</p><ul>${spec.related.map(([href, t, hint]) => `<li><a href="${href}"><strong>${escapeHtml(t)}</strong>${hint ? `<span>${escapeHtml(hint)}</span>` : ''}</a></li>`).join('')}</ul></aside>` : ''}
  </div>`;
  const jsonLd = spec.term
    ? [{ '@context': 'https://schema.org', '@type': 'DefinedTerm', name: spec.term, description: spec.description, inDefinedTermSet: `${origin}/glossary`, url: canonical }]
    : spec.date
      ? [{ '@context': 'https://schema.org', '@type': 'BlogPosting', headline: spec.h1, description: spec.description, datePublished: spec.date, url: canonical, publisher: { '@id': `${origin}/#organization` } }]
      : [];
  return page({ title: spec.title, description: spec.description, origin, canonical, path: spec.nav ?? spec.path, crumb: spec.crumb, body, assetVersion, jsonLd });
}

/** An index of articles or entries as cards, grouped. groups: [{title, intro, items:[{href,title,text,label}]}] */
export function indexPage(spec, ctx) {
  return landing(
    {
      ...spec,
      blocks: [
        ...(spec.before ?? []),
        ...spec.groups.map((g) => ({ type: 'cards', tight: true, eyebrow: g.eyebrow ?? '', title: g.title, intro: g.intro, cols: g.cols ?? 3, items: g.items.map((i) => ({ ...i, link: i.link ?? 'Read' })) })),
        ...(spec.after ?? []),
      ],
    },
    ctx,
  );
}
