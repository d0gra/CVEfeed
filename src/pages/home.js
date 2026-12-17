/**
 * The product page at /.
 *
 * Leads with the product itself: the top of today's feed, rendered from the
 * same rows the app uses, then the app's own screens. No decoration standing
 * in for content - no glows, badges or icon grids - and no invented logos,
 * quotes or customer counts. Every number is read from the feed when the
 * page is rendered.
 */
import { escapeHtml, layout, organizationJsonLd, websiteJsonLd } from './layout.js';
import { copyButton, deadlineHtml, exploitPills, fmt, rowData, scoreCell, vulnCell } from './rows.js';
import { mcpEndpoint, TOOLS } from './agents.js';
import config from '../config.js';

/** The app's screens, in the order someone would meet them. */
const SCREENS = [
  {
    id: 'feed',
    tab: 'Feed',
    alt: 'The cvefeed feed: vulnerabilities ranked by exploitation, with federal deadlines, exploit evidence and filters',
    text: 'Every new vulnerability in one list. Exploited first, then by exploit code, score and date. Filter by evidence, export to CSV, or copy the API query behind any view.',
    href: '/feed',
    cta: 'Open the feed',
  },
  {
    id: 'cve',
    tab: 'Vulnerability page',
    alt: 'A vulnerability page with the remediation deadline, exploit evidence, timeline and affected products',
    text: 'One page per CVE: the deadline and required action, every known exploit by maturity, EPSS and the CVSS vector in plain words, and the products it affects.',
    href: '/exploited',
    cta: 'Browse exploited vulnerabilities',
  },
  {
    id: 'deps',
    tab: 'Dependency check',
    alt: 'Dependency check results listing packages to patch first with the versions that fix them',
    text: 'Paste a lockfile. Each package is checked at its installed version and the results come back ordered by whether an exploit exists, with the version that fixes each one. The file is not stored.',
    href: '/dependencies',
    cta: 'Check a lockfile',
  },
  {
    id: 'aistack',
    tab: 'AI stack',
    alt: 'The AI and agent stack overview: categories with counts and exploited components',
    text: 'Inference servers, agent frameworks, MCP servers, vector stores and MLOps tools, tracked as their own list and matched by package and vendor name rather than keywords.',
    href: '/ai-stack',
    cta: 'See the AI stack',
  },
  {
    id: 'palette',
    tab: 'Search',
    alt: 'The command palette searching for log4j',
    text: 'Press ⌘K anywhere. A CVE ID opens its page; a package, vendor or keyword searches the feed.',
    href: '/feed',
    cta: 'Try it in the feed',
  },
];

export const HOME_FAQ = [
  [
    'How does cvefeed decide what goes first?',
    'Vulnerabilities confirmed exploited in the wild come first, and among those the ones most recently added to the CISA Known Exploited Vulnerabilities catalog, since their remediation deadline is nearest. After that: public exploit code, CVSS score, then publication date.',
  ],
  [
    'Can it tell me whether my dependencies are affected?',
    'Yes. Paste a lockfile or manifest into the dependency check. Each package is resolved at its installed version, and the file itself is not stored; only package names and versions are sent upstream.',
  ],
  [
    'Can an AI agent use it?',
    'Yes. cvefeed is an MCP server, so Claude, Cursor, VS Code, Codex and other MCP clients can search vulnerabilities, read a CVE, list what is exploited and check dependencies. There is also a JSON API.',
  ],
  [
    'Can I publish a proof of concept here?',
    'Yes, for any vulnerability with a published CVE, from testing you were authorised to do. Open its page and choose Submit a PoC. A person reviews it before it appears, you choose the licence, and it is credited to your name or handle unless you leave that blank.',
  ],
  [
    'Is it free?',
    'Yes. The feed, every vulnerability page, the dependency check and the MCP server are free, and browsing needs no account.',
  ],
];

function liveRows(items) {
  return items
    .map(
      (item, i) => `<tr ${rowData(item, { order: i })}>
        <td>${scoreCell(item)}</td>
        <td>${vulnCell(item, { showStack: false })}</td>
        <td>${exploitPills(item, { inWild: false })}</td>
        <td class="nowrap">${deadlineHtml(item)}</td>
      </tr>`,
    )
    .join('');
}

/** Exploited and nobody has shown how: each row leads to its submit form. */
function needsRows(items) {
  return items
    .map(
      (item) => `<tr>
        <td>${scoreCell(item)}</td>
        <td>${vulnCell(item, { showStack: false })}</td>
        <td class="nowrap">${deadlineHtml(item)}</td>
        <td class="r nowrap"><a class="hm-submit" href="/cve/${encodeURIComponent(item.cveId)}#poc-submit">Submit a PoC →</a></td>
      </tr>`,
    )
    .join('');
}

export function homePage({ top = [], exploitedTotal = 0, needsPoc = [], generatedAt = null, origin, canonical, assetVersion }) {
  const endpoint = mcpEndpoint(origin);
  const gated = Boolean(config.mcpGatewayUrl && config.supabaseUrl);
  const claudeCommand = `claude mcp add --transport http cvefeed ${endpoint}`;
  const v = assetVersion ? `?v=${encodeURIComponent(assetVersion)}` : '';
  const asOf = generatedAt ? new Date(generatedAt) : null;
  const asOfText = asOf && !Number.isNaN(asOf.getTime())
    ? `${asOf.toISOString().slice(11, 16)} UTC, ${asOf.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' })}`
    : '';

  // Says what the product does; the counts belong in the table beside it.
  const lede =
    'cvefeed puts the vulnerabilities under active attack at the top, with the remediation deadline, the exploit code that exists and the version that fixes it. Everything else is ordered by how easy it would be to exploit.';

  const tabs = SCREENS.map(
    (s, i) => `<button type="button" role="tab" id="hm-tab-${s.id}" aria-controls="hm-panel-${s.id}" aria-selected="${i === 0}" tabindex="${i === 0 ? 0 : -1}">${escapeHtml(s.tab)}</button>`,
  ).join('');
  const panels = SCREENS.map(
    (s, i) => `<div class="hm-panel" role="tabpanel" id="hm-panel-${s.id}" aria-labelledby="hm-tab-${s.id}"${i === 0 ? '' : ' hidden'}>
      <p class="hm-panel-text">${escapeHtml(s.text)} <a href="${s.href}">${escapeHtml(s.cta)} →</a></p>
      <img class="hm-shot" src="/assets/shots/${s.id}.webp${v}" width="2000" height="1250" alt="${escapeHtml(s.alt)}" decoding="async">
    </div>`,
  ).join('');

  const body = `
  <div class="hm">
    <section class="hm-hero">
      <div class="hm-hero-copy">
        <h1 class="hm-title">Vulnerabilities, ranked by whether anyone is exploiting them.</h1>
        <p class="hm-lede">${escapeHtml(lede)}</p>
        <div class="hm-actions">
          <a class="btn hm-btn" href="/feed">Open the feed</a>
          <a class="btn2 hm-btn" href="#agents">Connect your agent</a>
        </div>
        <p class="hm-hero-note">For researchers: <a href="#research">exploited vulnerabilities still waiting for a proof of concept →</a></p>
      </div>
      ${
        top.length
          ? `<div class="hm-live">
              <div class="hm-live-head">
                <h2>Top of the feed${asOfText ? ` <span class="faint">at ${escapeHtml(asOfText)}</span>` : ''}</h2>
                <a href="/exploited">All ${fmt(exploitedTotal || top.length)} exploited →</a>
              </div>
              <div class="tablewrap"><table class="t hm-live-table"><thead><tr><th>Score</th><th>Vulnerability</th><th>Exploit code</th><th>Deadline</th></tr></thead><tbody>${liveRows(top)}</tbody></table></div>
            </div>`
          : ''
      }
    </section>

    <section class="hm-agent" id="agents" aria-labelledby="hm-agent-title">
      <div class="hm-intro">
        <h2 id="hm-agent-title" class="hm-h2">Give your agent the same ranking.</h2>
        <p class="hm-body">cvefeed is an MCP server. Ask Claude, Cursor, VS Code or Codex what to patch first, whether a CVE is being exploited, or which of your dependencies are vulnerable, and it answers from the feed, with deadlines and fixed versions, instead of from whatever the model remembers.</p>
      </div>
      <div class="hm-agent-grid">
        <div class="hm-connect">
          <div class="hm-field">
            <span class="hm-field-lbl">Server URL</span>
            <div class="hm-field-row"><code>${escapeHtml(endpoint)}</code>${copyButton('Copy', endpoint, 'Server URL copied')}</div>
          </div>
          <div class="hm-field">
            <span class="hm-field-lbl">Claude Code</span>
            <div class="hm-field-row"><code>${escapeHtml(claudeCommand)}</code>${copyButton('Copy', claudeCommand, 'Command copied')}</div>
          </div>
          <p class="hm-note">${gated ? 'Your client opens a sign-in the first time it connects. ' : ''}One-click installs for VS Code, Cursor and LM Studio, and setup for Codex, Copilot CLI, OpenCode, Zed and others, are on the setup page.</p>
          <div class="hm-actions"><a class="btn hm-btn" href="/mcp">Set up your client</a><a class="hm-text-link" href="/llms.txt">llms.txt</a></div>
        </div>
        <pre class="hm-transcript" aria-label="An agent asking cvefeed which dependencies have a working exploit"><span class="t-dim">&gt;</span> Which of my dependencies have a working exploit?

<span class="t-acc">check_dependencies</span> <span class="t-dim">package-lock.json</span>

Three to patch first, all with public exploit code:
  lodash    4.17.15  →  <span class="t-ok">4.18.0</span>   CVE-2026-4800    <span class="t-crit">9.8</span>
  minimist  1.2.0    →  <span class="t-ok">1.2.6</span>    CVE-2021-44906   <span class="t-crit">9.8</span>
  axios     0.21.0   →  <span class="t-ok">0.33.0</span>   CVE-2026-40175   <span class="t-high">8.1</span></pre>
      </div>
      <ul class="hm-tools" aria-label="Tools">${TOOLS.map(([name, line]) => `<li><code>${escapeHtml(name)}</code><span>${escapeHtml(line)}</span></li>`).join('')}</ul>
    </section>

    <section class="hm-research" id="research" aria-labelledby="hm-research-title">
      <div class="hm-intro">
        <h2 id="hm-research-title" class="hm-h2">Under attack, with no public proof of concept.</h2>
        <p class="hm-body">Some of the vulnerabilities being exploited in the wild right now have no public exploit code anywhere we can find. Defenders cannot reproduce them and scanners cannot check for them. If you have a working proof of concept, publish it here and it reaches everyone patching.</p>
      </div>
      <div class="hm-research-grid">
        ${
          needsPoc.length
            ? `<div class="hm-live">
                <div class="hm-live-head">
                  <h2>Waiting for a proof of concept</h2>
                  <a href="/exploited">All exploited →</a>
                </div>
                <div class="tablewrap"><table class="t hm-live-table hm-needs-table"><thead><tr><th>Score</th><th>Vulnerability</th><th>Deadline</th><th class="r"><span class="sr-only">Submit</span></th></tr></thead><tbody>${needsRows(needsPoc)}</tbody></table></div>
              </div>`
            : `<div class="hm-live hm-live-empty"><p class="hm-body">Every vulnerability page takes submissions.</p><div class="hm-actions"><a class="btn2 hm-btn" href="/exploited">Pick a vulnerability</a></div></div>`
        }
        <dl class="hm-terms">
          <div><dt>Reviewed by a person</dt><dd>Nothing is public until someone has read it. Submissions can be rejected.</dd></div>
          <div><dt>Credited to you</dt><dd>Under your name or handle, or anonymously if you leave it blank.</dd></div>
          <div><dt>Your licence</dt><dd>CC0, MIT, CC BY 4.0, or keep all rights and share it for education.</dd></div>
          <div><dt>Where it shows up</dt><dd>On the vulnerability page, in the API, and to every agent that calls <code>get_cve</code>.</dd></div>
          <div><dt>Disclosed issues only</dt><dd>The CVE must be published, and the work must come from testing you were authorised to do.</dd></div>
        </dl>
      </div>
      <p class="hm-aside">Looking for paid work? <a href="/earn">The programs that pay for findings →</a></p>
    </section>

    <section class="hm-screens" aria-labelledby="hm-screens-title">
      <div class="hm-section-head">
        <h2 id="hm-screens-title" class="hm-h2">The rest of the app</h2>
        <div class="hm-tabs" role="tablist" aria-label="Screens">${tabs}</div>
      </div>
      ${panels}
    </section>

    <section class="hm-faq" aria-labelledby="hm-faq-title">
      <h2 id="hm-faq-title" class="hm-h2">Questions</h2>
      <dl>${HOME_FAQ.map(([q, a]) => `<div><dt>${escapeHtml(q)}</dt><dd>${escapeHtml(a)}</dd></div>`).join('')}</dl>
    </section>
  </div>
  <script>
  (function () {
    var tabs = [].slice.call(document.querySelectorAll('.hm-tabs [role="tab"]'));
    function show(tab, focus) {
      tabs.forEach(function (t) {
        var on = t === tab;
        t.setAttribute('aria-selected', on);
        t.tabIndex = on ? 0 : -1;
        document.getElementById(t.getAttribute('aria-controls')).hidden = !on;
      });
      if (focus) tab.focus();
    }
    tabs.forEach(function (t, i) {
      t.addEventListener('click', function () { show(t); });
      t.addEventListener('keydown', function (e) {
        var d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
        if (d) { e.preventDefault(); show(tabs[(i + d + tabs.length) % tabs.length], true); }
      });
    });
  })();
  </script>`;

  // WebMCP: the tools a browser agent can call on this page. Loaded deferred,
  // and inert in browsers that have no navigator.modelContext.
  const webmcp = `<script src="/assets/webmcp.js${assetVersion ? `?v=${encodeURIComponent(assetVersion)}` : ''}" defer></script>`;

  return layout({
    title: 'cvefeed: know which vulnerabilities to patch first',
    description:
      'Know which vulnerabilities to patch first. cvefeed ranks every new CVE by evidence of exploitation. Free live feed, dependency check and MCP server.',
    canonical,
    body: body + webmcp,
    current: '/',
    assetVersion,
    jsonLd: [
      websiteJsonLd(origin),
      organizationJsonLd(origin),
      {
        '@context': 'https://schema.org',
        '@type': 'WebApplication',
        name: 'cvefeed',
        url: `${origin}/`,
        applicationCategory: 'SecurityApplication',
        operatingSystem: 'Any',
        description: 'Vulnerability intelligence ranked by real-world exploitation, with a dependency check and an MCP server for AI agents.',
        offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
        screenshot: `${origin}/og.png`,
      },
      {
        '@context': 'https://schema.org',
        '@type': 'FAQPage',
        mainEntity: HOME_FAQ.map(([q, a]) => ({ '@type': 'Question', name: q, acceptedAnswer: { '@type': 'Answer', text: a } })),
      },
    ],
  });
}

/**
 * The homepage as Markdown, for an agent that asks for it with
 * Accept: text/markdown. The same facts as the HTML - the feed's own numbers,
 * the top of the exploited list, the screens, the tools and the questions -
 * without the chrome, so it costs a fraction of the tokens.
 */
export function homeMarkdown({ top = [], exploitedTotal = 0, origin }) {
  const link = (path) => `${origin}${path}`;
  const line = (item) => {
    const deadline = item.kev?.dueDate ? `, KEV deadline ${String(item.kev.dueDate).slice(0, 10)}` : '';
    const score = item.score != null ? `CVSS ${item.score}` : 'unscored';
    const title = String(item.title ?? '').replace(/\s+/g, ' ').trim();
    return `- [${item.cveId}](${link(`/cve/${encodeURIComponent(item.cveId)}`)}) - ${score}${deadline}${title ? `: ${title}` : ''}`;
  };

  return `# cvefeed

> Vulnerabilities, ranked by whether anyone is exploiting them. A free live feed of every new CVE, a dependency check, and an MCP server for AI agents. No account needed to browse.

## Pages

- [Feed](${link('/feed')}): every new CVE, ranked by exploitation
- [Exploited](${link('/exploited')}): ${exploitedTotal} vulnerabilities confirmed exploited in the wild
- [Dependency check](${link('/dependencies')}): paste a lockfile; get vulnerable packages at their installed versions
- [AI stack](${link('/ai-stack')}): inference servers, agent frameworks, MCP servers, vector stores
- [API and MCP](${link('/mcp')}): connect an agent or call the HTTP API
- [About](${link('/about')}) and [contact](${link('/about#contact')})
- [Terms](${link('/terms')})
- [llms.txt](${link('/llms.txt')}): the full description for agents
- [MCP Server Card](${link('/.well-known/mcp/server-card.json')})

## Exploited now

${top.length ? top.map(line).join('\n') : '- No exploited vulnerabilities in the current window.'}

## MCP tools

Endpoint: ${origin}/mcp (streamable HTTP, no authentication)

${TOOLS.map(([name, text]) => `- \`${name}\` - ${text}`).join('\n')}

## HTTP API

- \`GET ${origin}/api/feed\` - the feed, with query, severity, source, stack, exploited, sort and paging
- \`GET ${origin}/api/cve/:id\` - one record
- \`POST ${origin}/api/dependencies/check\` - dependency sweep (needs an API key from ${origin}/mcp as a bearer token)
`;
}
