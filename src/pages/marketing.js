/**
 * The marketing pages: what cvefeed is for, for whom, and what a team gets.
 *
 *   /platform        how the feed, the checks, CI and agents fit together
 *   /enterprise      what changes for a team, and how a rollout goes
 *   /solutions       by team, with one page each (SOLUTIONS)
 *   /integrations    every place cvefeed connects to, and on which plan
 *   /trust           what is kept, what never is, who processes it
 *   /compare         against the tools a team would otherwise combine
 *   /changelog       what shipped, by date (changelog.js)
 *   /contact         the right route for sales, support, security and data
 *
 * Rules the copy keeps: every claim is something the service does today and
 * that another page or the code shows. No customer quotes, certifications or
 * usage numbers appear here; when there are real ones, they go in their own
 * section, sourced. Plan labels match /pricing.
 */
import config from '../config.js';
import { breadcrumbJsonLd, escapeHtml, ICON_CHECK, ISSUES_URL, layout, REPO_URL } from './layout.js';
import { calScript, salesButton } from './pricing.js';
import { mcpEndpoint, TOOLS } from './agents.js';
import { CLIENT_REPO } from './workspace.js';
import { ADVISORY_REPORT_URL, DISCLOSURE_DAYS } from './security.js';
import { CHANGELOG } from './changelog.js';
import { COMPARE_LINKS } from './site/compare.js';

export const SIGN_UP = '/signin?next=%2Fscans%2Fnew';

/* ---------- shared pieces ---------- */

export const arrow = (href, label, ext = false) =>
  `<a class="mk-link" href="${href}"${ext ? ' rel="noopener"' : ''}>${escapeHtml(label)} →</a>`;

/** Sign up or open the workspace, plus sales, in the hero and the closing band. */
export const actions = ({ sales = true, secondary = null } = {}) => `<div class="hm-actions">
    <a class="btn home-btn" href="${SIGN_UP}" data-when="out">Create an account</a>
    <a class="btn home-btn" href="/scans" data-when="in">Open your workspace</a>
    ${secondary ? `<a class="btn2 home-btn" href="${secondary[0]}">${escapeHtml(secondary[1])}</a>` : ''}
    ${sales ? salesButton('Talk to sales', 'btn2 home-btn') : ''}
  </div>`;

export const hero = ({ eyebrow, title, lead = '', lede, body = '' }) => `<header class="mk-hero">
    <p class="home-eyebrow">${escapeHtml(eyebrow)}</p>
    <h1 class="mk-title">${escapeHtml(title)}${lead ? `<span>${escapeHtml(lead)}</span>` : ''}</h1>
    <p class="home-lede">${lede}</p>
    ${body}
  </header>`;

export const sectionHead = (eyebrow, title, intro = '', id = '') => `<p class="home-eyebrow">${escapeHtml(eyebrow)}</p>
      <h2 class="home-h2"${id ? ` id="${id}"` : ''}>${escapeHtml(title)}</h2>${intro ? `<p class="home-body">${intro}</p>` : ''}`;

/** A card: a label, a title, a line and an optional link. Plan, when given, is shown as a tag. */
export const card = ({ label = '', title, text, href = '', link = '', plan = '' }) => `<div class="mk-card">
    ${label || plan ? `<div class="mk-card-top">${label ? `<span class="mk-num">${escapeHtml(label)}</span>` : ''}${plan ? `<span class="mk-plan${plan === 'Enterprise' ? ' is-ent' : ''}">${escapeHtml(plan)}</span>` : ''}</div>` : ''}
    <h3>${escapeHtml(title)}</h3>
    <p>${text}</p>
    ${href ? arrow(href, link || 'Learn more') : ''}
  </div>`;

export const grid = (cards, cols = 3) => `<div class="mk-grid mk-grid-${cols}">${cards.map(card).join('')}</div>`;

export const checks = (items) =>
  `<ul class="price-list mk-checks">${items
    .map(([t, d]) => `<li>${ICON_CHECK}<div><strong>${escapeHtml(t)}</strong>${d ? `<span>${d}</span>` : ''}</div></li>`)
    .join('')}</ul>`;

export const steps = (items) =>
  `<ol class="mk-steps">${items
    .map(([t, d], i) => `<li><span class="mk-step-n">${String(i + 1).padStart(2, '0')}</span><strong>${escapeHtml(t)}</strong><span>${d}</span></li>`)
    .join('')}</ol>`;

export const faq = (title, items) => `<section class="mk-sec home-faq" aria-label="${escapeHtml(title)}">
      <h2 class="home-h2">${escapeHtml(title)}</h2>
      <dl>${items.map(([q, a]) => `<div><dt>${escapeHtml(q)}</dt><dd>${escapeHtml(a)}</dd></div>`).join('')}</dl>
    </section>`;

export const faqJsonLd = (items) => ({
  '@context': 'https://schema.org',
  '@type': 'FAQPage',
  mainEntity: items.map(([q, a]) => ({ '@type': 'Question', name: q, acceptedAnswer: { '@type': 'Answer', text: a } })),
});

export const band = (title, text, opts) => `<section class="mk-sec mk-band">
      <div><h2 class="home-h2">${escapeHtml(title)}</h2><p class="home-body">${text}</p></div>
      ${actions(opts)}
    </section>`;

/** Every marketing page goes through here: same width, Cal.com loaded, a breadcrumb in JSON-LD. */
export function page({ title, description, origin, canonical, path, crumb, body, assetVersion, jsonLd = [] }) {
  const v = assetVersion ? `?v=${encodeURIComponent(assetVersion)}` : '';
  return layout({
    title,
    description,
    canonical,
    body: `<div class="mk">${body}</div>${calScript(v)}`,
    current: path,
    assetVersion,
    jsonLd: [breadcrumbJsonLd(origin, [['Home', '/'], ...crumb]), ...jsonLd],
  });
}

/* ---------- facts shared by several pages ---------- */

/** The registers merged into the feed, and what each adds. Same list as /about. */
export const SOURCES = [
  ['NVD', 'CVE records, CVSS scores, CWE and affected products (CPE).'],
  ['CISA KEV', 'Vulnerabilities confirmed exploited in the wild, with the date added and the remediation deadline.'],
  ['GitHub Advisories', 'Package advisories with affected and fixed version ranges.'],
  ['ENISA EUVD', 'The EU vulnerability database, with its own identifiers and scoring.'],
  ['CISA advisories and Vulnrichment', 'ICS and other advisories, and SSVC decision points: exploitation and automatable.'],
  ['FIRST EPSS', 'The probability of exploitation in the next 30 days, refreshed daily.'],
  ['Metasploit, Exploit-DB, Nuclei', 'Weaponised modules, published exploits and detection templates, linked on each CVE.'],
  ['Public PoC repositories', 'Proof-of-concept code, plus community PoCs reviewed by a person before they appear.'],
  ['OSV.dev', 'Matching lockfiles to advisories at the exact installed version, direct and transitive.'],
];

const RANKING = [
  ['Exploited in the wild', 'Listed in CISA KEV. The newest additions first, because their deadline is nearest.'],
  ['Exploit code exists', 'A Metasploit module, then a published exploit, then a proof of concept, then a scanner template.'],
  ['Severity', 'CVSS, with EPSS and SSVC alongside so you can see likelihood as well as impact.'],
  ['Recency', 'Publication date breaks the remaining ties.'],
];

/* ---------- /platform ---------- */

export function platformPage({ origin, canonical, assetVersion }) {
  const endpoint = mcpEndpoint(origin);
  const body = `
    ${hero({
      eyebrow: 'Platform',
      title: 'Exploit intelligence, wired into how you ship.',
      lead: 'One ranking for the feed, your lockfiles, CI and your agents.',
      lede: 'cvefeed merges every new CVE from five public registers, adds the evidence that attackers use it, and matches it against the exact versions your projects run. Your team sees the handful that matter, in the place they already work.',
      body: actions({ secondary: ['/feed', 'Browse the feed'] }),
    })}

    <section class="mk-sec" aria-labelledby="pf-how">
      ${sectionHead('How it works', 'From thousands of CVEs a month to the few you have to fix.', '', 'pf-how')}
      ${steps([
        ['Collect', 'Every new record from NVD, CISA KEV, GitHub Advisories, ENISA EUVD and CISA advisories, merged by CVE ID.'],
        ['Add evidence', 'Exploit code by maturity, KEV deadlines, EPSS and CISA SSVC on every record, with links to the sources.'],
        ['Match your code', 'Lockfiles checked at the installed version, direct and transitive, from CI, the GitHub App, the CLI or a paste.'],
        ['Tell the right people', 'The feed, your workspace, alerts in Slack or Teams, a failing build, the API, or your coding agent.'],
      ])}
    </section>

    <section class="mk-sec" aria-labelledby="pf-parts">
      ${sectionHead('What is in it', 'Six parts, one ranking underneath.', 'Each part answers from the same data in the same order, so the feed, CI and an agent never disagree about what to fix first.', 'pf-parts')}
      ${grid([
        { label: 'Feed', title: 'Exploit-ranked feed', text: 'Every new CVE, exploited first, with the KEV deadline, every known exploit and the fixed versions. No account needed to browse.', href: '/platform/exploit-intelligence', link: 'Exploit-ranked feed', plan: 'Free' },
        { label: 'Workspace', title: 'Dependency checks and findings', text: 'Projects, scan history and a findings-first dashboard. Lockfiles are read and discarded; only findings are kept.', href: '/platform/dependency-monitoring', link: 'Dependency monitoring', plan: 'Free' },
        { label: 'Watch', title: 'Hourly watch and alerts', text: 'Each project re-checked every hour. A new advisory, KEV listing or exploit on a version you run alerts once, in Slack, Teams or a signed webhook.', href: '/platform/alerts', link: 'Hourly watch and alerts', plan: 'Enterprise' },
        { label: 'CI', title: 'CI gate and GitHub App', text: 'Fail a build only when exploit code exists, or let the GitHub App read the repositories you choose, with no key or workflow to commit.', href: '/platform/ci-gate', link: 'CI gate and GitHub App', plan: 'Free' },
        { label: 'Triage', title: 'Decisions and VEX', text: 'Mark findings not affected, fixed or risk accepted, with a reason and an end date, and export them as OpenVEX.', href: '/platform/triage-vex', link: 'Triage and VEX', plan: 'Free' },
        { label: 'Agents', title: 'MCP server and API', text: 'Claude, Cursor, VS Code and Codex answer from the feed instead of from memory. The same data over a REST API.', href: '/platform/mcp-server', link: 'MCP server and API', plan: 'Free' },
      ])}
    </section>

    <section class="mk-sec mk-split" aria-labelledby="pf-rank">
      <div>${sectionHead('The ranking', 'What goes first, and why.', 'The order is fixed and public, so a ranking can be argued with. It is the same in the feed, the dashboard, CI and every MCP tool.', 'pf-rank')}
        ${arrow('/ai-stack#method', 'Read the methodology')}</div>
      ${steps(RANKING)}
    </section>

    <section class="mk-sec" aria-labelledby="pf-agents">
      ${sectionHead('For coding agents', 'Your agent checks before it suggests an upgrade.', `cvefeed is an MCP server at <code>${escapeHtml(endpoint)}</code>. Its tools are the same questions your team asks:`, 'pf-agents')}
      <ul class="mk-tools">${TOOLS.map(([name, line]) => `<li><code>${escapeHtml(name)}</code><span>${escapeHtml(line)}</span></li>`).join('')}</ul>
    </section>

    <section class="mk-sec" aria-labelledby="pf-data">
      ${sectionHead('Data', 'Where every fact comes from.', 'Each record links back to the register or repository it came from. When a register is slow or refuses requests, <a href="/healthz">the health endpoint</a> and the <code>feed_status</code> tool say so.', 'pf-data')}
      <div class="tablewrap scroll mk-table"><table class="t"><thead><tr><th>Source</th><th>What it adds</th></tr></thead>
        <tbody>${SOURCES.map(([s, d]) => `<tr><td>${escapeHtml(s)}</td><td>${escapeHtml(d)}</td></tr>`).join('')}</tbody></table></div>
    </section>

    ${band('Start with one lockfile.', 'Paste it on the homepage with no account, or add a project and let cvefeed keep watching it.', { secondary: ['/dependencies', 'Check a lockfile'] })}`;

  return page({
    title: 'Platform: the exploit-ranked feed, dependency checks, CI and MCP | cvefeed',
    description: 'How cvefeed works: five public registers merged, exploit evidence added, lockfiles matched at installed versions, and one ranking delivered to the feed, CI, alerts and coding agents.',
    origin,
    canonical,
    path: '/platform',
    crumb: [['Platform', '/platform']],
    body,
    assetVersion,
  });
}

/* ---------- /enterprise ---------- */

const ENTERPRISE_FAQ = [
  ['Do you need access to our source code?', 'No. cvefeed reads lockfiles and manifests, from CI, the CLI, the GitHub App or a paste, and discards them after matching. Only the findings are kept, and the full package list only if you turn the inventory on.'],
  ['How are alerts kept from becoming noise?', 'Each change alerts once. Findings you marked not affected stay quiet, and accepted risks alert only when their end date is near.'],
  ['Which channels can alerts go to?', 'Slack, Microsoft Teams, or a signed webhook you can route into a SIEM, a ticketing system or anything else that takes HTTP.'],
  ['How is Enterprise priced?', 'By the volume and support you need. Book a call and we will agree it with you, including invoicing and terms.'],
  ['Can we keep our Free accounts and data?', 'Yes. Moving to Enterprise keeps your projects, scan history and API keys; only the limits, alerts and support change.'],
];

export function enterprisePage({ origin, canonical, assetVersion }) {
  const body = `
    ${hero({
      eyebrow: 'Enterprise',
      title: 'For teams that own the fix.',
      lead: 'Hourly watch, alerts where you work, and a direct line to us.',
      lede: 'Security and platform teams use cvefeed to know, within the hour, when something attackers use lands on a version they run, and to prove what they decided about everything else.',
      body: `<div class="hm-actions">${salesButton('Talk to sales', 'btn home-btn')}<a class="btn2 home-btn" href="/pricing">Compare plans</a></div>`,
    })}

    <section class="mk-sec" aria-labelledby="ent-what">
      ${sectionHead('What changes', 'Everything in Free, kept current for you.', '', 'ent-what')}
      ${grid([
        { title: 'Hourly dependency refresh', text: 'Every project you keep is re-matched against OSV.dev each hour, so your findings are current before anyone opens them.' },
        { title: 'Alerts in Slack, Teams or a webhook', text: 'A new advisory on one of your packages, a CISA KEV listing, new exploit code, an EPSS jump, SSVC calling it active, or an accepted risk about to end.' },
        { title: 'Limits sized to your volume', text: 'Higher MCP, dependency-check and API limits from day one, raised further to match your pipelines and agents.' },
        { title: 'Onboarding with the team', text: 'Help wiring cvefeed into CI, your agents and your triage process, so the first week ends with real findings, not a setup task.' },
        { title: 'A named contact', text: 'Direct support from the people who build cvefeed, instead of the public tracker.' },
        { title: 'Invoicing and agreed terms', text: 'Billing, procurement and your security review handled with you, on terms you agree to.' },
      ])}
    </section>

    <section class="mk-sec mk-split" aria-labelledby="ent-review">
      <div>${sectionHead('Security review', 'Easy to say yes to.', 'What your security and procurement reviewers will ask, answered before they ask.', 'ent-review')}
        ${arrow('/trust', 'Open the trust center')}</div>
      ${checks([
        ['Lockfiles are never stored', 'They are read, matched and discarded. Only findings are kept.'],
        ['No source code access', 'The GitHub App reads lockfiles in the repositories you choose, in memory.'],
        ['Sign-in through Google or GitHub', 'No passwords are stored. API keys are kept as a one-way hash.'],
        ['Every agent call logged', 'Tool, outcome and client name, so you can see what your agents asked.'],
        ['Open source', `The service and the <a href="${CLIENT_REPO}" rel="noopener">CLI and GitHub Action</a> are public, so your reviewers can read the code.`],
        ['A published disclosure policy', `Private reporting and a ${DISCLOSURE_DAYS}-day disclosure window, with fixed issues published as advisories.`],
      ])}
    </section>

    <section class="mk-sec" aria-labelledby="ent-roll">
      ${sectionHead('Rollout', 'How a rollout goes.', '', 'ent-roll')}
      ${steps([
        ['A 30-minute call', 'Your stack, your pipelines and where alerts should land. We agree limits and terms.'],
        ['Connect repositories', 'Install the GitHub App, or add the GitHub Action or CLI to any CI. Findings appear after the first scan.'],
        ['Route alerts', 'Point Slack, Teams or a signed webhook at the channels that own the fix.'],
        ['Set your triage policy', 'Decide what counts as not affected or accepted, with end dates, and export it as OpenVEX for auditors and customers.'],
      ])}
    </section>

    ${faq('Questions', ENTERPRISE_FAQ)}

    <section class="mk-sec mk-band">
      <div><h2 class="home-h2">See it on your own stack.</h2><p class="home-body">Bring a lockfile to the call and we will walk through what cvefeed finds in it.</p></div>
      <div class="hm-actions">${salesButton('Talk to sales', 'btn home-btn')}<a class="btn2 home-btn" href="/contact">Other ways to reach us</a></div>
    </section>`;

  return page({
    title: 'cvefeed Enterprise: hourly dependency watch, alerts and support',
    description: 'cvefeed for security and platform teams: hourly re-checks, alerts in Slack, Teams or a webhook, the GitHub App, higher limits, onboarding and a named contact.',
    origin,
    canonical,
    path: '/enterprise',
    crumb: [['Enterprise', '/enterprise']],
    body,
    assetVersion,
    jsonLd: [faqJsonLd(ENTERPRISE_FAQ)],
  });
}

/* ---------- /solutions ---------- */

/** One page per team. Each names the problem in that team's words, then what in cvefeed answers it. */
export const SOLUTIONS = [
  {
    id: 'appsec',
    team: 'Application security',
    hint: 'Fix what attackers use, not the longest list',
    title: 'Fix the vulnerabilities attackers use, not the longest list.',
    lead: 'For application and product security teams.',
    lede: 'Scanners report every advisory that matches. cvefeed puts the ones with exploit code and a KEV listing at the top, at the version you actually run, so the first ten findings are the ten worth a ticket.',
    problems: [
      ['Every scan is hundreds of findings', 'Most have no known exploit. Ranking by exploit evidence first leaves a short list engineers will act on.'],
      ['Developers ask "is this real?"', 'Each finding links to the exploit code, the KEV entry and the fixed version, so the answer is on the page.'],
      ['Decisions get lost in spreadsheets', 'Not affected, fixed and risk accepted are recorded with a reason and an end date, and export as OpenVEX.'],
    ],
    parts: [
      { title: 'Findings dashboard', text: 'Open findings across projects, exploited first, with the fix for each.', href: '/docs/dashboard', link: 'Read the guide' },
      { title: 'Triage decisions and VEX', text: 'Reasons, end dates and an OpenVEX export your customers and auditors can read.', href: '/docs/dashboard', link: 'How triage works' },
      { title: 'CI gate', text: 'Fail a build only when exploit code exists, so the gate is trusted rather than bypassed.', href: '/docs/ci', link: 'Set up CI' },
    ],
  },
  {
    id: 'vulnerability-management',
    team: 'Vulnerability management',
    hint: 'KEV deadlines with the evidence on each CVE',
    title: 'Meet KEV deadlines with the evidence on every CVE.',
    lead: 'For vulnerability management and SOC teams.',
    lede: 'CISA adds exploited vulnerabilities to its KEV catalog with a remediation deadline. cvefeed shows each one the day it lands, with the due date, the exploit code that exists and the versions that fix it.',
    problems: [
      ['KEV moves faster than NVD', 'New KEV entries often arrive before NVD scores them. cvefeed lists them at once, unscored if need be, with the deadline.'],
      ['Likelihood is spread across five sites', 'EPSS, CISA SSVC, Metasploit, Exploit-DB and Nuclei sit on one record instead of five tabs.'],
      ['Reports need a source for every claim', 'Every fact on a CVE page links to the register or repository it came from.'],
    ],
    parts: [
      { title: 'Exploited list', text: 'Everything confirmed exploited, newest first, with deadlines and code.', href: '/exploited', link: 'Open the list' },
      { title: 'Vendor and product hubs', text: 'Exposure by vendor and product, for the systems you run that are not in a lockfile.', href: '/vendor', link: 'Browse vendors' },
      { title: 'API and webhooks', text: 'Pull the feed into your SIEM or ticketing, or have alerts posted to it.', href: '/docs/api', link: 'API reference' },
    ],
  },
  {
    id: 'ai-engineering',
    team: 'AI engineering',
    hint: 'Your model servers, agent frameworks and MCP servers',
    title: 'Know when your AI stack is being exploited.',
    lead: 'For teams building with models and agents.',
    lede: 'Inference servers, agent frameworks, vector stores and MCP servers ship fast and get attacked fast. cvefeed gives the AI stack a view of its own, and gives your coding agents a source to check before they suggest a version.',
    problems: [
      ['The AI stack is new and moves weekly', 'A dedicated view tracks model servers, agent frameworks, MCP servers and vector stores by category.'],
      ['Agents answer from stale memory', 'Over MCP, the agent checks the feed and your lockfile, so a suggested upgrade is not itself vulnerable.'],
      ['Names come before CVE IDs', 'Research by nickname finds the CVE IDs for issues too new for the registers.'],
    ],
    parts: [
      { title: 'AI stack view', text: 'Vulnerabilities in the AI and agent ecosystem, by category, exploited first.', href: '/ai-stack', link: 'Open the AI stack' },
      { title: 'MCP server', text: 'One-click installs for Claude, Cursor, VS Code and Codex.', href: '/mcp', link: 'Connect an agent' },
      { title: 'Lockfile check', text: 'Python, JavaScript, Go and more, at the installed version.', href: '/dependencies', link: 'Check a lockfile' },
    ],
  },
  {
    id: 'platform-teams',
    team: 'Platform and DevOps',
    hint: 'One check in every pipeline, quiet until it matters',
    title: 'One check in every pipeline, quiet until it matters.',
    lead: 'For platform, DevOps and developer experience teams.',
    lede: 'Add cvefeed once and every repository is covered: the GitHub App with nothing to commit, or one step in any CI. Builds fail only when exploit code exists, and each finding says what to change in the project’s own package manager.',
    problems: [
      ['Gates that cry wolf get switched off', 'Failing on exploit code, not on every advisory, keeps the gate on.'],
      ['Rolling a tool out to every repo is slow', 'The GitHub App covers the repositories you choose, rescanning when a lockfile changes.'],
      ['"Upgrade lodash" is not an instruction', 'Each finding gives the command in the lockfile’s own tool, such as npm, Yarn, pnpm, Composer, Cargo or pip-compile, or names the parent to upgrade when one pins it.'],
    ],
    parts: [
      { title: 'GitHub App', text: 'Pick repositories; each lockfile becomes a project with push rescans.', href: '/docs/ci', link: 'Set it up' },
      { title: 'GitHub Action and CLI', text: `Open source, in <a href="${CLIENT_REPO}" rel="noopener">d0gra/cvefeed-client</a>, for GitHub Actions or any other CI.`, href: '/docs/ci', link: 'CI guide' },
      { title: 'API keys and limits', text: 'Keys for CI and headless agents, with usage you can see.', href: '/docs/keys-and-limits', link: 'Keys and limits' },
    ],
  },
];

export const solutionById = (id) => SOLUTIONS.find((s) => s.id === id) ?? null;

export function solutionsIndexPage({ origin, canonical, assetVersion }) {
  const body = `
    ${hero({
      eyebrow: 'Solutions',
      title: 'One ranking, read four ways.',
      lead: 'Pick the team closest to yours.',
      lede: 'AppSec wants fewer, truer findings. Vulnerability management wants deadlines and evidence. AI teams want their stack watched. Platform teams want one check that stays on. cvefeed is the same data underneath all four.',
      body: actions(),
    })}
    <section class="mk-sec">
      ${grid(
        SOLUTIONS.map((s) => ({ label: s.team, title: s.title, text: escapeHtml(s.lede), href: `/solutions/${s.id}`, link: `cvefeed for ${s.team.toLowerCase()}` })),
        2,
      )}
    </section>
    ${band('Not sure where you fit?', 'Tell us how your team works and we will show you the parts that matter for it.')}`;

  return page({
    title: 'Solutions by team: AppSec, vulnerability management, AI and platform | cvefeed',
    description: 'How application security, vulnerability management, AI engineering and platform teams use cvefeed’s exploit-ranked feed, dependency checks, CI gate and MCP server.',
    origin,
    canonical,
    path: '/solutions',
    crumb: [['Solutions', '/solutions']],
    body,
    assetVersion,
  });
}

export function solutionPage(solution, { origin, canonical, assetVersion }) {
  const s = solution;
  const others = SOLUTIONS.filter((o) => o.id !== s.id);
  const body = `
    <nav class="crumbs mk-crumbs"><a href="/solutions">Solutions</a> <span>/</span> <span>${escapeHtml(s.team)}</span></nav>
    ${hero({ eyebrow: s.team, title: s.title, lead: s.lead, lede: escapeHtml(s.lede), body: actions() })}

    <section class="mk-sec" aria-labelledby="sol-problems">
      ${sectionHead('The problem', 'What gets in the way today.', '', 'sol-problems')}
      ${grid(s.problems.map(([title, text]) => ({ title, text: escapeHtml(text) })))}
    </section>

    <section class="mk-sec" aria-labelledby="sol-parts">
      ${sectionHead('What you use', 'The parts of cvefeed that answer it.', '', 'sol-parts')}
      ${grid(s.parts)}
    </section>

    <section class="mk-sec" aria-labelledby="sol-more">
      ${sectionHead('Other teams', 'The same ranking, read another way.', '', 'sol-more')}
      <ul class="mk-others">${others.map((o) => `<li><a href="/solutions/${o.id}"><strong>${escapeHtml(o.team)}</strong><span>${escapeHtml(o.hint)}</span></a></li>`).join('')}</ul>
    </section>

    ${band('Try it on your own lockfile.', 'No account needed for the first check. Add a project when you want cvefeed to keep watching.', { secondary: ['/dependencies', 'Check a lockfile'] })}`;

  return page({
    title: `cvefeed for ${s.team.toLowerCase()}: ${s.title.replace(/\.$/, '')}`,
    description: `${s.lede}`.slice(0, 300),
    origin,
    canonical,
    path: '/solutions',
    crumb: [['Solutions', '/solutions'], [s.team, `/solutions/${s.id}`]],
    body,
    assetVersion,
  });
}

/* ---------- /integrations ---------- */

const INTEGRATIONS = [
  {
    group: 'Source control and CI',
    items: [
      ['GitHub App', 'Choose repositories; each lockfile is a project, rescanned on push to the default branch.', 'Free', '/integrations/github-app'],
      ['GitHub Action', 'One step in a workflow. Fail on exploit code, on any vulnerability, or report only.', 'Free', '/integrations/github-actions'],
      ['GitLab, Bitbucket, CircleCI, Jenkins', 'The open-source CLI in any CI, with an API key.', 'Free', '/integrations/gitlab-ci'],
    ],
  },
  {
    group: 'Alerts',
    items: [
      ['Slack', 'One message per change, with the fix, in the channel you choose.', 'Enterprise', '/integrations/slack'],
      ['Microsoft Teams', 'The same alerts, posted to a Teams channel.', 'Enterprise', '/integrations/microsoft-teams'],
      ['Signed webhook', 'JSON with a signature, for a SIEM, a ticketing system or your own automation.', 'Enterprise', '/integrations/webhooks'],
    ],
  },
  {
    group: 'AI agents',
    items: [
      ['Claude and Claude Code', 'Add the MCP server in one command; the sign-in opens on first use.', 'Free', '/integrations/claude-code'],
      ['Cursor', 'One-click install from the MCP page.', 'Free', '/integrations/cursor'],
      ['VS Code', 'One-click install for VS Code agent mode.', 'Free', '/integrations/vs-code'],
      ['Codex', 'Copy two commands: add the server, then sign in.', 'Free', '/integrations/codex'],
    ],
  },
  {
    group: 'Data out',
    items: [
      ['REST API', 'The feed, single records, dependency checks and reference data.', 'Free', '/integrations/rest-api'],
      ['OpenVEX export', 'Your triage decisions as a standard VEX document.', 'Free', '/integrations/openvex'],
      ['llms.txt and Markdown', 'Every page readable by agents, with a site description at /llms.txt.', 'Free', '/llms.txt'],
    ],
  },
];

/** Each ecosystem's own page, by the label home.js gives it. */
const LANG_PAGE = { 'JavaScript (npm, Yarn)': 'npm', JavaScript: 'npm', Python: 'python', Go: 'go', Rust: 'rust', Ruby: 'ruby', PHP: 'php' };

const ECOSYSTEMS = [
  ['JavaScript', 'package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, package.json'],
  ['Python', 'requirements.txt, poetry.lock, Pipfile.lock'],
  ['Go', 'go.mod'],
  ['Rust', 'Cargo.lock'],
  ['Ruby', 'Gemfile.lock'],
  ['PHP', 'composer.lock'],
];

export function integrationsPage({ origin, canonical, assetVersion, ecosystems = null }) {
  const eco = ecosystems?.length ? ecosystems.map((e) => [e.label, e.files.join(', ')]) : ECOSYSTEMS;
  const body = `
    ${hero({
      eyebrow: 'Integrations',
      title: 'Works where your team already works.',
      lead: 'GitHub, any CI, Slack, Teams and your coding agents.',
      lede: 'cvefeed reads lockfiles from where they live and sends answers to where people look. Nothing to host, and nothing that needs your source code.',
      body: actions({ sales: false, secondary: ['/docs', 'Read the docs'] }),
    })}
    ${INTEGRATIONS.map(
      (g) => `<section class="mk-sec mk-sec-tight" aria-label="${escapeHtml(g.group)}">
      <h2 class="mk-h3">${escapeHtml(g.group)}</h2>
      ${grid(g.items.map(([title, text, plan, href]) => ({ title, text: escapeHtml(text), plan, href, link: 'Set up' })), g.items.length === 4 ? 4 : 3)}
    </section>`,
    ).join('')}
    <section class="mk-sec mk-sec-tight" aria-label="Lockfiles">
      <h2 class="mk-h3">Lockfiles and manifests</h2>
      <div class="tablewrap scroll mk-table"><table class="t"><thead><tr><th>Ecosystem</th><th>Files</th></tr></thead>
        <tbody>${eco.map(([l, f]) => `<tr><td>${LANG_PAGE[l] ? `<a href="/integrations/${LANG_PAGE[l]}">${escapeHtml(l)}</a>` : escapeHtml(l)}</td><td class="mono">${escapeHtml(f)}</td></tr>`).join('')}</tbody></table></div>
      <p class="home-caption">Lockfiles give exact versions, so findings are exact. A manifest alone gives ranges, and the check says when it is partial.</p>
    </section>
    ${band('Missing an integration?', `Tell us on the <a href="${ISSUES_URL}" rel="noopener">issue tracker</a>, or bring it to a call.`)}`;

  return page({
    title: 'Integrations: GitHub, CI, Slack, Teams and MCP clients | cvefeed',
    description: 'Where cvefeed connects: the GitHub App and Action, a CLI for any CI, alerts in Slack, Teams or a signed webhook, MCP for Claude, Cursor, VS Code and Codex, and a REST API.',
    origin,
    canonical,
    path: '/integrations',
    crumb: [['Integrations', '/integrations']],
    body,
    assetVersion,
  });
}

/* ---------- /trust ---------- */

export function trustPage({ origin, canonical, assetVersion }) {
  const email = config.contactEmail ? ` or <a href="mailto:${escapeHtml(config.contactEmail)}">${escapeHtml(config.contactEmail)}</a>` : '';
  const body = `
    ${hero({
      eyebrow: 'Trust center',
      title: 'What we keep, and what we never do.',
      lead: 'For the people who review tools before your team uses them.',
      lede: 'cvefeed is built to need as little of yours as possible: lockfiles, not source code, and only the findings kept. This page collects what a security review asks, with links to the policies behind each answer.',
      body: `<div class="hm-actions">${salesButton('Book a security review call', 'btn home-btn')}<a class="btn2 home-btn" href="/trust/security-review">Security review answers</a></div>`,
    })}

    <section class="mk-sec" aria-labelledby="tr-glance">
      ${sectionHead('At a glance', 'The short answers.', '', 'tr-glance')}
      ${grid([
        { label: 'Never kept', title: 'Your lockfiles and source code', text: 'Lockfiles are read in memory, matched and discarded. cvefeed never asks for source code.' },
        { label: 'Kept', title: 'Findings, and only what you turn on', text: 'Saved checks keep the vulnerable packages and fixes. The full package list is kept only with the inventory switched on.' },
        { label: 'Accounts', title: 'No passwords stored', text: 'Sign-in goes through Google or GitHub. API keys are stored as a one-way hash and shown once.' },
        { label: 'Agents', title: 'Every MCP call logged', text: 'Tool, a short summary of arguments, outcome and client name, so usage can be shown and abuse found.' },
        { label: 'Code', title: 'Open to read', text: `The service and the client are public on GitHub, so a reviewer can check any answer on this page.` },
        { label: 'Disclosure', title: `A ${DISCLOSURE_DAYS}-day policy`, text: 'Private reporting through GitHub, safe harbour for good-faith research, and fixes published as advisories.' },
      ])}
    </section>

    <section class="mk-sec" aria-labelledby="tr-data">
      ${sectionHead('Data handling', 'What each feature keeps.', '', 'tr-data')}
      <div class="tablewrap scroll mk-table"><table class="t"><thead><tr><th>Feature</th><th>Kept</th><th>Not kept</th></tr></thead><tbody>
        <tr><td>Account</td><td>Name, email, sign-in provider ID, usage against limits</td><td>Passwords</td></tr>
        <tr><td>API keys</td><td>A one-way hash of each key</td><td>The key itself, after it is shown once</td></tr>
        <tr><td>Dependency check</td><td>Project name, vulnerable packages and fixes; CI provider, repository, branch and commit for CI runs</td><td>The lockfile or manifest</td></tr>
        <tr><td>Inventory (off by default)</td><td>Ecosystem, name and version of each package</td><td>The file; deleted when you turn it off</td></tr>
        <tr><td>GitHub App</td><td>Findings for each lockfile in the repositories you chose</td><td>Source code and lockfile contents</td></tr>
        <tr><td>MCP and API calls</td><td>Tool, argument summary, outcome, client name, a hash of the network address</td><td>The network address itself</td></tr>
      </tbody></table></div>
      <p class="home-caption">The <a href="/privacy">privacy policy</a> and the <a href="/docs/data-and-privacy">data and privacy guide</a> are the full statements; this table summarises them.</p>
    </section>

    <section class="mk-sec mk-split" aria-labelledby="tr-sub">
      <div>${sectionHead('Subprocessors', 'Who else handles data.', 'Services that process data for cvefeed, or receive it because a feature needs them.', 'tr-sub')}</div>
      ${checks([
        ['Supabase', 'Sign-in, accounts, keys, usage and check history.'],
        ['Google and GitHub', 'Sign-in, when you choose them. GitHub also for the GitHub App.'],
        ['OSV.dev (Google)', 'Package names and versions, to look up advisories. Nothing that identifies you.'],
        ['A web search provider', 'Only the phrase, when an agent asks to research a vulnerability by name.'],
        ['Google Fonts', 'The site’s typefaces.'],
        ['Cal.com', 'Booking, when you schedule a call with us.'],
        ['Our hosting provider', 'Runs the servers and sees ordinary request traffic.'],
      ])}
    </section>

    <section class="mk-sec" aria-labelledby="tr-int">
      ${sectionHead('Data integrity', 'Honest about what the feed knows.', 'cvefeed is only as current as the registers it reads, and it says so when one is late.', 'tr-int')}
      ${grid([
        { title: 'Sourced on every record', text: 'Each CVE page links to NVD, CISA, GitHub, EUVD and the exploit repositories it draws on.', href: '/ai-stack#method', link: 'Methodology' },
        { title: 'Health you can check', text: 'The health endpoint and the feed_status tool report which sources answered and when.', href: '/healthz', link: 'Health endpoint' },
        { title: 'Community code is reviewed', text: 'A person reviews every community proof of concept before it is shown, and the terms say how it may be used.', href: '/terms', link: 'Terms of service' },
      ])}
    </section>

    <section class="mk-sec" aria-labelledby="tr-report">
      ${sectionHead('Report a problem', 'Found a flaw in cvefeed?', `Report it privately through <a href="${ADVISORY_REPORT_URL}" rel="noopener">GitHub private vulnerability reporting</a>${email}. The <a href="/security">disclosure policy</a> covers scope, safe harbour and timelines, and <a href="/.well-known/security.txt">security.txt</a> points to it.`, 'tr-report')}
    </section>

    ${band('Need a questionnaire answered?', 'Book a call and we will go through your security review with you, or <a href="/contact">reach us another way</a>.', { secondary: null })}`;

  return page({
    title: 'Trust center: data handling, subprocessors and disclosure | cvefeed',
    description: 'What cvefeed keeps and never keeps, who processes data, how records are sourced, and how to report a flaw: the answers a security review asks for.',
    origin,
    canonical,
    path: '/trust',
    crumb: [['Trust center', '/trust']],
    body,
    assetVersion,
  });
}

/* ---------- /compare ---------- */

const COMPARE = [
  {
    id: 'cve-databases',
    them: 'CVE databases',
    examples: 'NVD, CVE.org, vendor portals',
    good: 'The authoritative record of what was published, with scores and affected products. cvefeed is built on them.',
    gap: 'They list every CVE with equal weight, and scoring often lags publication. Whether anyone is exploiting it, and whether you run it, is left to you.',
    us: 'cvefeed merges five registers by CVE ID, puts the exploited and the weaponised first, and lists new KEV entries even before they are scored.',
  },
  {
    id: 'dependency-alerts',
    them: 'Dependency alert bots and SCA scanners',
    examples: 'Built-in repository alerts, open-source scanners',
    good: 'Good at matching a manifest to advisories and opening an upgrade pull request.',
    gap: 'Every match looks the same, so a busy repository gets hundreds of alerts and the exploited one is easy to miss.',
    us: 'The same matching at the installed version, ranked by exploit evidence, with a CI gate that fails only on exploit code and triage decisions that export as OpenVEX.',
  },
  {
    id: 'exploit-intel',
    them: 'Commercial exploit intelligence',
    examples: 'Paid threat and exploit feeds',
    good: 'Deep exploitation data and analyst research for large security operations.',
    gap: 'Usually sold to the SOC, priced by negotiation, and kept away from the developers who make the fix.',
    us: 'Exploit evidence from public sources, free to browse, joined to your lockfiles, your CI and your coding agents, where the fix is made.',
  },
];

const COMPARE_ROWS = [
  ['Ranked by exploit evidence', 'Yes', 'No', 'No', 'Yes'],
  ['KEV deadline and exploit links on each CVE', 'Yes', 'Partly', 'Partly', 'Yes'],
  ['Lockfile check at installed versions', 'Yes', 'No', 'Yes', 'Varies'],
  ['CI gate on exploit code only', 'Yes', 'No', 'Varies', 'No'],
  ['MCP server for coding agents', 'Yes', 'No', 'Varies', 'Varies'],
  ['Free to browse without an account', 'Yes', 'Yes', 'Varies', 'No'],
];

export function comparePage({ origin, canonical, assetVersion }) {
  const cell = (v, us = false) => `<td class="${us ? 'home-us ' : ''}${v === 'Yes' ? 'ok' : v === 'No' ? 'faint' : ''}">${escapeHtml(v)}</td>`;
  const body = `
    ${hero({
      eyebrow: 'Compare',
      title: 'What you would otherwise piece together.',
      lead: 'How cvefeed sits beside the tools you have.',
      lede: 'Most teams already have a CVE database bookmarked and an alert bot on their repositories. cvefeed does not replace the registers; it adds the part they leave out: which of these is being exploited, and whether you run it.',
      body: actions(),
    })}

    <section class="mk-sec">
      <div class="tablewrap scroll home-compare"><table class="t">
        <thead><tr><th><span class="sr-only">Capability</span></th><th class="home-us">cvefeed</th><th>CVE databases</th><th>Dependency alert bots</th><th>Commercial exploit intel</th></tr></thead>
        <tbody>${COMPARE_ROWS.map(([cap, ...v]) => `<tr><td>${escapeHtml(cap)}</td>${cell(v[0], true)}${v.slice(1).map((x) => cell(x)).join('')}</tr>`).join('')}</tbody>
      </table></div>
      <p class="home-caption">"Varies" means it depends on the product and plan. This compares categories, not named products.</p>
    </section>

    ${COMPARE.map(
      (c) => `<section class="mk-sec mk-vs" id="${c.id}" aria-labelledby="vs-${c.id}">
      <div class="mk-vs-head"><p class="home-eyebrow">cvefeed and</p><h2 class="home-h2" id="vs-${c.id}">${escapeHtml(c.them)}</h2><p class="home-caption">For example: ${escapeHtml(c.examples)}</p></div>
      <dl class="mk-vs-rows">
        <div><dt>What they do well</dt><dd>${escapeHtml(c.good)}</dd></div>
        <div><dt>What is left to you</dt><dd>${escapeHtml(c.gap)}</dd></div>
        <div class="is-us"><dt>What cvefeed adds</dt><dd>${escapeHtml(c.us)}</dd></div>
      </dl>
    </section>`,
    ).join('')}

    <section class="mk-sec" aria-labelledby="vs-named">
      ${sectionHead('By product', 'Named comparisons.', '', 'vs-named')}
      <ul class="mk-others">${COMPARE_LINKS.map(([href, t, hint]) => `<li><a href="${href}"><strong>${escapeHtml(t)}</strong><span>${escapeHtml(hint)}</span></a></li>`).join('')}</ul>
    </section>

    ${band('Use it alongside what you have.', 'Keep your scanner and your bookmarks. Add cvefeed to know which of their findings to fix first.', { secondary: ['/dependencies', 'Check a lockfile'] })}`;

  return page({
    title: 'cvefeed compared with CVE databases, alert bots and exploit intelligence',
    description: 'How cvefeed compares with CVE databases, dependency alert bots and commercial exploit intelligence: exploit-ranked, matched to your lockfiles, in CI and in your coding agent.',
    origin,
    canonical,
    path: '/compare',
    crumb: [['Compare', '/compare']],
    body,
    assetVersion,
  });
}

/* ---------- /changelog ---------- */

const monthName = (ym) => new Date(`${ym}-01T00:00:00Z`).toLocaleString('en-GB', { month: 'long', year: 'numeric', timeZone: 'UTC' });
const dayName = (d) => new Date(`${d}T00:00:00Z`).toLocaleString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' });

export function changelogPage({ origin, canonical, assetVersion, entries = CHANGELOG }) {
  const months = new Map();
  for (const e of entries) {
    const ym = e.date.slice(0, 7);
    if (!months.has(ym)) months.set(ym, []);
    months.get(ym).push(e);
  }
  const body = `
    ${hero({
      eyebrow: 'Changelog',
      title: 'What shipped.',
      lead: 'New features and fixes, newest first.',
      lede: `Every change is also in the <a href="${REPO_URL}/commits/main" rel="noopener">public commit history</a>. Security fixes are published as <a href="${REPO_URL}/security/advisories" rel="noopener">advisories</a>.`,
    })}
    <div class="mk-log">${[...months]
      .map(
        ([ym, list]) => `<section class="mk-log-month" aria-label="${escapeHtml(monthName(ym))}">
        <h2 class="mk-h3">${escapeHtml(monthName(ym))}</h2>
        <ol>${list
          .map(
            (e) => `<li id="${escapeHtml(e.id)}"><time datetime="${escapeHtml(e.date)}">${escapeHtml(dayName(e.date))}</time><div><div class="mk-log-title"><strong>${escapeHtml(e.title)}</strong>${e.tag ? `<span class="mk-plan${e.tag === 'Security' ? ' is-sec' : ''}">${escapeHtml(e.tag)}</span>` : ''}</div><p>${escapeHtml(e.text)}</p>${e.href ? `<a class="mk-link" href="${escapeHtml(e.href)}">${escapeHtml(e.link || 'Open')} →</a>` : ''}</div></li>`,
          )
          .join('')}</ol>
      </section>`,
      )
      .join('')}</div>`;

  return page({
    title: 'Changelog: what shipped in cvefeed',
    description: 'New cvefeed features and fixes by date: the GitHub App, triage decisions and OpenVEX, Enterprise alerts, the dependency inventory, the MCP server and more.',
    origin,
    canonical,
    path: '/changelog',
    crumb: [['Changelog', '/changelog']],
    body,
    assetVersion,
  });
}

/* ---------- /contact ---------- */

export function contactPage({ origin, canonical, assetVersion }) {
  const email = config.contactEmail
    ? `<p class="mk-contact-mail">Or email <a href="mailto:${escapeHtml(config.contactEmail)}">${escapeHtml(config.contactEmail)}</a>.</p>`
    : '';
  const body = `
    ${hero({
      eyebrow: 'Contact',
      title: 'Talk to the people who build it.',
      lead: 'Pick the route that fits, and it reaches the right place.',
      lede: 'Sales calls are booked straight into our calendar. Everything else goes through routes that leave a record, so nothing is lost in an inbox.',
    })}
    <section class="mk-sec mk-sec-tight">
      <div class="mk-grid mk-grid-2">
        <div class="mk-card mk-card-lead">
          <span class="mk-num">Sales and Enterprise</span>
          <h3>Book a 30-minute call</h3>
          <p>Limits, alerts, onboarding, invoicing and security review. Bring a lockfile and we will walk through what cvefeed finds in it.</p>
          <div class="hm-actions">${salesButton('Pick a time', 'btn home-btn')}</div>
          ${email}
        </div>
        <div class="mk-card">
          <span class="mk-num">Support and data</span>
          <h3>Bugs, wrong data and corrections</h3>
          <p>Open an issue on the public tracker. Data copied from NVD, CISA or GitHub Advisories that looks wrong goes there too, and so do removal requests.</p>
          ${arrow(ISSUES_URL, 'Open an issue', true)}
        </div>
        <div class="mk-card">
          <span class="mk-num">Security</span>
          <h3>A flaw in cvefeed itself</h3>
          <p>Please do not open a public issue. Report privately; the disclosure policy covers scope, safe harbour and timelines.</p>
          ${arrow('/security', 'Disclosure policy')}
        </div>
        <div class="mk-card">
          <span class="mk-num">Researchers</span>
          <h3>Proofs of concept and payouts</h3>
          <p>Publish a working PoC for an exploited vulnerability with none, and find programs that pay for findings.</p>
          ${arrow('/earn', 'Get paid for research')}
        </div>
      </div>
    </section>
    <section class="mk-sec mk-sec-tight">
      <p class="home-body">Looking for how to use something? The <a href="/docs">documentation</a> covers the feed, dependency checks, CI, agents and the API. What cvefeed is and who runs it is on the <a href="/about">about page</a>.</p>
    </section>`;

  return page({
    title: 'Contact cvefeed: sales, support, security and data corrections',
    description: 'How to reach cvefeed: book a sales call, open an issue for support or data corrections, report a security flaw privately, or submit research.',
    origin,
    canonical,
    path: '/contact',
    crumb: [['Contact', '/contact']],
    body,
    assetVersion,
  });
}

/** Paths for the sitemap and the routes, in one place. */
export const MARKETING_PATHS = ['/platform', '/enterprise', ...SOLUTIONS.map((s) => `/solutions/${s.id}`), '/integrations', '/trust', '/compare', '/changelog', '/contact'];
