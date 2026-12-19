/**
 * Docs, part one: getting started. Each page is a function of
 * { origin, mcp } returning { slug, title, lead, description, sections }.
 */
import { callout, cards, code, facts, steps, table, tabs } from './docs.js';

const I = {
  feed: '<svg width="18" height="18" viewBox="0 0 16 16" aria-hidden="true"><path d="M2.5 4h11M2.5 8h11M2.5 12h7" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>',
  box: '<svg width="18" height="18" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1.8l5.6 3.1v6.2L8 14.2l-5.6-3.1V4.9z" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round"/><path d="M2.6 5L8 8l5.4-3M8 8v6" fill="none" stroke="currentColor" stroke-width="1.3"/></svg>',
  ci: '<svg width="18" height="18" viewBox="0 0 16 16" aria-hidden="true"><circle cx="4" cy="4" r="1.8" fill="none" stroke="currentColor" stroke-width="1.3"/><circle cx="4" cy="12" r="1.8" fill="none" stroke="currentColor" stroke-width="1.3"/><circle cx="12" cy="8" r="1.8" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M4 5.8v4.4M5.6 4.6c3 .4 4.6 1.4 4.9 2.2" fill="none" stroke="currentColor" stroke-width="1.3"/></svg>',
  agent: '<svg width="18" height="18" viewBox="0 0 16 16" aria-hidden="true"><rect x="2.5" y="4" width="11" height="9" rx="2.2" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M8 4V2M6 8.2v.6M10 8.2v.6M6 11h4" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>',
  code: '<svg width="18" height="18" viewBox="0 0 16 16" aria-hidden="true"><path d="M5.5 4.5L2 8l3.5 3.5M10.5 4.5L14 8l-3.5 3.5" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  lock: '<svg width="18" height="18" viewBox="0 0 16 16" aria-hidden="true"><rect x="3" y="7" width="10" height="7" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" fill="none" stroke="currentColor" stroke-width="1.3"/></svg>',
};

export const introduction = ({ origin }) => ({
  slug: '',
  title: 'cvefeed documentation',
  nav: 'Introduction',
  description: 'Guides and API reference for cvefeed: the vulnerability feed ranked by exploitation, dependency checks, CI, MCP for agents and the REST API.',
  lead: 'cvefeed ranks every new vulnerability by evidence that someone can exploit it, and checks your dependencies against it at their exact versions. Use it in the browser, from CI, from an AI agent over MCP, or through the REST API.',
  sections: [
    {
      id: 'start-here',
      title: 'Start here',
      html: cards(
        [
          { href: '/docs/quickstart', title: 'Quickstart', text: 'Check your first lockfile in under five minutes: in the browser, from the CLI or in GitHub Actions.', icon: I.feed },
          { href: '/docs/concepts', title: 'Core concepts', text: 'Records, sources, the exploit maturity ladder and how the feed decides what comes first.', icon: I.box },
          { href: '/docs/ci', title: 'CI and the CLI', text: 'Fail the build only when a dependency has known exploit code. GitHub Actions, GitLab and more.', icon: I.ci },
          { href: '/docs/agents', title: 'MCP for agents', text: 'Give Claude, Cursor, VS Code and other agents the same answers, with one command.', icon: I.agent },
          { href: '/docs/api', title: 'API reference', text: 'Every public endpoint, its parameters, responses, errors and limits.', icon: I.code, tag: 'REST' },
          { href: '/docs/data-and-privacy', title: 'Data and privacy', text: 'What is sent, what is kept, for how long, and what never leaves your machine.', icon: I.lock },
        ],
        { cols: 3 },
      ),
    },
    {
      id: 'what-it-does',
      title: 'What cvefeed does',
      html: `<p>Most vulnerability tools hand you a list sorted by CVSS score. A 9.8 nobody has written code for sits above a 7.5 with a ready-made Metasploit module. cvefeed sorts by what an attacker could actually run against you today.</p>
${table(
  ['Surface', 'What it answers', 'Where'],
  [
    ['<strong>Feed</strong>', 'What was published, what is exploited in the wild, what has public exploit code', '<a href="/feed">/feed</a>'],
    ['<strong>Dependency check</strong>', 'Which of my packages, at the versions I install, have known vulnerabilities, and which to patch first', '<a href="/dependencies">/dependencies</a>, CLI, CI, API'],
    ['<strong>Dashboard</strong>', 'What is exposed across all my projects right now, and what changed since the last run', '<a href="/scans">/scans</a>'],
    ['<strong>My dependencies</strong>', 'The feed narrowed to advisories that hit my own packages, direct and transitive', '<a href="/feed?mine=1">/feed?mine=1</a>'],
    ['<strong>MCP server</strong>', 'All of the above, for AI agents', '<a href="/mcp">/mcp</a>'],
  ],
)}`,
    },
    {
      id: 'base-url',
      title: 'Base URL',
      html: `<p>Every API path in these docs is relative to:</p>
${code(origin, { lang: 'text', title: 'Base URL' })}
${facts([
  ['Format', 'JSON over HTTPS'],
  ['Public reads', 'No key needed'],
  ['Dependency checks', 'API key'],
  ['Rate limit', '120 requests / min / IP'],
])}`,
    },
  ],
});

export const quickstart = ({ origin, mcp }) => ({
  slug: 'quickstart',
  title: 'Quickstart',
  description: 'Check a lockfile for exploitable dependencies in five minutes: browser, CLI, GitHub Actions or an AI agent.',
  lead: 'Pick the way you work. Each path ends with the same answer: the packages in your project that have known vulnerabilities at the exact versions you install, the ones with exploit code first.',
  sections: [
    {
      id: 'get-a-key',
      title: '1. Get an API key',
      html: steps([
        { title: 'Sign in', html: `<p>Open <a href="/account/keys">${origin.replace(/^https?:\/\//, '')}/account/keys</a> and sign in. Accounts start on the <a href="/pricing">Free plan</a>.</p>` },
        { title: 'Create a key', html: '<p>Name it after where it will run, such as <code>laptop</code> or <code>github-actions</code>, so runs are easy to tell apart in your history.</p>' },
        { title: 'Copy it now', html: '<p>The key is shown once, as <code>cvf_live_…</code>. Only a hash is stored, so a lost key cannot be shown again: revoke it and make another.</p>' },
      ]) + callout('note', 'Browsing needs no key', '<p>The feed, record pages and the read-only API are public. A key is only needed to check dependencies, which costs upstream lookups.</p>'),
    },
    {
      id: 'run-a-check',
      title: '2. Run your first check',
      html: tabs([
        {
          label: 'CLI',
          lang: 'bash',
          code: `export CVEFEED_API_KEY=cvf_live_...
npx github:d0gra/cvefeed-client check            # every lockfile in this directory
npx github:d0gra/cvefeed-client check yarn.lock  # one file`,
        },
        {
          label: 'GitHub Actions',
          lang: 'yaml',
          code: `# .github/workflows/cvefeed.yml
name: Dependency check
on: [push, pull_request]
jobs:
  cvefeed:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: d0gra/cvefeed-client@v0
        with:
          fail-on: exploit
          api-key: \${{ secrets.CVEFEED_API_KEY }}`,
        },
        {
          label: 'curl',
          lang: 'bash',
          code: `curl -X POST ${origin}/api/dependencies/check \\
  -H "Authorization: Bearer $CVEFEED_API_KEY" \\
  -H "Content-Type: application/json" \\
  --data "$(jq -n --rawfile m package-lock.json '{manifest: $m, label: "acme/web/package-lock.json"}')"`,
        },
        {
          label: 'Agent (MCP)',
          lang: 'bash',
          code: `claude mcp add --transport http cvefeed ${mcp}
# then ask: "are any of our dependencies exploitable?"`,
        },
      ]) + `<p>Prefer clicking? <a href="/scans/new">Add a project</a> walks you through uploading a lockfile in the browser, or setting up CI with every value filled in for you.</p>`,
    },
    {
      id: 'read-the-result',
      title: '3. Read the result',
      html: `${code(
        `package-lock.json: checked 612 packages — 2 with known exploit code, 9 vulnerable
  PATCH FIRST  lodash@4.17.15 -> 4.17.21
               CVE-2021-23337 — exploit signals: public-exploit, poc.
  PATCH FIRST  minimist@1.2.5 -> 1.2.8 (major bump)
               CVE-2021-44906 is being exploited in the wild (CISA KEV).
  Vulnerable, no public exploit known (7):
    ...
  Saved: ${origin}/scans/…`,
        { lang: 'text', title: 'CLI output (illustrative)' },
      )}
<ul class="dc-list">
<li><strong>Patch first</strong>: packages where exploitation is observed or exploit code is public, with the version that clears every advisory on them.</li>
<li><strong>Vulnerable</strong>: known advisories, no public exploit yet. Still worth fixing, not this afternoon.</li>
<li>Every run is saved to your <a href="/scans">dashboard</a> and compared with the previous run of the same project.</li>
</ul>`,
    },
    {
      id: 'next',
      title: 'Next steps',
      html: cards([
        { href: '/docs/ci', title: 'Gate your builds', text: 'Exit codes, fail-on levels and every CI provider.' },
        { href: '/docs/inventory', title: 'Turn on My dependencies', text: 'A feed of only what affects your projects, transitive packages included.' },
      ]),
    },
  ],
});

export const concepts = () => ({
  slug: 'concepts',
  title: 'Core concepts',
  description: 'How cvefeed merges sources into records, measures exploitation, and decides what to patch first.',
  lead: 'The few ideas everything else is built on: one record per vulnerability, merged from several registers, and an exploit maturity that says how close it is to being used against you.',
  sections: [
    {
      id: 'records',
      title: 'Records',
      html: `<p>Each vulnerability is one <strong>record</strong>, however many registers mention it. A CVE that appears in NVD, the EU vulnerability database, GitHub Advisories and the CISA catalogue is merged into a single record keyed by its CVE ID, with each source's contribution kept and linked.</p>
${table(
  ['Field', 'Meaning'],
  [
    ['<code>id</code>, <code>cveId</code>, <code>ghsaId</code>, <code>euvdId</code>', 'Every identifier the record is known by. Any of them finds it.'],
    ['<code>score</code>, <code>severity</code>, <code>vector</code>', 'CVSS base score, its band (critical, high, medium, low, none) and the vector string.'],
    ['<code>epss</code>', 'Probability of exploitation in the next 30 days, as a percentage, from FIRST.org.'],
    ['<code>exploited</code>, <code>kev</code>', 'Whether exploitation is confirmed in the wild, and the CISA KEV entry with its federal due date.'],
    ['<code>exploitation</code>', 'Exploit evidence and maturity; see below.'],
    ['<code>packages</code>, <code>ecosystems</code>', 'Affected packages and registries, for open-source advisories.'],
    ['<code>stack</code>', 'AI and agent stack categories, when the affected product belongs to one.'],
    ['<code>sources</code>, <code>links</code>', 'Which registers contributed, and where to read each.'],
  ],
)}`,
    },
    {
      id: 'sources',
      title: 'Sources',
      html: `${table(
        ['Source', 'Contributes'],
        [
          ['NIST NVD', 'CVE records, CVSS, CWE, affected products'],
          ['ENISA EUVD', 'European records and EUVD identifiers'],
          ['GitHub Advisories', 'Open-source advisories with package names and affected versions'],
          ['CISA KEV', 'Confirmed exploitation in the wild, ransomware use, remediation due dates'],
          ['CISA advisories', 'Industrial and vendor advisories'],
          ['FIRST EPSS', 'Exploit prediction scores'],
          ['OSV.dev', 'Exact version matching for dependency checks'],
          ['Metasploit, Exploit-DB, Nuclei, GitHub PoCs, VulnCheck KEV', 'Exploit evidence'],
        ],
      )}
<p>Every response carries <code>meta.generatedAt</code> and <code>meta.ageSeconds</code>, and <a href="/docs/api/reference-data#sources">GET /api/sources</a> reports whether each source answered on the last refresh, so an empty result can be told apart from a missing source.</p>`,
    },
    {
      id: 'exploit-maturity',
      title: 'Exploit maturity',
      html: `<p>Exploit evidence is graded on one ladder. The higher a record sits, the less effort an attacker needs.</p>
<div class="dc-ladder">
  <div class="dc-rung r-0"><span class="dc-rung-name">observed</span><span>Exploitation seen in the wild: CISA KEV or VulnCheck KEV.</span></div>
  <div class="dc-rung r-1"><span class="dc-rung-name">weaponized</span><span>A Metasploit module exists. Exploitation is point and click.</span></div>
  <div class="dc-rung r-2"><span class="dc-rung-name">public-exploit</span><span>An exploit is archived and downloadable on Exploit-DB.</span></div>
  <div class="dc-rung r-3"><span class="dc-rung-name">proof-of-concept</span><span>Proof-of-concept code is published on GitHub.</span></div>
  <div class="dc-rung r-4"><span class="dc-rung-name">none</span><span>No public exploit evidence found.</span></div>
</div>
<p>A separate <strong>scannable</strong> signal marks records with a Nuclei template: the internet is being scanned for them at scale, whatever their maturity.</p>
${callout('warn', 'Maturity is not reachability', '<p>Exploit code existing says nothing about whether the vulnerable function is reachable in your application. Use it to order work, not to dismiss findings.</p>')}`,
    },
    {
      id: 'priority',
      title: 'How the feed orders records',
      html: `<p>The default order, <code>priority</code>, is the order a triage team works in:</p>
<ol class="dc-list">
<li>Exploited in the wild first, newest additions to CISA KEV first.</li>
<li>Then by CVSS score.</li>
<li>Then by publication date.</li>
</ol>
<p>Other orders are available: <code>newest</code>, <code>updated</code>, <code>score</code>, <code>epss</code>, <code>kevAdded</code>, <code>severity</code> and <code>exploitability</code> (maturity, then EPSS). See <a href="/docs/api/feed#sort">sorting</a>.</p>`,
    },
    {
      id: 'ai-stack',
      title: 'The AI and agent stack',
      html: `<p>Records for software that AI systems are built from are classified separately, so they can be followed as a group: inference servers, agent frameworks, MCP servers, vector stores, MLOps, model runtimes and AI apps. See <a href="/ai-stack">/ai-stack</a> and the <code>stack</code> filter.</p>`,
    },
    {
      id: 'exact-versions',
      title: 'Exact versions',
      html: `<p>Dependency checks match each package at the version your lockfile installs, against the affected ranges the ecosystem publishes to OSV.dev. <code>lodash@4.17.21</code> is clean where <code>4.17.15</code> is not, and npm <code>zip</code> is never confused with crates.io <code>zip</code>.</p>
<p>A manifest such as <code>package.json</code> states ranges, not installed versions. Each range is read at its lowest version and the result is marked approximate; send the lockfile for an exact answer.</p>`,
    },
  ],
});

export default { introduction, quickstart, concepts };
