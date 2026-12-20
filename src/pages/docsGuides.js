/**
 * Docs, part two: the product guides.
 */
import { callout, cards, code, facts, steps, table, tabs } from './docs.js';

const MANIFESTS = [
  ['package-lock.json, npm-shrinkwrap.json', 'npm', 'Exact', 'Yes, including nested <code>node_modules</code>'],
  ['yarn.lock (v1 and Berry)', 'npm', 'Exact', 'Yes'],
  ['pnpm-lock.yaml (v5, v6, v9)', 'npm', 'Exact', 'Yes, including workspaces'],
  ['package.json', 'npm', 'Approximate', 'All direct'],
  ['requirements.txt', 'PyPI', 'Exact when pinned', 'From pip-compile <code># via</code> comments'],
  ['poetry.lock', 'PyPI', 'Exact', 'Yes'],
  ['Pipfile.lock', 'PyPI', 'Exact', 'No'],
  ['go.mod', 'Go', 'Exact', 'From <code>// indirect</code>'],
  ['Cargo.lock', 'crates.io', 'Exact', 'Yes'],
  ['Gemfile.lock', 'RubyGems', 'Exact', 'Yes'],
  ['composer.lock', 'Packagist', 'Exact', 'Yes'],
];

export const feedGuide = () => ({
  slug: 'feed',
  title: 'The feed',
  description: 'Browse, filter, search and export the vulnerability feed, or narrow it to your own dependencies.',
  lead: 'The feed at <a href="/feed">/feed</a> lists every vulnerability, ranked so the ones being exploited come first. Every view is a URL, so a filtered view can be bookmarked, shared or turned into an API call.',
  sections: [
    {
      id: 'views',
      title: 'Views',
      html: table(
        ['Tab', 'Order'],
        [
          ['Priority', 'Exploited first, newest on CISA KEV first, then score, then date'],
          ['Newly exploited', 'Only records exploited in the wild, newest CISA KEV additions first'],
          ['Newest', 'Publication date'],
          ['Recently updated', 'Last modification'],
          ['Highest EPSS', 'Chance of exploitation in the next 30 days'],
        ],
      ) + '<p>The time window (24 hours, 7 days, 30 days, all) narrows by publication date. Search ignores the window unless you set one.</p>',
    },
    {
      id: 'filters',
      title: 'Filters',
      html: table(
        ['Filter', 'Values'],
        [
          ['Exploit evidence', 'In the wild, Metasploit module, Exploit-DB, public PoC, Nuclei template'],
          ['Severity', 'Critical, high, medium, low, unscored'],
          ['AI stack', 'Anything in the AI stack, or one category such as agent frameworks or MCP servers'],
        ],
      ) + '<p>Each count beside a filter is the number of matching records in the current view.</p>',
    },
    {
      id: 'search',
      title: 'Search',
      html: `<p>The search box accepts an identifier (<code>CVE-2024-3094</code>, a GHSA or EUVD ID), a vendor, a product or a package name. An exact name is matched first; if nothing matches exactly, the search falls back to the words of descriptions, and says so. Press <span class="kbd">⌘K</span> anywhere for the quick search.</p>`,
    },
    {
      id: 'my-dependencies',
      title: 'My dependencies',
      html: `<p>Signed in, with the <a href="/docs/inventory">inventory</a> turned on, the <strong>My dependencies</strong> switch narrows the feed to advisories that affect the exact versions in your projects. Each row says where it lands:</p>
<div class="dc-figure"><div class="dc-aff"><span class="p">acme/web/package-lock.json</span><code>qs@6.10.0</code><span class="t">Transitive</span><span class="v">via express › body-parser</span><span class="f">Fix: 6.10.3</span></div><div class="dc-aff"><span class="p">acme/admin/package-lock.json</span><code>qs@6.10.0</code><span class="d">Direct</span><span class="f">Fix: 6.10.3</span></div></div>
<p>Filter by project, or by Direct or Transitive. See <a href="/docs/inventory#how-fresh">how fresh it is</a>.</p>`,
    },
    {
      id: 'export',
      title: 'Export and the API',
      html: `<p><strong>Export CSV</strong> downloads the rows on screen, or only the ticked ones. <strong>Copy API query</strong> copies the same view as a <code>curl</code> command against <a href="/docs/api/feed">GET /api/feed</a>.</p>`,
    },
  ],
});

export const dependencyChecks = () => ({
  slug: 'dependency-checks',
  title: 'Dependency checks',
  description: 'Supported lockfiles, how versions are matched, what a check returns and its limits.',
  lead: 'A dependency check reads a lockfile, resolves every package at the version it installs, and returns the vulnerable ones ordered by whether exploit code exists, with the version to move to.',
  sections: [
    {
      id: 'formats',
      title: 'Supported files',
      html: table(['File', 'Ecosystem', 'Versions', 'Direct vs transitive'], MANIFESTS) +
        '<p>You can also send packages directly as purls (<code>pkg:npm/lodash@4.17.15</code>) or as <code>ecosystem:name@version</code>, across npm, PyPI, Go, crates.io, RubyGems, Maven, NuGet, Packagist, Hex, Pub, CRAN and SwiftURL.</p>',
    },
    {
      id: 'ways-to-run',
      title: 'Ways to run one',
      html: cards([
        { href: '/scans/new#upload', title: 'In the browser', text: 'Drop a lockfile on Add a project. Nothing to install.' },
        { href: '/docs/ci', title: 'CLI and CI', text: 'One command, or the GitHub Action, on every push.' },
        { href: '/docs/api/dependencies', title: 'REST API', text: 'POST the lockfile text from any script.' },
        { href: '/docs/agents', title: 'From an agent', text: 'The check_dependencies MCP tool.' },
      ]),
    },
    {
      id: 'result',
      title: 'What comes back',
      html: table(
        ['Field', 'Meaning'],
        [
          ['<code>patchFirst</code>', 'Up to ten packages with exploitation observed or exploit code public, and why'],
          ['<code>upgrades</code>', 'Per package: the version that clears every advisory, and a flag for a major bump'],
          ['<code>packages</code>', 'Every vulnerable package with each advisory, its severity, fixed versions and exploit evidence'],
          ['<code>osv</code>', 'Whether OSV.dev answered fully, and how much came from cache'],
          ['<code>manifest</code>', 'The format read, how many packages, and whether versions were exact'],
          ['<code>scanId</code>', 'Where the run was saved in your dashboard'],
        ],
      ),
    },
    {
      id: 'limits',
      title: 'Limits',
      html: facts([
        ['Packages per check', '2,000'],
        ['Advisory details per check', '500'],
        ['Request body', '4 MB'],
        ['Checks per account', '10 an hour (new accounts)'],
      ]) + callout('warn', 'A partial answer says so', '<p>When a lockfile has more than 2,000 packages, or OSV.dev cannot be reached for some of them, the result says exactly what was not checked. It never reports a package as clean because it could not be looked up. Split large monorepo lockfiles per workspace.</p>'),
    },
  ],
});

export const dashboard = () => ({
  slug: 'dashboard',
  title: 'Projects and scans',
  description: 'The dashboard: findings across projects, scan history, what changed between runs, and deleting data.',
  lead: 'Every check made with your key or in your browser is saved to the dashboard at <a href="/scans">/scans</a>, under a project, and compared with the previous check of that project.',
  sections: [
    {
      id: 'areas',
      title: 'Areas',
      html: table(
        ['Page', 'Shows'],
        [
          ['<a href="/scans">Overview</a>', 'What is exposed right now across all projects, and a 30-day trend'],
          ['Findings', 'Every open advisory once, with the projects it affects and when it was first seen'],
          ['Projects', 'Each project with its latest result; delete a project and its history here'],
          ['Scans', 'Every run, newest first, with what was new and what was fixed since the run before'],
          ['<a href="/scans/inventory">Inventory</a>', 'Every package in use, when turned on; see <a href="/docs/inventory">Inventory</a>'],
          ['<a href="/scans/new">Add project</a>', 'Upload a lockfile or set up CI'],
        ],
      ),
    },
    {
      id: 'projects',
      title: 'Project names',
      html: `<p>A project is identified by its name. The CLI and the Action name it after the repository and the lockfile's path, such as <code>acme/web/package-lock.json</code>, so each lockfile of each repository is its own project. Set <code>--project</code> or the <code>project</code> input to choose a name yourself. In the browser you name it when saving.</p>
<p>Runs from CI also record the provider, repository, branch, commit and a link to the run.</p>`,
    },
    {
      id: 'retention',
      title: 'Retention and deleting',
      html: `<p>The newest 100 scans per account are kept; older ones drop off. You can delete one scan, a whole project, or everything. Deletion is immediate.</p>
${callout('lock', 'Findings, not lockfiles', '<p>A scan keeps what was found (vulnerable packages, advisories, fixes), never the lockfile itself. Package lists are kept only if you turn on the inventory.</p>')}`,
    },
  ],
});

export const inventory = () => ({
  slug: 'inventory',
  title: 'Inventory and My dependencies',
  description: 'Keep a list of every package your projects use, labelled direct or transitive, and see only the advisories that affect them.',
  lead: 'The inventory keeps the name and version of every package each check covered, so you can see everything in use and get a feed of only the advisories that affect it. It is off until you turn it on.',
  sections: [
    {
      id: 'turn-on',
      title: 'Turning it on',
      html: steps([
        { title: 'Open the inventory', html: '<p>Go to <a href="/scans/inventory">Dashboard → Inventory</a>, or choose <strong>My dependencies</strong> on the feed.</p>' },
        { title: 'Turn it on', html: '<p>From then on, each check keeps its package list. Lists are not created retroactively.</p>' },
        { title: 'Run a check per project', html: '<p>Each project appears after its next check: a CI run, the CLI or a browser upload.</p>' },
      ]),
    },
    {
      id: 'what-is-kept',
      title: 'What is kept',
      html: `<p>For each package: ecosystem, name, version, whether the version was exact, whether the project lists it itself or another package pulls it in, and which package does. Never the lockfile, and nothing else from it.</p>
${callout('lock', 'Turning it off deletes', '<p>Turning the inventory off deletes every list already kept, and checks stop keeping new ones. Your scan findings are not affected.</p>')}`,
    },
    {
      id: 'direct-transitive',
      title: 'Direct and transitive',
      html: `<p>Most lockfiles record which packages the project asks for and what depends on what. cvefeed reads that graph and labels each package:</p>
${table(
  ['Label', 'Means', 'Example'],
  [
    ['<span class="dc-badge d">Direct</span>', 'Listed by the project itself, dev dependencies included', '<code>express</code> in package.json'],
    ['<span class="dc-badge t">Transitive</span>', 'Pulled in by another package; the shortest chain is shown', '<code>qs</code> via express › body-parser'],
    ['Unlabelled', 'The format does not record it (plain requirements.txt, Pipfile.lock), or the list predates labelling', ''],
  ],
)}
<p>A package that is both direct and pulled in by something else counts as direct: you can upgrade it yourself.</p>`,
    },
    {
      id: 'how-fresh',
      title: 'How fresh My dependencies is',
      html: `<p>Your package lists change only when you run a check, but the matching against advisories is redone as new advisories appear, so you do not need to re-scan to see them.</p>
${table(
  ['When', 'You see it'],
  [
    ['You run a new check', 'Immediately'],
    ['A new advisory is published for a package you use', 'Within about 6 hours'],
    ['New exploit evidence for an advisory already shown', 'Within 30 minutes'],
    ['The page is left open', 'It reloads every 5 minutes while visible'],
  ],
)}
<p>If OSV.dev is unreachable, the last full match is shown, labelled with its time. It is never replaced by an empty "all clear".</p>`,
    },
  ],
});

export const ci = ({ origin }) => ({
  slug: 'ci',
  title: 'CI and the CLI',
  description: 'Run dependency checks with the zero-dependency CLI or the GitHub Action, and gate builds on known exploit code.',
  lead: 'The open-source client (<a href="https://github.com/d0gra/cvefeed-client" target="_blank" rel="noopener noreferrer">d0gra/cvefeed-client</a>, MIT, zero dependencies) checks lockfiles from a terminal or any CI, and fails the build only when it should.',
  sections: [
    {
      id: 'cli',
      title: 'The CLI',
      html: code(
        `export CVEFEED_API_KEY=cvf_live_...
npx github:d0gra/cvefeed-client check                    # every lockfile here
npx github:d0gra/cvefeed-client check package-lock.json  # one file
npx github:d0gra/cvefeed-client check --fail-on any      # stricter`,
        { lang: 'bash', title: 'Terminal' },
      ) + '<p>Needs Node 18.17 or later. No install step.</p>' +
        table(
          ['Option', 'Does'],
          [
            ['<code>--fail-on exploit</code>', 'Exit 1 when a package has known exploit code (default)'],
            ['<code>--fail-on any</code>', 'Exit 1 on any known vulnerability'],
            ['<code>--fail-on none</code>', 'Report only'],
            ['<code>--only-exploitable</code>', 'Hide packages with no known exploit'],
            ['<code>--include-clean</code>', 'Also list packages with no advisories'],
            ['<code>--json</code>', "Print the service's raw answer"],
            ['<code>--project &lt;name&gt;</code>', 'Project to save under (or <code>CVEFEED_PROJECT</code>)'],
            ['<code>--api &lt;url&gt;</code>', `Service address (or <code>CVEFEED_API</code>), default <code>${origin}</code>`],
          ],
        ),
    },
    {
      id: 'exit-codes',
      title: 'Exit codes',
      html: table(
        ['Code', 'Means'],
        [
          ['<code>0</code>', 'Checked; nothing at the --fail-on level'],
          ['<code>1</code>', 'Findings at the --fail-on level'],
          ['<code>2</code>', 'Could not check: no key, revoked key, budget spent, or the advisory source unreachable. Never a silent pass.'],
        ],
        { compact: true },
      ),
    },
    {
      id: 'github-actions',
      title: 'GitHub Actions',
      html: code(
        `name: Dependency check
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
        { lang: 'yaml', title: '.github/workflows/cvefeed.yml' },
      ) +
        '<p>Save the key as the repository secret <code>CVEFEED_API_KEY</code> (Settings → Secrets and variables → Actions). Findings are written to the job summary with a link to the saved scan.</p>' +
        table(
          ['Input', 'Default', 'Description'],
          [
            ['<code>api-key</code>', '<strong>required</strong>', 'Your API key, from a secret'],
            ['<code>fail-on</code>', '<code>exploit</code>', '<code>exploit</code>, <code>any</code> or <code>none</code>'],
            ['<code>files</code>', 'all lockfiles found', 'Space-separated paths'],
            ['<code>project</code>', 'repository and path', 'Project name in the dashboard'],
            ['<code>api-url</code>', `<code>${origin}</code>`, 'Service address'],
          ],
        ),
    },
    {
      id: 'other-ci',
      title: 'Other CI providers',
      html: tabs([
        {
          label: 'GitLab CI',
          lang: 'yaml',
          code: `cvefeed:
  image: node:20
  script:
    - npx github:d0gra/cvefeed-client check
  variables:
    CVEFEED_API_KEY: $CVEFEED_API_KEY   # masked CI/CD variable`,
        },
        {
          label: 'Bitbucket',
          lang: 'yaml',
          code: `pipelines:
  default:
    - step:
        image: node:20
        script:
          - npx github:d0gra/cvefeed-client check`,
        },
        {
          label: 'CircleCI',
          lang: 'yaml',
          code: `jobs:
  cvefeed:
    docker: [{ image: cimg/node:20.0 }]
    steps:
      - checkout
      - run: npx github:d0gra/cvefeed-client check`,
        },
      ]) + '<p>The repository, branch, commit and run link are read automatically on GitHub Actions, GitLab CI, Bitbucket Pipelines, Azure Pipelines, CircleCI, Jenkins and Buildkite, and from the local git checkout anywhere else. Credentials in a git remote address are dropped before anything is sent.</p>',
    },
    {
      id: 'library',
      title: 'As a library',
      html: code(
        `import { checkManifest, shouldFail } from 'cvefeed-client';

const result = await checkManifest('package-lock.json', { apiKey: process.env.CVEFEED_API_KEY });
console.log(result.patchFirst);
if (shouldFail(result, 'exploit')) process.exitCode = 1;`,
        { lang: 'js', title: 'check.mjs' },
      ),
    },
  ],
});

export const agents = ({ mcp }) => ({
  slug: 'agents',
  title: 'MCP for agents',
  description: 'Connect Claude, Cursor, VS Code, Copilot and other agents to cvefeed over the Model Context Protocol.',
  lead: 'cvefeed is an MCP server, so an agent can search vulnerabilities, check exploitability and check your dependencies in the middle of a conversation or a coding task.',
  sections: [
    {
      id: 'connect',
      title: 'Connect',
      html: code(mcp, { lang: 'text', title: 'MCP server URL (streamable HTTP)' }) +
        tabs([
          { label: 'Claude Code', lang: 'bash', code: `claude mcp add --transport http cvefeed ${mcp}` },
          { label: 'Copilot CLI', lang: 'bash', code: `copilot mcp add --transport http cvefeed ${mcp}` },
          { label: 'Codex', lang: 'bash', code: `codex mcp add cvefeed --url ${mcp} && codex mcp login cvefeed` },
          { label: 'Zed', lang: 'json', code: `"context_servers": {\n  "cvefeed": { "url": "${mcp}" }\n}` },
        ]) +
        '<p>One-click installs for VS Code, Cursor and LM Studio, and setup for every other client, are on <a href="/mcp">API &amp; MCP</a>. On claude.ai, add the URL under Customize → Connectors.</p>',
    },
    {
      id: 'auth',
      title: 'Signing in',
      html: `<p>Your client opens a browser once so you can sign in (Google or GitHub) and approve it. For an agent with no browser, such as one in CI, send an API key instead:</p>
${code(`claude mcp add --transport http cvefeed ${mcp} \\\n  --header "Authorization: Bearer cvf_live_..."`, { lang: 'bash', title: 'Headless' })}`,
    },
    {
      id: 'tools',
      title: 'Tools',
      html: table(
        ['Tool', 'Does'],
        [
          ['<code>check_dependencies</code>', 'Checks a lockfile or package list at exact versions; exploitable first'],
          ['<code>search_cves</code>', 'Filters by package, vendor, severity, CVSS, EPSS, exploitation, maturity, AI stack or recency'],
          ['<code>get_cve</code>', 'One record in full by CVE, GHSA or EUVD ID, with community PoCs'],
          ['<code>get_exploits</code>', 'The exploit picture for one CVE, with links to each exploit'],
          ['<code>list_exploited</code>', 'What CISA confirms is exploited, newest additions first'],
          ['<code>feed_status</code>', 'What is stored and which sources answered'],
          ['<code>research_vulnerability</code>', 'Finds the CVE IDs behind a nickname such as Log4Shell'],
          ['<code>account</code>', 'Who you are and what is left of your hourly budget'],
        ],
      ) + '<p>Full input schemas: <a href="/docs/api/mcp-tools">MCP tools reference</a>.</p>',
    },
    {
      id: 'prompts',
      title: 'Things to ask',
      html: `<ul class="dc-list dc-prompts">
<li>"Are any of our dependencies exploitable? Read package-lock.json."</li>
<li>"What landed overnight that has a public exploit?"</li>
<li>"Is there a Metasploit module for CVE-2024-3400?"</li>
<li>"Which MCP server vulnerabilities did CISA add this month?"</li>
</ul>`,
    },
  ],
});

export const keysAndLimits = () => ({
  slug: 'keys-and-limits',
  title: 'API keys and limits',
  description: 'Creating and revoking API keys, hourly budgets, rate limits and the headers that report them.',
  lead: 'Keys let CI and headless agents act as your account. Every way in shares one hourly budget, so a key adds a door, not a second allowance.',
  sections: [
    {
      id: 'keys',
      title: 'Keys',
      html: `<ul class="dc-list">
<li>Create and revoke keys at <a href="/account/keys">Account → API keys</a>. Up to 3 active keys per account.</li>
<li>Keys look like <code>cvf_live_…</code>, are shown once, and are stored only as a hash.</li>
<li>Send a key as <code>Authorization: Bearer cvf_live_…</code>.</li>
<li>A revoked key stops working within a minute.</li>
</ul>
${callout('lock', 'Treat keys as secrets', '<p>Keep keys in your CI secret store, never in a repository. If one leaks, revoke it; every run it made stays in your history labelled with its name.</p>')}`,
    },
    {
      id: 'budgets',
      title: 'Account budgets',
      html: table(
        ['Budget', 'New accounts', 'Spent by'],
        [
          ['Dependency checks', '10 an hour', 'API, CLI, Action, browser uploads and the check_dependencies tool'],
          ['MCP tool calls', '60 an hour', 'Every MCP tool call'],
        ],
      ) + '<p>See what is left at <a href="/account">Account → Usage</a>, or with the <code>account</code> MCP tool. Need more? <a href="/about#contact">Get in touch</a>.</p>',
    },
    {
      id: 'rate-limits',
      title: 'Rate limits',
      html: table(
        ['Surface', 'Limit', 'Per'],
        [
          ['REST API (<code>/api/*</code>)', '120 requests a minute', 'IP address'],
          ['Pages', '240 requests a minute', 'IP address'],
          ['MCP endpoint', '60 requests a minute', 'IP address'],
          ['Dependency check endpoint', '60 requests an hour', 'IP address, before the account budget'],
        ],
      ) +
        `<p>Responses carry <code>RateLimit-Limit</code> and <code>RateLimit-Remaining</code>. Dependency checks also send <code>X-RateLimit-Limit</code> and <code>X-RateLimit-Remaining</code> for the account budget. A refused request is <code>429</code> with <code>Retry-After</code> in seconds.</p>
${code(`HTTP/1.1 429 Too Many Requests
Retry-After: 1800

{
  "error": "Your dependency-check budget of 10 an hour is spent. It resets in 30 min.",
  "code": "deps_budget_spent",
  "retryAfter": 1800
}`, { lang: 'http', title: 'Budget spent' })}`,
    },
  ],
});

export const dataAndPrivacy = () => ({
  slug: 'data-and-privacy',
  title: 'Data and privacy',
  description: 'What cvefeed receives, what it keeps, for how long, and what it never stores.',
  lead: 'Plainly: what is sent when you use cvefeed, what is kept, and how to delete it.',
  sections: [
    {
      id: 'sent',
      title: 'What is sent',
      html: table(
        ['When you', 'cvefeed receives'],
        [
          ['Browse or call the read API', 'The request, as any web server does'],
          ['Run a dependency check', "The lockfile's text; the CI's provider, repository, branch, commit and run link"],
          ['Use MCP', 'The tool calls your agent makes'],
        ],
      ) + '<p>No source code is read or sent. Package names and versions are sent on to OSV.dev to match them against advisories.</p>',
    },
    {
      id: 'kept',
      title: 'What is kept',
      html: table(
        ['Data', 'Kept', 'Delete it'],
        [
          ['Scan findings: vulnerable packages, advisories, fixes, project name, where it ran', 'Newest 100 scans per account', 'Dashboard: one scan, a project, or all'],
          ['Package lists (inventory)', 'Only while the inventory is on', 'Turn the inventory off'],
          ['API keys', 'A hash and the name you gave', 'Revoke the key'],
          ['The lockfile itself', '<strong>Never</strong>', ''],
        ],
      ),
    },
    {
      id: 'security',
      title: 'Security',
      html: '<p>Report a vulnerability in cvefeed itself through the <a href="/security">security policy</a>. See also the <a href="/terms">terms</a>.</p>',
    },
  ],
});

export default { feedGuide, dependencyChecks, dashboard, inventory, ci, agents, keysAndLimits, dataAndPrivacy };
