/**
 * The changelog at /changelog, newest first.
 *
 * Each entry is a change a user would notice, written for them, taken from
 * the commit history (git log on main). Add an entry when a change ships;
 * the id is the anchor, so keep it stable once published. tag is optional:
 * 'New', 'Improved', 'Security' or a plan name.
 */
export const CHANGELOG = [
  { id: 'fix-commands', date: '2026-12-21', tag: 'Improved', title: 'The fix, in your project’s own tool', text: 'Each vulnerable package now comes with the exact command for its lockfile’s tool, such as npm update, pnpm update, yarn up, cargo update or pip-compile. When a parent dependency pins it, the check names that parent and gives an override.', href: '/docs/dependency-checks', link: 'Dependency checks' },
  { id: 'pnpm', date: '2026-12-20', tag: 'Improved', title: 'pnpm lockfiles, and every path a package arrives by', text: 'pnpm-lock.yaml is read directly, and a transitive package reached through several parents keeps every one of those paths.' },
  { id: 'github-app', date: '2026-12-20', tag: 'New', title: 'GitHub App', text: 'Install the cvefeed app, choose repositories, and each lockfile becomes a project. No API key to store and no workflow to commit. Repositories are rescanned when a push changes a lockfile on the default branch.', href: '/scans/github', link: 'Connect GitHub' },
  { id: 'findings-workbench', date: '2026-12-20', tag: 'Improved', title: 'Findings rebuilt as a triage workbench', text: 'Findings across every project in one place, exploited first, with alerts on a page of their own.' },
  { id: 'triage-alerts', date: '2026-12-19', tag: 'New', title: 'Triage decisions, OpenVEX and Enterprise alerts', text: 'Mark findings not affected, fixed or risk accepted, with a reason and an end date, and export them as OpenVEX. Enterprise accounts get alerts in Slack, Teams or a signed webhook, and SSVC and fresher EPSS on every record.', href: '/enterprise', link: 'See Enterprise' },
  { id: 'pricing', date: '2026-12-19', tag: 'New', title: 'Free and Enterprise plans', text: 'Free keeps the feed, dependency checks, the workspace and the MCP server. Enterprise adds hourly watch, alerts, higher limits and direct support.', href: '/pricing', link: 'Pricing' },
  { id: 'homepage-check', date: '2026-12-19', tag: 'New', title: 'Check a lockfile on the homepage', text: 'Paste a lockfile on the homepage and see exploitable versions with no account. Nothing is saved.', href: '/#try', link: 'Try it' },
  { id: 'docs', date: '2026-12-19', tag: 'New', title: 'Documentation and API reference', text: 'Guides for the feed, dependency checks, the dashboard, CI and agents, and a full reference for every API endpoint.', href: '/docs', link: 'Read the docs' },
  { id: 'google-signin', date: '2026-12-19', tag: 'Improved', title: 'Sign in with Google', text: 'Google joins GitHub as a way to sign in, on a redesigned sign-in page.' },
  { id: 'privacy-terms', date: '2026-12-19', tag: '', title: 'Privacy policy and full terms of service', text: 'What cvefeed collects and why, and the terms that cover the service and community proofs of concept.', href: '/privacy', link: 'Privacy policy' },
  { id: 'my-dependencies', date: '2026-12-18', tag: 'New', title: 'My dependencies feed', text: 'A feed of only the advisories that hit your own packages, direct and transitive.', href: '/feed?mine=1', link: 'Open it' },
  { id: 'inventory', date: '2026-12-18', tag: 'New', title: 'Dependency inventory', text: 'An opt-in list of every package in use across your projects, kept as names and versions, never files.', href: '/docs/inventory', link: 'Inventory guide' },
  { id: 'add-project', date: '2026-12-18', tag: 'New', title: 'Add a project from CI or the browser', text: 'Projects can be created from a CI run or by pasting a lockfile, with a Dashboard button in the top bar.' },
  { id: 'workspace', date: '2026-12-17', tag: 'New', title: 'The workspace', text: 'Scan history and a findings-first security dashboard for every dependency check you run.', href: '/docs/dashboard', link: 'Dashboard guide' },
  { id: 'rate-limit-advisory', date: '2026-12-16', tag: 'Security', title: 'Rate-limit bypass fixed (GHSA-h7mm-pxmj-65cr)', text: 'Clients could choose their own rate-limit bucket through a forwarded header. Fixed and published as an advisory.', href: '/security', link: 'Disclosure policy' },
  { id: 'disclosure-policy', date: '2026-12-16', tag: '', title: 'Vulnerability disclosure policy and security.txt', text: 'How to report a flaw in cvefeed privately, what is in scope, and how disclosure works.', href: '/security', link: 'Read the policy' },
  { id: 'agent-ready', date: '2026-12-16', tag: 'Improved', title: 'Readable by agents', text: 'Pages are available as Markdown, carry structured data, and expose WebMCP tools to browser agents.' },
  { id: 'product-home', date: '2026-12-12', tag: '', title: 'A homepage, with the feed at /feed', text: 'The product now has a homepage of its own; the live feed moved to /feed.', href: '/feed', link: 'Open the feed' },
  { id: 'signal', date: '2026-12-11', tag: 'Improved', title: 'A new design, on phones too', text: 'The whole site redesigned in a darker, denser system built for triage, with a command palette (⌘K) and layouts that work on a phone.' },
  { id: 'accuracy', date: '2026-11-29', tag: 'Improved', title: 'Better answers', text: 'More relevant search, correct upgrade advice, clearer coverage and KEV handling, and stricter input checks.' },
  { id: 'mcp-auth', date: '2026-11-21', tag: 'New', title: 'MCP sign-in, quotas and an audit trail', text: 'The MCP server gained sign-in with GitHub, hourly allowances you can see before installing, and a log of every call.', href: '/mcp', link: 'Connect an agent' },
  { id: 'pocs', date: '2026-10-31', tag: 'New', title: 'Community proofs of concept', text: 'Researchers can submit a proof of concept for a vulnerability; a person reviews it before it is shown, credited to the author.', href: '/earn', link: 'Get paid for research' },
  { id: 'exploit-signals', date: '2026-10-30', tag: 'New', title: 'Exploit evidence from four sources', text: 'Metasploit, Exploit-DB, Nuclei and public PoC repositories, linked on every CVE.' },
  { id: 'mcp', date: '2026-10-30', tag: 'New', title: 'The feed over MCP', text: 'AI agents can query the feed as an MCP server.' },
  { id: 'ai-stack', date: '2026-10-30', tag: 'New', title: 'The AI stack view', text: 'Model servers, agent frameworks, MCP servers and vector stores get a view of their own.', href: '/ai-stack', link: 'Open the AI stack' },
  { id: 'launch', date: '2026-10-30', tag: '', title: 'cvefeed launches', text: 'A live feed merging five public vulnerability registers, with a page for every CVE.' },
];
