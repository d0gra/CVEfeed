/**
 * Customer stories at /customers/<id>.
 *
 * There are no published customer stories yet. Until there are, these are
 * illustrative walkthroughs in the case-study format: a realistic team, the
 * problem, exactly what they would set up in cvefeed, and what changes. Each
 * is marked as illustrative on the page. Nothing here is a real company,
 * quote or result.
 *
 * To publish a real story: copy an entry, set illustrative: false, give the
 * real company, add quote: { text, by } and results: [[figure, label]] that
 * the customer has approved in writing.
 */

const ILLUSTRATIVE = {
  type: 'notice',
  tone: 'accent',
  title: 'Illustrative walkthrough',
  text: 'This is not a story about a named customer. It shows, step by step, how a team like this would use cvefeed, built only from what the product does today. Stories from real teams will be published here with their permission.',
};

const story = (s) => ({
  ...s,
  title: `${s.headline} | cvefeed customer stories`,
  description: s.summary,
  eyebrow: s.illustrative === false ? 'Customer story' : 'Illustrative walkthrough',
  h1: s.headline,
  lede: s.summary,
  blocks: [
    ...(s.illustrative === false ? [] : [ILLUSTRATIVE]),
    { type: 'facts', items: s.profile },
    ...(s.quote ? [{ type: 'quote', text: s.quote.text, by: s.quote.by }] : []),
    ...(s.results ? [{ type: 'cards', title: 'Results', cols: s.results.length, items: s.results.map(([fig, label]) => ({ title: fig, text: label })) }] : []),
    { type: 'prose', eyebrow: 'The challenge', title: s.challengeTitle, html: s.challenge },
    { type: 'steps', eyebrow: 'What they set up', title: 'The rollout.', items: s.setup },
    ...(s.code ? [{ type: 'code', title: s.code.title, label: s.code.label, code: s.code.code }] : []),
    { type: 'cards', eyebrow: 'What changes', title: s.changesTitle, items: s.changes.map(([title, text]) => ({ title, text })) },
    { type: 'table', eyebrow: 'Measuring it', title: 'What a team like this would track.', headers: ['Measure', 'Why it matters'], rows: s.measures },
    { type: 'related', title: 'Used in this story', items: s.used },
    { type: 'band', title: 'Want to be the real story?', text: 'Tell us how your team uses cvefeed. With your permission, your story replaces a walkthrough here.', secondary: ['/contact', 'Contact us'] },
  ],
});

export const STORIES = [
  story({
    id: 'b2b-saas-short-list',
    company: 'A B2B SaaS company',
    industry: 'SaaS',
    headline: 'How a one-person security team would turn hundreds of alerts into a short list',
    summary: 'A 40-engineer B2B SaaS company has one security engineer and an alert bot that reports hundreds of advisories. Ranking by exploit evidence leaves a short list engineers act on in the same sprint.',
    profile: [['Team', '40 engineers, one security engineer'], ['Stack', 'TypeScript and Python, 60 repositories on GitHub'], ['Plan', 'Free, then Enterprise'], ['Parts used', 'GitHub App, workspace, triage, alerts']],
    challengeTitle: 'Every advisory looked equally urgent.',
    challenge: '<p>The repositories carried several hundred open dependency alerts. Each one asked for attention, few said whether anyone was exploiting it, and engineers had learned to ignore the lot. The security engineer spent mornings deciding what mattered before anyone could fix anything.</p>',
    setup: [
      ['Install the GitHub App', 'Choose all 60 repositories. Each lockfile becomes a project, rescanned on push.'],
      ['Read the top of the list', 'Findings with a KEV listing or working exploit code come first.'],
      ['Close what does not apply', 'Mark unreachable findings not affected, with a reason, so they stay quiet.'],
      ['Turn on alerts', 'On Enterprise, a Slack channel hears once when something new is exploited.'],
    ],
    changesTitle: 'A list people will finish.',
    changes: [['The first page is the work', 'Engineers start from findings with exploit code, not from the newest advisory.'], ['Decisions stick', 'Not affected stays not affected, with the reason recorded.'], ['Mornings back', 'The triage that used to happen by hand happens in the ranking.']],
    measures: [['Open findings with exploit code', 'The number that should go to zero first'], ['Time from KEV listing to fix', 'How fast the team responds to real attacks'], ['Share of findings closed with a reason', 'How much of the noise is explained, not ignored']],
    used: [['/platform/github-app', 'GitHub App', 'Coverage with nothing to commit'], ['/platform/triage-vex', 'Triage and VEX', 'Decisions with reasons'], ['/industries/saas', 'SaaS and software', 'The industry page']],
  }),
  story({
    id: 'fintech-ci-gate',
    company: 'A fintech platform team',
    industry: 'Fintech',
    headline: 'How a fintech platform team would gate every build on exploit code',
    summary: 'A payments company’s platform team adds one CI step that fails only when a dependency has known exploit code. Developers stop asking for exceptions, and auditors get a record of every decision.',
    profile: [['Team', 'Platform team of 8, 300 engineers in total'], ['Stack', 'Go, Java services and TypeScript front ends, GitLab CI'], ['Plan', 'Enterprise'], ['Parts used', 'CLI in CI, workspace, OpenVEX, webhooks']],
    challengeTitle: 'The old gate failed so often it was switched off.',
    challenge: '<p>A previous scanner step failed any build with a known vulnerability. Most failures had no exploit and no quick fix, so teams added exceptions until the gate meant nothing. The platform team needed a gate strict enough to matter and quiet enough to survive.</p>',
    setup: [
      ['Add one CI job', 'The open-source CLI in a shared GitLab CI template, with --fail-on exploit.'],
      ['Save every run', 'Each run is a scan with the repository, branch and commit.'],
      ['Record decisions', 'Accepted risks get an end date and a reason; cvefeed reminds the owner a week before.'],
      ['Feed the SIEM', 'A signed webhook sends alerts to the security team’s tooling.'],
    ],
    code: { title: 'The shared job.', label: '.gitlab-ci.yml', code: 'cvefeed:\n  image: node:20\n  script:\n    - npx github:d0gra/cvefeed-client check --fail-on exploit\n  variables:\n    CVEFEED_API_KEY: $CVEFEED_API_KEY' },
    changesTitle: 'A gate that fails for a reason.',
    changes: [['Fewer, better failures', 'A failed build means exploit code exists for something in it.'], ['No silent passes', 'If the check cannot run, the job says so with exit code 2.'], ['Audit evidence', 'Decisions with reasons and dates, exported as OpenVEX.']],
    measures: [['Builds failed by the gate, per week', 'Should be rare, and each one real'], ['Exceptions requested', 'A gate people trust gets fewer'], ['Accepted risks past their end date', 'Should be none']],
    used: [['/platform/ci-gate', 'CI gate', 'How the gate decides'], ['/integrations/gitlab-ci', 'GitLab CI', 'The job'], ['/industries/fintech', 'Fintech', 'The industry page']],
  }),
  story({
    id: 'healthtech-vex',
    company: 'A health-tech vendor',
    industry: 'Healthcare',
    headline: 'How a health-tech vendor would answer hospital security reviews with VEX',
    summary: 'A company selling software to hospitals gets the same scanner findings from every customer. Recording each decision once in cvefeed and exporting OpenVEX replaces weeks of email.',
    profile: [['Team', '25 engineers, a part-time security lead'], ['Stack', 'Python services and a React app'], ['Plan', 'Free, then Enterprise'], ['Parts used', 'Inventory, triage, OpenVEX, alerts']],
    challengeTitle: 'Every customer sent the same list.',
    challenge: '<p>Each hospital ran its own scanner on the product and sent the results as a spreadsheet of CVEs. Most did not affect the product, but each needed an answer, in writing, again and again.</p>',
    setup: [
      ['Turn on the inventory', 'Every component of the shipped product, as names and versions.'],
      ['Decide each finding once', 'Not affected, fixed or accepted, with the reason in plain words.'],
      ['Export OpenVEX', 'One document covering the release.'],
      ['Watch for exploitation', 'Alerts if a shipped component lands in KEV or gets exploit code.'],
    ],
    changesTitle: 'One answer, reused.',
    changes: [['A standard format', 'OpenVEX is readable by people and by tools that consume VEX.'], ['Early warning', 'The team hears about exploitation before a customer does.'], ['A record per release', 'Decisions are kept with the reasons behind them.']],
    measures: [['Time to answer a security questionnaire', 'The work VEX replaces'], ['Findings with a recorded decision', 'Coverage of the VEX document'], ['Time from KEV listing to customer notice', 'How fast customers hear from you first']],
    used: [['/solutions/vex-for-customers', 'VEX for customers', 'The use case'], ['/integrations/openvex', 'OpenVEX', 'The export'], ['/industries/healthcare', 'Healthcare', 'The industry page']],
  }),
  story({
    id: 'ai-startup-agents',
    company: 'An AI startup',
    industry: 'AI',
    headline: 'How an AI startup would make its coding agents check before they install',
    summary: 'A fast-moving AI company runs model servers, agent frameworks and MCP servers, and writes much of its code with agents. Connecting those agents to cvefeed means suggested versions are checked against live data.',
    profile: [['Team', '15 engineers, no dedicated security staff'], ['Stack', 'Python (poetry), TypeScript (pnpm), several MCP servers'], ['Plan', 'Free'], ['Parts used', 'MCP server, AI stack view, lockfile checks']],
    challengeTitle: 'Agents were choosing versions from memory.',
    challenge: '<p>Coding agents added and upgraded dependencies daily. Their knowledge of vulnerabilities was months old, and the AI stack the company relied on was changing, and being attacked, faster than anyone could follow.</p>',
    setup: [
      ['Connect the agents', 'cvefeed added as an MCP server in Claude Code and Cursor.'],
      ['Set a rule', 'Agents check any version they suggest with check_dependencies.'],
      ['Watch the AI stack', 'The AI stack view filtered to the frameworks in use.'],
      ['Check in CI', 'pnpm and poetry lockfiles checked on every build.'],
    ],
    changesTitle: 'Checked before, not after.',
    changes: [['Safer suggestions', 'The agent says what it checked and what it found.'], ['Real answers', '"Are we affected?" is answered from the lockfile, not guessed.'], ['A watched stack', 'Inference and agent frameworks are followed by category.']],
    measures: [['Agent-suggested versions checked', 'The share that went through check_dependencies'], ['Exploitable findings reaching main', 'Should fall towards zero'], ['MCP calls used per week', 'Shown on the account page']],
    used: [['/platform/mcp-server', 'MCP server', 'The tools'], ['/platform/ai-stack', 'AI stack coverage', 'The view'], ['/industries/ai-companies', 'AI companies', 'The industry page']],
  }),
  story({
    id: 'device-maker-cra',
    company: 'An EU device maker',
    industry: 'Manufacturing',
    headline: 'How an EU device maker would prepare for the Cyber Resilience Act’s 24-hour clock',
    summary: 'A company shipping connected devices in the EU needs to know quickly when a component in its firmware tools and companion apps is actively exploited. cvefeed watches public evidence of exploitation against every component it ships.',
    profile: [['Team', 'Product security team of 3'], ['Stack', 'Rust and Go services, a mobile companion app'], ['Plan', 'Enterprise'], ['Parts used', 'Inventory, alerts, webhooks, OpenVEX']],
    challengeTitle: 'The clock starts when you become aware.',
    challenge: '<p>Under the EU Cyber Resilience Act, manufacturers must give an early warning about actively exploited vulnerabilities in their products within 24 hours of becoming aware. The team needed to hear about exploitation of shipped components fast, without watching five registers by hand. This walkthrough is not legal advice.</p>',
    setup: [
      ['Model each product', 'One project per product line, with the inventory on.'],
      ['Route alerts to the on-call channel', 'KEV listings, new exploit code and SSVC active alert within the hour.'],
      ['Feed the incident tool', 'A signed webhook opens a ticket automatically.'],
      ['Keep the record', 'Each decision and its reason, exported as OpenVEX per release.'],
    ],
    changesTitle: 'Awareness on a schedule, not by luck.',
    changes: [['Hourly re-checks', 'Every product’s components, every hour.'], ['One source', 'KEV, exploit code, EPSS and SSVC in one place.'], ['A paper trail', 'What was known, when, and what was decided.']],
    measures: [['Time from public exploitation to internal ticket', 'The window before the reporting clock'], ['Components covered by the inventory', 'What you cannot see, you cannot report'], ['Decisions recorded per release', 'Evidence for regulators and customers']],
    used: [['/solutions/cyber-resilience-act', 'EU Cyber Resilience Act', 'The use case'], ['/integrations/webhooks', 'Signed webhooks', 'Into the incident tool'], ['/platform/alerts', 'Alerts', 'The signals']],
  }),
  story({
    id: 'consultancy-client-watch',
    company: 'A security consultancy',
    industry: 'Services',
    headline: 'How a security consultancy would watch every client’s stack for new KEV entries',
    summary: 'A small consultancy looks after the security of a dozen client companies. One project per client application lets it tell each client the same day when something they run is exploited.',
    profile: [['Team', '5 consultants'], ['Clients', '12 software companies'], ['Plan', 'Enterprise'], ['Parts used', 'Projects, alerts, Teams, reports from the workspace']],
    challengeTitle: 'Twelve stacks, one small team.',
    challenge: '<p>Each client asked the same question whenever a vulnerability made the news: are we affected? Answering meant opening twelve sets of dependencies by hand, usually after the client had already read about it.</p>',
    setup: [
      ['A project per client application', 'Lockfiles uploaded from each client’s CI.'],
      ['One alert channel per client', 'Teams or Slack channels shared with each client.'],
      ['Weekly review', 'The workspace’s findings, exploited first, across every project.'],
      ['Decisions on the client’s behalf', 'Recorded with reasons the client can read.'],
    ],
    changesTitle: 'The client hears it from you first.',
    changes: [['Same-day answers', '"Are we affected?" is answered before it is asked.'], ['Shared context', 'Clients see the same ranking and evidence.'], ['Repeatable work', 'One workflow across every client.']],
    measures: [['Clients told before they asked', 'The service the consultancy sells'], ['Time to answer "are we affected?"', 'Minutes, not days'], ['Open exploited findings per client', 'The number to report each month']],
    used: [['/partners', 'Partner program', 'For consultancies'], ['/platform/alerts', 'Alerts', 'Per-channel routing'], ['/solutions/kev-remediation', 'KEV remediation', 'The workflow']],
  }),
];

export const storySpecs = () =>
  STORIES.map((s) => ({ ...s, name: s.company, path: `/customers/${s.id}`, nav: '/customers', crumb: [['Customers', '/customers'], [s.company, `/customers/${s.id}`]] }));
