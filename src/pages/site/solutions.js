/**
 * Solutions by need (/solutions/<id>) and by industry (/industries/<id>).
 * The by-team pages live in marketing.js. Regulatory references are kept to
 * what the rule says in general terms, with a line that this is not legal
 * advice, and never promise that cvefeed makes anyone compliant.
 */

const NOT_ADVICE = { type: 'notice', title: 'Not legal advice', text: 'This page describes how cvefeed supports the work. Whether a rule applies to you, and what it requires, is a question for your own counsel or auditor.' };

export const USE_CASES = [
  {
    id: 'kev-remediation',
    name: 'KEV remediation',
    hint: 'Work the exploited list by deadline',
    title: 'KEV remediation: work CISA’s exploited list by deadline | cvefeed',
    description: 'A remediation workflow for CISA KEV: every entry with its due date and exploit code, matched to what you run, alerted when it lands, and tracked to a fix.',
    eyebrow: 'Use case',
    h1: 'Work the exploited list, by deadline, against what you run.',
    lede: 'CISA’s Known Exploited Vulnerabilities catalog is the most widely used list of what attackers actually use. CISA recommends every organisation use it as an input to prioritisation. cvefeed turns it from a spreadsheet into a queue.',
    blocks: [
      { type: 'steps', title: 'The workflow.', items: [
        ['See it land', 'New KEV entries appear on /exploited the day they are added, with due date and exploit code.'],
        ['Know if you run it', 'Projects and the inventory turn a KEV entry on a package you use into a finding at the top of your list.'],
        ['Hear about it', 'On Enterprise, a KEV listing on your packages alerts once in Slack, Teams or a webhook.'],
        ['Close it with a record', 'Mark it fixed, not affected or accepted, with a reason, and export as OpenVEX.'],
      ] },
      { type: 'cards', title: 'What you get on every entry.', items: [
        { title: 'The due date', text: 'From the catalog, on every row.' },
        { title: 'The code that exists', text: 'Metasploit, Exploit-DB, Nuclei and public PoCs, linked.' },
        { title: 'The fixed versions', text: 'Where the advisory gives them, with the command for your package manager.' },
      ] },
      { type: 'related', title: 'Read more', items: [['/platform/kev-tracking', 'KEV deadline tracking', 'The feature'], ['/glossary/bod-22-01', 'BOD 22-01', 'The directive behind the deadlines'], ['/blog/kev-vs-cvss', 'KEV over CVSS', 'Why exploitation comes first']] },
      { type: 'band', title: 'Turn KEV into your queue.', text: 'Add a project and the exploited list filters to what you run.' },
    ],
  },
  {
    id: 'cyber-resilience-act',
    name: 'EU Cyber Resilience Act',
    hint: 'Know about actively exploited vulnerabilities fast',
    title: 'EU Cyber Resilience Act: tracking actively exploited vulnerabilities | cvefeed',
    description: 'The EU Cyber Resilience Act asks manufacturers to report actively exploited vulnerabilities in their products quickly. cvefeed tells you within the hour when one lands on a component you ship.',
    eyebrow: 'Use case',
    h1: 'Know within the hour when a component you ship is exploited.',
    lead: 'For manufacturers preparing for the EU Cyber Resilience Act.',
    lede: 'The Cyber Resilience Act (Regulation (EU) 2024/2847) requires manufacturers of products with digital elements to report actively exploited vulnerabilities in those products, starting with an early warning within 24 hours of becoming aware. Its reporting obligations apply from 11 September 2026. You cannot report what you do not know about.',
    blocks: [
      NOT_ADVICE,
      { type: 'cards', title: 'Where cvefeed fits.', items: [
        { title: 'Know what you ship', text: 'Every lockfile in every product is a project, and the inventory keeps the full component list as names and versions.' },
        { title: 'Know when it is exploited', text: 'KEV listings, published exploits and SSVC active exploitation on any component raise an alert within the hour on Enterprise.' },
        { title: 'Keep the record', text: 'Decisions with reasons and dates, exported as OpenVEX, document how each vulnerability was handled.' },
      ] },
      { type: 'prose', title: 'What cvefeed does not do.', html: '<p>cvefeed does not file reports with ENISA or national CSIRTs, does not decide whether a vulnerability in your product counts as actively exploited, and does not cover vulnerabilities in your own code that have no public advisory. It watches public evidence of exploitation against the components you ship, so your team hears about it early.</p>' },
      { type: 'related', title: 'Read more', items: [['/blog/cyber-resilience-act-exploited-vulnerabilities', 'The CRA and exploited vulnerabilities', 'What the rule asks, in plain words'], ['/industries/public-sector', 'Public sector', 'KEV and federal deadlines'], ['/platform/alerts', 'Alerts', 'The signals that fire']] },
      { type: 'band', title: 'Talk to us about the CRA.', text: 'We will walk through how the watch and alerts fit your reporting process.' },
    ],
  },
  {
    id: 'vex-for-customers',
    name: 'Answer customers with VEX',
    hint: 'Turn scanner noise into a document',
    title: 'Answer customer security questionnaires with VEX | cvefeed',
    description: 'Customers run scanners on your product and send the findings. Record why each one does or does not affect you, and send an OpenVEX document instead of a dozen emails.',
    eyebrow: 'Use case',
    h1: 'Stop explaining the same scanner finding to every customer.',
    lede: 'Customers scan what you ship and send long lists of CVEs. Most do not affect you. cvefeed lets you record why, once, and export the answer as OpenVEX, a standard format their tools can read.',
    blocks: [
      { type: 'steps', title: 'The workflow.', items: [
        ['Scan what you ship', 'Each product’s lockfiles become projects, checked at the versions you ship.'],
        ['Decide once', 'Mark each finding not affected, fixed or accepted, with the reason.'],
        ['Export', 'Download an OpenVEX document covering your decisions.'],
        ['Send it', 'Attach it to the questionnaire or post it on your trust page.'],
      ] },
      { type: 'related', title: 'Read more', items: [['/platform/triage-vex', 'Triage and VEX', 'The feature'], ['/glossary/vex', 'What is VEX?', 'The format'], ['/blog/vex-explained', 'VEX, explained', 'Why it beats a spreadsheet']] },
      { type: 'band', title: 'Start with a free account.', text: 'Triage decisions and the OpenVEX export are on the Free plan.' },
    ],
  },
  {
    id: 'secure-ai-coding',
    name: 'Secure AI coding',
    hint: 'Coding agents that check before they suggest',
    title: 'Secure AI coding: agents that check vulnerabilities first | cvefeed',
    description: 'Coding agents suggest package versions from memory. Connect them to cvefeed over MCP so they check your lockfile and live exploit data before they suggest or install anything.',
    eyebrow: 'Use case',
    h1: 'Coding agents that check before they suggest a version.',
    lede: 'An agent that adds a dependency or suggests an upgrade is working from what its model remembered months ago. Over MCP, it can check the exact version against live advisories and exploit evidence first, and say what it found.',
    blocks: [
      { type: 'cards', title: 'What changes.', items: [
        { title: 'Upgrades that are not themselves vulnerable', text: 'The agent checks the version it is about to suggest with check_dependencies.' },
        { title: 'Real answers to "are we affected?"', text: 'The agent reads your lockfile and checks it, instead of guessing from the package name.' },
        { title: 'Names resolved to CVE IDs', text: 'research_vulnerability finds the IDs behind a nickname, then get_cve verifies each one.' },
      ] },
      { type: 'code', title: 'One command for Claude Code.', label: 'Terminal', code: ({ mcp }) => `claude mcp add --transport http cvefeed ${mcp}`, caption: 'The exact URL and one-click installs for Cursor, VS Code and Codex are on the <a href="/mcp">MCP page</a>.' },
      { type: 'related', title: 'Read more', items: [['/platform/mcp-server', 'MCP server', 'The tools'], ['/blog/coding-agents-and-vulnerabilities', 'Agents and vulnerabilities', 'How agents should check'], ['/glossary/mcp', 'What is MCP?', 'The protocol']] },
      { type: 'band', title: 'Connect your agent.', text: 'Free, with 60 MCP calls an hour to start.', secondary: ['/mcp', 'Connect an agent'], sales: false },
    ],
  },
];

export const INDUSTRIES = [
  {
    id: 'saas',
    name: 'SaaS and software',
    hint: 'Small security teams, many repositories',
    title: 'cvefeed for SaaS and software companies',
    description: 'Software companies ship dependencies in every deploy. cvefeed ranks their vulnerabilities by exploit evidence, gates CI on exploit code, and answers customer questionnaires with VEX.',
    h1: 'One or two security people, hundreds of repositories.',
    lede: 'Software companies usually have more code than security staff. cvefeed covers every repository through the GitHub App or one CI step, keeps the list short by ranking on exploit evidence, and turns customer security questionnaires into a VEX export.',
    blocks: [
      { type: 'cards', title: 'What matters here.', items: [
        { title: 'Coverage without rollout work', text: 'The GitHub App covers the repositories you choose with nothing to commit.', href: '/platform/github-app', link: 'GitHub App' },
        { title: 'A short list', text: 'Exploited and weaponised first, so engineers see the few that matter.', href: '/platform/exploit-intelligence', link: 'The ranking' },
        { title: 'Customer questions answered', text: 'Decisions exported as OpenVEX for questionnaires and trust pages.', href: '/solutions/vex-for-customers', link: 'VEX for customers' },
      ] },
      { type: 'related', title: 'See also', items: [['/solutions/appsec', 'For application security', 'The team page'], ['/customers/b2b-saas-short-list', 'Walkthrough: a B2B SaaS team', 'Illustrative'], ['/pricing', 'Pricing', 'Free and Enterprise']] },
      { type: 'band', title: 'Cover your repositories this week.', text: 'Free to start, with Enterprise when you want alerts and the hourly watch.' },
    ],
  },
  {
    id: 'fintech',
    name: 'Fintech and financial services',
    hint: 'Evidence for auditors and regulators',
    title: 'cvefeed for fintech and financial services',
    description: 'Financial services teams need prioritised vulnerability management with evidence. cvefeed ranks by exploitation, records decisions with reasons and dates, and alerts within the hour.',
    h1: 'Prioritise like an attacker, document like an auditor.',
    lede: 'Payment and banking rules, such as PCI DSS and the EU’s DORA, expect a vulnerability management process that identifies issues from recognised sources, ranks their risk and handles them on time. cvefeed gives that process its sources, its ranking and its record.',
    blocks: [
      NOT_ADVICE,
      { type: 'cards', title: 'What matters here.', items: [
        { title: 'Recognised sources', text: 'NVD, CISA KEV, GitHub Advisories, EUVD and CISA advisories, merged and linked on every record.' },
        { title: 'A documented ranking', text: 'A fixed, published order: exploited, exploit code, severity, recency.', href: '/ai-stack#method', link: 'Methodology' },
        { title: 'A record of every decision', text: 'Reasons and end dates, exported as OpenVEX for audit evidence.', href: '/platform/triage-vex', link: 'Triage and VEX' },
      ] },
      { type: 'related', title: 'See also', items: [['/customers/fintech-ci-gate', 'Walkthrough: a fintech platform team', 'Illustrative'], ['/trust', 'Trust center', 'For your vendor review'], ['/enterprise', 'Enterprise', 'Alerts, limits and terms']] },
      { type: 'band', title: 'Bring your auditor’s questions.', text: 'We will go through them on a call, with your security review.' },
    ],
  },
  {
    id: 'healthcare',
    name: 'Healthcare and health tech',
    hint: 'Components you ship to hospitals',
    title: 'cvefeed for healthcare and health tech',
    description: 'Health tech companies ship software into hospitals that ask hard security questions. cvefeed tracks exploited vulnerabilities in your components and exports VEX for customer reviews.',
    h1: 'Answer the hospital’s security team before they ask twice.',
    lede: 'Hospitals and health systems review the software they buy, and device makers in many markets are expected to keep a software bill of materials and a plan to monitor and handle vulnerabilities in it. cvefeed does the monitoring part and keeps the record.',
    blocks: [
      NOT_ADVICE,
      { type: 'cards', title: 'What matters here.', items: [
        { title: 'Know what you ship', text: 'The inventory keeps every component as name and version, per product.', href: '/docs/inventory', link: 'Inventory' },
        { title: 'Hear about exploitation early', text: 'KEV listings and new exploit code on your components alert within the hour on Enterprise.', href: '/platform/alerts', link: 'Alerts' },
        { title: 'Answers in a standard format', text: 'OpenVEX exports for customer security reviews.', href: '/solutions/vex-for-customers', link: 'VEX for customers' },
      ] },
      { type: 'related', title: 'See also', items: [['/customers/healthtech-vex', 'Walkthrough: a health-tech vendor', 'Illustrative'], ['/trust', 'Trust center', 'What we keep'], ['/glossary/sbom', 'What is an SBOM?', 'The glossary']] },
      { type: 'band', title: 'Talk to us about your reviews.', text: 'Bring a recent questionnaire and we will show what cvefeed can answer.' },
    ],
  },
  {
    id: 'public-sector',
    name: 'Public sector',
    hint: 'KEV deadlines under BOD 22-01',
    title: 'cvefeed for the public sector: KEV deadlines and evidence',
    description: 'US federal civilian agencies must remediate CISA KEV vulnerabilities by their due dates under BOD 22-01. cvefeed shows every entry with its deadline, exploit code and fixed versions.',
    h1: 'Every KEV deadline, with the evidence and the fix.',
    lede: 'CISA’s Binding Operational Directive 22-01 requires US federal civilian executive branch agencies to remediate vulnerabilities in the KEV catalog by their due dates. State, local and international agencies and their suppliers increasingly work from the same list.',
    blocks: [
      NOT_ADVICE,
      { type: 'cards', title: 'What matters here.', items: [
        { title: 'Deadlines up front', text: 'Every exploited row carries its due date.', href: '/exploited', link: 'Exploited list' },
        { title: 'Vendor and product exposure', text: 'For systems outside a lockfile, browse by vendor and product.', href: '/vendor', link: 'Vendors' },
        { title: 'Data into your tools', text: 'The API and signed webhooks feed SIEM and ticketing systems.', href: '/platform/api', link: 'API' },
      ] },
      { type: 'related', title: 'See also', items: [['/glossary/bod-22-01', 'BOD 22-01', 'The directive'], ['/solutions/kev-remediation', 'KEV remediation', 'The workflow'], ['/trust', 'Trust center', 'For procurement']] },
      { type: 'band', title: 'Talk to us about procurement.', text: 'Invoicing, terms and security review are handled with you on Enterprise.' },
    ],
  },
  {
    id: 'ai-companies',
    name: 'AI companies',
    hint: 'A young stack under heavy attack',
    title: 'cvefeed for AI companies: watch the AI stack',
    description: 'AI companies run inference servers, agent frameworks and MCP servers that attackers target. cvefeed classifies their vulnerabilities, ranks by exploitation, and connects your coding agents.',
    h1: 'The AI stack moves fast. So do the people attacking it.',
    lede: 'Model servers, agent frameworks, vector stores and MCP servers are young code with powerful access. cvefeed gives them a view of their own, matches them to your lockfiles, and lets your coding agents check before they install.',
    blocks: [
      { type: 'cards', title: 'What matters here.', items: [
        { title: 'Your stack, classified', text: 'Inference, agents, MCP, vector stores and MLOps, by category.', href: '/platform/ai-stack', link: 'AI stack coverage' },
        { title: 'Python and JavaScript, exactly', text: 'poetry.lock, requirements.txt, pnpm and the rest, checked at installed versions.', href: '/platform/dependency-monitoring', link: 'Dependency monitoring' },
        { title: 'Agents that check', text: 'The MCP server for Claude, Cursor, VS Code and Codex.', href: '/platform/mcp-server', link: 'MCP server' },
      ] },
      { type: 'related', title: 'See also', items: [['/customers/ai-startup-agents', 'Walkthrough: an AI startup', 'Illustrative'], ['/solutions/ai-engineering', 'For AI engineering', 'The team page'], ['/solutions/secure-ai-coding', 'Secure AI coding', 'The use case']] },
      { type: 'band', title: 'Watch your AI stack free.', text: 'Browse it now, or match it to your own lockfiles.', secondary: ['/ai-stack', 'Open the AI stack'], sales: false },
    ],
  },
];

export const useCaseSpecs = () => USE_CASES.map((u) => ({ ...u, path: `/solutions/${u.id}`, nav: '/solutions', crumb: [['Solutions', '/solutions'], [u.name, `/solutions/${u.id}`]] }));
export const industrySpecs = () =>
  INDUSTRIES.map((i) => ({ ...i, eyebrow: i.name, path: `/industries/${i.id}`, nav: '/solutions', crumb: [['Industries', '/industries'], [i.name, `/industries/${i.id}`]] }));
