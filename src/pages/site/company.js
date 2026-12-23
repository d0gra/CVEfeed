/**
 * Hubs and company pages: /solutions, /industries, /customers, /blog,
 * /glossary, /resources, /developers, /careers, /partners, /press and
 * /trust/security-review. Hubs list what the other site/ modules define,
 * so a new entry there appears here without an edit.
 */
import config from '../../config.js';
import { escapeHtml, ISSUES_URL, REPO_URL } from '../layout.js';
import { CLIENT_REPO } from '../workspace.js';
import { SOLUTIONS } from '../marketing.js';
import { FEATURES } from './features.js';
import { INDUSTRIES, USE_CASES } from './solutions.js';
import { STORIES } from './customers.js';
import { POSTS } from './blog.js';
import { TERMS } from './glossary.js';
import { COMPARE_LINKS } from './compare.js';

const cardsOf = (list, base, link = 'Read more') => list.map((x) => ({ title: x.name ?? x.team, text: escapeHtml(x.hint), href: `${base}/${x.id}`, link }));

/** The customers' logos already shown on the homepage, with their permission. */
const LOGOS = [
  { file: 'eazyrent.svg', name: 'EazyRent', w: 113, h: 25 },
  { file: 'kolabry.svg', name: 'Kolabry', w: 113, h: 26 },
  { file: 'huzzle.svg', name: 'Huzzle', w: 104, h: 21 },
  { file: 'himalayan-squad.png', name: 'The Himalayan Squad', w: 133, h: 34 },
  { file: 'filmypopcorn.svg', name: 'Filmy Popcorn', w: 168, h: 18 },
];

export const HUBS = {
  '/solutions': () => ({
    path: '/solutions',
    crumb: [['Solutions', '/solutions']],
    title: 'Solutions by team, need and industry | cvefeed',
    description: 'How security, platform and AI teams use cvefeed, for KEV remediation, the EU Cyber Resilience Act, VEX and secure AI coding, across SaaS, fintech, healthcare, the public sector and AI.',
    eyebrow: 'Solutions',
    h1: 'One ranking, read the way your team works.',
    lede: 'The same exploit-ranked data underneath, shaped for the team, the job and the industry.',
    groups: [
      { eyebrow: 'By team', title: 'For your team.', cols: 2, items: SOLUTIONS.map((s) => ({ title: s.team, text: escapeHtml(s.hint), href: `/solutions/${s.id}` })) },
      { eyebrow: 'By need', title: 'For the job in front of you.', cols: 2, items: cardsOf(USE_CASES, '/solutions') },
      { eyebrow: 'By industry', title: 'For your industry.', items: cardsOf(INDUSTRIES, '/industries') },
    ],
    after: [{ type: 'band', title: 'Not sure where you fit?', text: 'Tell us how your team works and we will show you the parts that matter for it.' }],
  }),
  '/industries': () => ({
    path: '/industries',
    nav: '/solutions',
    crumb: [['Industries', '/industries']],
    title: 'cvefeed by industry: SaaS, fintech, healthcare, public sector and AI',
    description: 'How software, financial services, health tech, public sector and AI companies use exploit-ranked vulnerability intelligence.',
    eyebrow: 'Industries',
    h1: 'The same attackers, different rules.',
    lede: 'Every industry is attacked through the same exploited vulnerabilities. What differs is who asks for proof, and how fast.',
    groups: [{ title: 'Industries', items: cardsOf(INDUSTRIES, '/industries') }],
  }),
  '/customers': () => ({
    path: '/customers',
    crumb: [['Customers', '/customers']],
    title: 'Customer stories and walkthroughs | cvefeed',
    description: 'How teams use cvefeed to rank vulnerabilities by exploitation, gate CI, answer customers with VEX and watch their AI stack. Walkthroughs are illustrative until customer stories are published.',
    eyebrow: 'Customers',
    h1: 'How teams put cvefeed to work.',
    lede: 'Real customer stories will be published here with their permission. Until then, these walkthroughs show step by step how teams like yours would use cvefeed, and each one is marked as illustrative.',
    before: [
      { type: 'prose', tight: true, title: '', html: `<div class="mk-logos"><p>Teams watching dependencies with cvefeed</p><div>${LOGOS.map((l) => `<img src="/assets/logos/${l.file}" width="${l.w}" height="${l.h}" alt="${escapeHtml(l.name)}" loading="lazy">`).join('')}</div></div>` },
    ],
    groups: [{ eyebrow: 'Illustrative walkthroughs', title: 'Six teams, six ways in.', items: STORIES.map((s) => ({ label: s.industry, title: s.headline, text: escapeHtml(s.summary), href: `/customers/${s.id}`, link: 'Read the walkthrough' })) }],
    after: [{ type: 'band', title: 'Using cvefeed? Tell your story.', text: 'We would like to publish how your team uses it, with your approval on every word.', secondary: ['/contact', 'Contact us'] }],
  }),
  '/blog': () => {
    const cats = [...new Set(POSTS.map((p) => p.category))];
    return {
      path: '/blog',
      nav: '/resources',
      crumb: [['Blog', '/blog']],
      title: 'Blog: vulnerability intelligence, explained | cvefeed',
      description: 'Plain explainers on KEV, EPSS, SSVC, VEX, lockfiles, transitive dependencies, coding agents and the EU Cyber Resilience Act.',
      eyebrow: 'Blog',
      h1: 'Vulnerability intelligence, explained.',
      lede: 'What the scores, catalogs and standards actually say, and how to use them to fix the right things first.',
      cta: 'none',
      groups: cats.map((c) => ({ title: c, items: POSTS.filter((p) => p.category === c).map((p) => ({ label: `${p.minutes} min read`, title: p.h1, text: p.dek, href: `/blog/${p.id}` })) })),
    };
  },
  '/glossary': () => ({
    path: '/glossary',
    nav: '/resources',
    crumb: [['Glossary', '/glossary']],
    title: 'Vulnerability glossary: CVE, CVSS, EPSS, KEV, VEX and more | cvefeed',
    description: 'Short, exact definitions of the terms in vulnerability management: CVE, CVSS, EPSS, KEV, SSVC, VEX, SBOM, lockfiles, transitive dependencies and more.',
    eyebrow: 'Glossary',
    h1: 'The words, defined.',
    lede: 'Short, exact definitions of the terms in vulnerability management, with what each means in cvefeed.',
    cta: 'none',
    groups: [{ title: `${TERMS.length} terms`, cols: 3, items: [...TERMS].sort((a, b) => a.term.localeCompare(b.term)).map((t) => ({ title: t.term, text: escapeHtml(t.short), href: `/glossary/${t.id}`, link: 'Definition' })) }],
  }),
  '/resources': () => ({
    path: '/resources',
    crumb: [['Resources', '/resources']],
    title: 'Resources: blog, glossary, docs and research | cvefeed',
    description: 'Everything to learn and build with cvefeed: the blog, the glossary, comparisons, documentation, the API, the changelog and live exploitation data.',
    eyebrow: 'Resources',
    h1: 'Learn it, build on it, keep up with it.',
    lede: 'Explainers, definitions, docs and the live data behind them.',
    cta: 'none',
    groups: [
      { eyebrow: 'Learn', title: 'Read.', items: [
        { title: 'Blog', text: `${POSTS.length} explainers on KEV, EPSS, VEX, lockfiles and more.`, href: '/blog' },
        { title: 'Glossary', text: `${TERMS.length} terms, defined.`, href: '/glossary' },
        { title: 'Customer stories', text: 'Walkthroughs of how teams use cvefeed.', href: '/customers' },
      ] },
      { eyebrow: 'Build', title: 'Build.', items: [
        { title: 'Documentation', text: 'Guides for the feed, checks, CI and agents.', href: '/docs' },
        { title: 'API reference', text: 'Every endpoint, with examples.', href: '/docs/api' },
        { title: 'Developers', text: 'The CLI, the Action, MCP and the API in one place.', href: '/developers' },
      ] },
      { eyebrow: 'Data', title: 'Watch.', items: [
        { title: 'Exploited this week', text: 'CISA KEV, with deadlines and exploit code.', href: '/exploited' },
        { title: 'AI stack', text: 'Vulnerabilities in model servers, agents and MCP.', href: '/ai-stack' },
        { title: 'Changelog', text: 'What shipped, newest first.', href: '/changelog' },
      ] },
      { eyebrow: 'Decide', title: 'Compare.', items: COMPARE_LINKS.slice(0, 6).map(([href, t, hint]) => ({ title: t, text: escapeHtml(hint), href })) },
    ],
  }),
};

export const COMPANY = [
  {
    path: '/developers',
    crumb: [['Developers', '/developers']],
    title: 'Developers: CLI, GitHub Action, API and MCP | cvefeed',
    description: 'Build with cvefeed: the open-source CLI and GitHub Action, the REST API, the MCP server, llms.txt and the docs.',
    eyebrow: 'Developers',
    h1: 'Everything to build with, in one place.',
    lede: 'cvefeed is built to be used from code: an open-source client, a JSON API and an MCP server, all answering from the same ranking.',
    secondary: ['/docs', 'Read the docs'],
    blocks: [
      { type: 'cards', title: 'Start here.', items: [
        { title: 'Quickstart', text: 'From account to first check in a few minutes.', href: '/docs/quickstart', link: 'Quickstart' },
        { title: 'CLI and GitHub Action', text: `Open source, MIT licensed: <a href="${CLIENT_REPO}" rel="noopener">d0gra/cvefeed-client</a>.`, href: '/docs/ci', link: 'CI guide' },
        { title: 'REST API', text: 'The feed, records and checks over HTTP.', href: '/docs/api', link: 'API reference' },
        { title: 'MCP server', text: 'For Claude, Cursor, VS Code and Codex.', href: '/mcp', link: 'Connect an agent' },
        { title: 'Keys and limits', text: 'API keys, hourly allowances and what happens at the limit.', href: '/docs/keys-and-limits', link: 'Keys and limits' },
        { title: 'For agents that read', text: 'llms.txt, Markdown versions of pages and an MCP server card.', href: '/llms.txt', link: 'llms.txt' },
      ] },
      { type: 'code', title: 'A first request.', label: 'Terminal', code: 'curl "https://cve.zerocrew.in/api/feed?exploited=1&limit=5"' },
      { type: 'related', title: 'Also', items: [['/changelog', 'Changelog', 'What shipped'], [REPO_URL, 'Source on GitHub', 'The service'], [ISSUES_URL, 'Issue tracker', 'Bugs and requests']] },
    ],
  },
  {
    path: '/careers',
    crumb: [['Careers', '/careers']],
    title: 'Careers at cvefeed',
    description: 'Work on cvefeed: exploit-ranked vulnerability intelligence for developers and AI agents.',
    eyebrow: 'Careers',
    h1: 'Help people fix what attackers actually use.',
    lede: 'cvefeed is a small team building vulnerability intelligence that developers and AI agents can act on. There are no open roles listed right now.',
    cta: 'none',
    blocks: [
      { type: 'cards', title: 'How we work.', items: [
        { title: 'In the open', text: 'The service and the client are public. Most of what we do can be read.' },
        { title: 'Evidence first', text: 'The same rule as the product: claims need a source.' },
        { title: 'Small and direct', text: 'Customers talk to the people who build it.' },
      ] },
      { type: 'prose', title: 'Want to be considered later?', html: `<p>If you work on vulnerability research, developer tools or security data and want to hear when we hire, <a href="/contact">get in touch</a>. Researchers can contribute today through <a href="/earn">community proofs of concept</a>.</p>` },
    ],
  },
  {
    path: '/partners',
    crumb: [['Partners', '/partners']],
    title: 'Partner with cvefeed: consultancies, MSSPs and integrations',
    description: 'Work with cvefeed as a security consultancy, managed service provider or technology partner. Talk to us about watching client stacks and building integrations.',
    eyebrow: 'Partners',
    h1: 'Bring exploit-ranked intelligence to your clients.',
    lede: 'Consultancies, managed security providers and tool builders can use cvefeed to watch many stacks, or build it into their own products. Tell us what you have in mind and we will work out the arrangement with you.',
    cta: 'sales',
    blocks: [
      { type: 'cards', title: 'Who we work with.', items: [
        { title: 'Consultancies and MSSPs', text: 'A project per client application, alerts to per-client channels, and findings exploited first across all of them.', href: '/customers/consultancy-client-watch', link: 'See the walkthrough' },
        { title: 'Technology partners', text: 'Build on the API or the MCP server, or add cvefeed data to your own tool.', href: '/developers', link: 'Developers' },
        { title: 'Researchers', text: 'Publish proofs of concept for exploited vulnerabilities with none, credited to you.', href: '/earn', link: 'For researchers' },
      ] },
      { type: 'band', title: 'Talk to us about partnering.', text: 'Book a call and tell us about your clients or your product.' },
    ],
  },
  {
    path: '/press',
    crumb: [['Press', '/press']],
    title: 'Press and brand: cvefeed',
    description: 'Facts, a short description and brand assets for writing about cvefeed, and how to reach us for comment or data.',
    eyebrow: 'Press',
    h1: 'Writing about cvefeed, or about exploited vulnerabilities?',
    lede: 'Here are the facts to use, and how to reach us for comment or for data from the feed.',
    cta: 'none',
    blocks: [
      { type: 'prose', title: 'In one paragraph.', html: '<p>cvefeed ranks published vulnerabilities by evidence that attackers exploit them, and checks software dependencies against that ranking in the browser, in CI and in AI coding agents. It merges NVD, CISA’s Known Exploited Vulnerabilities catalog, GitHub Advisories, ENISA’s EUVD and CISA advisories, and adds exploit code from Metasploit, Exploit-DB, Nuclei and public repositories. The feed is free to browse; teams use the Free and Enterprise plans.</p>' },
      { type: 'cards', title: 'Assets and data.', items: [
        { title: 'Logo', text: 'The pulse mark as SVG.', href: '/favicon.svg', link: 'Download the mark' },
        { title: 'Live numbers', text: 'Exploited vulnerabilities, KEV additions and more, from the feed itself.', href: '/exploited', link: 'Exploited this week' },
        { title: 'Methodology', text: 'How the ranking works, to cite accurately.', href: '/ai-stack#method', link: 'Methodology' },
      ] },
      { type: 'prose', title: 'Contact.', html: `<p>${config.contactEmail ? `Email <a href="mailto:${escapeHtml(config.contactEmail)}">${escapeHtml(config.contactEmail)}</a> with “Press” in the subject, or ` : ''}<a href="/contact">use the contact page</a>.</p>` },
    ],
  },
  {
    path: '/trust/security-review',
    nav: '/trust',
    crumb: [['Trust center', '/trust'], ['Security review', '/trust/security-review']],
    title: 'Security review answers for cvefeed',
    description: 'Answers to the questions a vendor security review asks about cvefeed: data, access, authentication, hosting, disclosure and AI agents.',
    eyebrow: 'Trust center',
    h1: 'Answers for your security review.',
    lede: 'The questions vendor reviews ask most, answered from how cvefeed works today. For anything not here, book a call.',
    cta: 'sales',
    secondary: ['/trust', 'Trust center'],
    blocks: [
      { type: 'faq', title: 'Data', items: [
        ['Do you store our source code?', 'No. cvefeed never asks for source code. The GitHub App reads lockfiles only, in memory.'],
        ['Do you store our lockfiles?', 'No. Lockfiles and manifests are read, matched and discarded. Saved checks keep the vulnerable packages and fixes, plus CI provider, repository, branch and commit for CI runs.'],
        ['Do you keep a list of all our packages?', 'Only if you turn on the inventory, which is off by default. It keeps ecosystem, name and version, and is deleted when you turn it off.'],
        ['What is sent to third parties?', 'Package names and versions go to OSV.dev to look up advisories, with nothing that identifies you. When an agent researches a vulnerability by name, only the phrase goes to a web search provider. The full list is in the trust center.'],
        ['How do we delete our data?', 'Delete saved checks from the dashboard at any time. To delete the account and everything attached, contact us; requests are acted on within 30 days.'],
      ] },
      { type: 'faq', title: 'Access and authentication', items: [
        ['How do users sign in?', 'With Google or GitHub. cvefeed stores no passwords.'],
        ['How are API keys stored?', 'As a one-way hash. A key is shown once when created and cannot be recovered.'],
        ['What can the GitHub App access?', 'Only the repositories you choose. It reads lockfiles and writes nothing to your repositories.'],
        ['What do AI agents get?', 'The same read access as the API, under your account’s hourly allowance. Every MCP call is logged with the tool, outcome and client name.'],
      ] },
      { type: 'faq', title: 'Security programme', items: [
        ['How are vulnerabilities in cvefeed reported?', 'Privately through GitHub private vulnerability reporting, under a published disclosure policy with safe harbour and a 90-day disclosure window.'],
        ['Have you fixed and disclosed issues before?', 'Yes. Fixed issues are published as GitHub security advisories, such as GHSA-h7mm-pxmj-65cr.'],
        ['Can we read the code?', 'Yes. The service and the client are public on GitHub.'],
        ['Do you hold certifications such as SOC 2?', 'Ask us on a call. We will tell you where things stand and answer your questionnaire directly.'],
      ] },
      { type: 'band', title: 'Send us your questionnaire.', text: 'Book a call and we will go through it with you.' },
    ],
  },
];
