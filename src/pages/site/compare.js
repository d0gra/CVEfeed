/**
 * Named comparison pages at /compare/<id>.
 *
 * Rules: say what the other product does well first; state facts about it
 * only from its own public documentation, as of CHECKED; never claim it
 * lacks something unless its docs say so; point out where using both makes
 * sense. Re-check each page when the other product ships.
 */
export const CHECKED = 'December 2026';

export const COMPARE_LINKS = [
  ['/compare/nvd', 'cvefeed vs NVD', 'A register versus a ranking'],
  ['/compare/cisa-kev', 'cvefeed vs CISA KEV', 'A list versus a workflow'],
  ['/compare/dependabot', 'cvefeed vs Dependabot', 'Alerts versus exploit-ranked findings'],
  ['/compare/osv-scanner', 'cvefeed vs OSV-Scanner', 'A scanner versus a ranked feed'],
  ['/compare/snyk', 'cvefeed vs Snyk', 'A platform versus a focused feed'],
  ['/compare/socket', 'cvefeed vs Socket', 'Malicious packages versus exploited CVEs'],
  ['/compare/vulncheck', 'cvefeed vs VulnCheck', 'Deep intelligence versus developer delivery'],
];

const page = ({ id, them, kind, hint, h1, lede, good, differs, together, facts, faq = [] }) => ({
  id,
  name: them,
  hint,
  title: `cvefeed vs ${them}: ${hint} | cvefeed`,
  description: `How cvefeed compares with ${them} (${kind}): what each does well, where they differ, and when to use both.`,
  eyebrow: `cvefeed and ${them}`,
  h1,
  lede,
  blocks: [
    { type: 'notice', title: `About this comparison`, text: `Facts about ${them} come from its own public documentation as of ${CHECKED}. Products change; if something here is out of date, <a href="/contact">tell us</a> and we will fix it.` },
    { type: 'cards', eyebrow: `What ${them} does well`, title: `${them} is ${kind}.`, cols: good.length === 2 ? 2 : 3, items: good.map(([title, text]) => ({ title, text })) },
    { type: 'cards', eyebrow: 'Where cvefeed differs', title: 'What cvefeed adds.', cols: differs.length === 2 ? 2 : 3, items: differs.map(([title, text]) => ({ title, text })) },
    ...(facts ? [{ type: 'table', title: 'Side by side.', headers: ['', 'cvefeed', them], rows: facts }] : []),
    { type: 'prose', eyebrow: 'Together', title: 'When to use both.', html: `<p>${together}</p>` },
    ...(faq.length ? [{ type: 'faq', items: faq }] : []),
    { type: 'related', title: 'Other comparisons', items: COMPARE_LINKS.filter(([h]) => h !== `/compare/${id}`).slice(0, 3) },
    { type: 'band', title: 'Try cvefeed on your own lockfile.', text: 'No account needed for the first check.', secondary: ['/dependencies', 'Check a lockfile'] },
  ],
});

export const COMPARISONS = [
  page({
    id: 'nvd',
    them: 'NVD',
    kind: 'the US national vulnerability database',
    hint: 'a register versus a ranking',
    h1: 'NVD records every CVE. cvefeed tells you which ones attackers use.',
    lede: 'The National Vulnerability Database, run by NIST, is the reference record for CVEs, with CVSS scores, weaknesses and affected products. cvefeed is built on it, and adds what a record alone does not say: whether it is exploited, whether code exists, and whether you run it.',
    good: [['The reference record', 'CVSS scores, CWE weaknesses and CPE product names for published CVEs.'], ['Free and public', 'An open API and data feeds anyone can use.'], ['Widely referenced', 'Scanners, auditors and standards point to it.']],
    differs: [['Ranked by exploitation', 'KEV listing and exploit code decide the order, not publication date or score alone.'], ['Listed before it is scored', 'New KEV entries appear at once, marked unscored, while NVD enrichment can take time.'], ['Matched to your code', 'Lockfiles checked at installed versions, with the fix.']],
    facts: [['Source of the record', 'NVD plus KEV, GitHub Advisories, EUVD and CISA advisories', 'NVD'], ['Exploit code linked', 'Yes, by maturity', 'Via reference links, where submitted'], ['Checks your lockfiles', 'Yes', 'No'], ['Price', 'Free to browse, Enterprise for teams', 'Free']],
    together: 'Keep NVD as the reference. Use cvefeed to decide which NVD records to act on first, and to see them against what you run. Every cvefeed record links back to its NVD entry.',
  }),
  page({
    id: 'cisa-kev',
    them: 'CISA KEV',
    kind: 'the authoritative list of exploited vulnerabilities',
    hint: 'a list versus a workflow',
    h1: 'KEV says what is exploited. cvefeed says whether you run it.',
    lede: 'CISA’s Known Exploited Vulnerabilities catalog lists vulnerabilities with reliable evidence of exploitation, each with a required action and a due date. It is one of cvefeed’s most important sources. cvefeed adds the exploit code, the fixed versions and the match to your own projects.',
    good: [['Authoritative', 'Entries are added on evidence of exploitation in the wild.'], ['Deadlines', 'Each entry has a due date, binding on US federal civilian agencies under BOD 22-01.'], ['Free and simple', 'Published as a web page, CSV and JSON.']],
    differs: [['Code that exists', 'Metasploit, Exploit-DB, Nuclei and PoCs linked on each entry.'], ['Your projects', 'A KEV entry on a package you run becomes a finding at the top of your list.'], ['Told when it lands', 'On Enterprise, a new KEV entry on your packages alerts within the hour.']],
    facts: [['Due dates', 'Yes, from KEV', 'Yes'], ['Exploit code links', 'Yes', 'Not part of the catalog'], ['Matched to your lockfiles', 'Yes', 'No'], ['Alerts', 'Slack, Teams, webhook (Enterprise)', 'Email and RSS from CISA']],
    together: 'cvefeed reads the KEV catalog directly and links every entry back to it, so there is nothing to choose between. Use KEV as the authority, and cvefeed to work it.',
  }),
  page({
    id: 'dependabot',
    them: 'Dependabot',
    kind: 'GitHub’s built-in dependency alerts and update pull requests',
    hint: 'alerts versus exploit-ranked findings',
    h1: 'Dependabot finds the advisories. cvefeed finds the exploited ones.',
    lede: 'Dependabot is built into GitHub: it alerts on dependencies that match the GitHub Advisory Database and can open pull requests that update them. cvefeed works alongside it, ranking findings by KEV listing and exploit code, gating CI on exploit code, and reaching beyond GitHub.',
    good: [['Built in to GitHub', 'Nothing to install for repositories on GitHub.'], ['Update pull requests', 'Opens PRs that bump vulnerable dependencies.'], ['Useful filters', 'GitHub documents filters for EPSS, direct or transitive relationship, scope and severity.']],
    differs: [['KEV and exploit code first', 'GitHub’s documented Dependabot alert filters do not include CISA KEV or exploit code maturity. cvefeed ranks on both.'], ['A gate on exploit code', 'Fail CI only when exploit code exists, in GitHub or any other CI.'], ['Beyond GitHub', 'GitLab, Bitbucket, CircleCI, Jenkins, a pasted lockfile or a coding agent.']],
    facts: [['Ranks by CISA KEV', 'Yes', 'Not among documented alert filters'], ['Filters by EPSS', 'Shown on every record', 'Yes'], ['Opens update pull requests', 'No; gives the fix command', 'Yes'], ['Works outside GitHub', 'Yes', 'No']],
    together: 'Keep Dependabot opening update pull requests. Use cvefeed to decide which of its alerts to merge first, to gate builds on exploit code, and to cover code that does not live on GitHub.',
  }),
  page({
    id: 'osv-scanner',
    them: 'OSV-Scanner',
    kind: 'Google’s open-source scanner for the OSV database',
    hint: 'a scanner versus a ranked feed',
    h1: 'OSV-Scanner matches. cvefeed matches and ranks by exploitation.',
    lede: 'OSV-Scanner is Google’s open-source command-line scanner that checks lockfiles against the OSV.dev database. cvefeed matches against OSV.dev too, then adds KEV, exploit code, EPSS and SSVC, a workspace, alerts and an MCP server.',
    good: [['Open source and free', 'A CLI anyone can run, maintained by Google.'], ['Broad ecosystem coverage', 'Many lockfile formats and container images.'], ['Same data as cvefeed’s matching', 'OSV.dev is the database cvefeed uses to match packages too.']],
    differs: [['Exploit evidence on every finding', 'KEV, Metasploit, Exploit-DB, Nuclei, EPSS and SSVC.'], ['History and decisions', 'Saved scans, triage decisions and OpenVEX export.'], ['Told when things change', 'Hourly re-checks and alerts on Enterprise.']],
    together: 'If you already run OSV-Scanner in CI, cvefeed’s findings will match it, because both use OSV.dev. Add cvefeed for the exploit ranking, the workspace and alerts, or replace the step with cvefeed’s CLI to get both in one.',
  }),
  page({
    id: 'snyk',
    them: 'Snyk',
    kind: 'a broad commercial developer security platform',
    hint: 'a platform versus a focused feed',
    h1: 'Snyk covers a lot of ground. cvefeed does one thing in the open.',
    lede: 'Snyk is a commercial developer security platform covering open-source dependencies, your own code, containers and infrastructure as code, with its own vulnerability database and prioritisation. cvefeed is narrower: exploit-ranked vulnerability intelligence, matched to your dependencies, with a public ranking and an open-source client.',
    good: [['Breadth', 'Dependencies, code scanning, containers and IaC in one product.'], ['Its own research', 'A curated vulnerability database and prioritisation.'], ['Enterprise reach', 'Integrations and reporting for large organisations.']],
    differs: [['Free to browse', 'The feed, every CVE page and the read API need no account.'], ['A public ranking', 'The order is published, so you can check why something is first.'], ['Open-source client', 'The CLI and GitHub Action are MIT licensed and readable.']],
    together: 'If you need code scanning, containers and IaC under one contract, Snyk covers more. If dependencies are your main exposure and you want a clear, public answer to "what is exploited and do we run it", cvefeed is lighter to adopt, and its feed and MCP server are useful next to any scanner.',
  }),
  page({
    id: 'socket',
    them: 'Socket',
    kind: 'a supply-chain security tool focused on malicious packages',
    hint: 'malicious packages versus known exploited CVEs',
    h1: 'Socket watches for malicious packages. cvefeed watches for exploited ones.',
    lede: 'Socket is best known for detecting malicious and risky open-source packages, the supply-chain attacks that arrive before any CVE exists. cvefeed focuses on known vulnerabilities, ranked by evidence that attackers exploit them. They answer different questions.',
    good: [['Malicious package detection', 'Looks at what a package does, not just known advisories.'], ['Pull request checks', 'Flags risky dependency changes as they are proposed.'], ['Threat research', 'Publishes research on supply-chain attacks.']],
    differs: [['Known exploited CVEs', 'KEV, exploit code, EPSS and SSVC on every vulnerability.'], ['Deadlines and evidence', 'KEV due dates and sources on every record.'], ['A public feed', 'Every CVE ranked in the open, not only those in your code.']],
    together: 'Use both. Socket for the package that is malicious on the day it is published, cvefeed for the published vulnerability attackers are already using. Neither replaces the other.',
  }),
  page({
    id: 'vulncheck',
    them: 'VulnCheck',
    kind: 'commercial exploit and vulnerability intelligence',
    hint: 'deep intelligence versus developer delivery',
    h1: 'VulnCheck researches exploitation. cvefeed delivers it to where code is fixed.',
    lede: 'VulnCheck sells exploit and vulnerability intelligence, and publishes a free community KEV catalog that is wider than CISA’s. cvefeed can read VulnCheck’s KEV catalog as a source, and focuses on joining exploit evidence to your lockfiles, CI and coding agents.',
    good: [['Exploitation research', 'Tracks exploitation and exploit code in depth.'], ['A wider KEV', 'VulnCheck KEV lists exploited vulnerabilities beyond CISA’s catalog.'], ['A free community tier', 'Some data is available free with a token.']],
    differs: [['Matched to your code', 'Lockfiles checked at installed versions, with the fix.'], ['In the developer workflow', 'CI gate, GitHub App, Slack and Teams, MCP.'], ['Free to browse', 'No token or account needed to read the feed.']],
    together: 'cvefeed is built to read sources like VulnCheck KEV, not to replace them. Security operations teams that need deep exploitation research will want VulnCheck; developers who need the answer in their pipeline will want cvefeed, and can have both.',
  }),
];


export const compareSpecs = () =>
  COMPARISONS.map((c) => ({ ...c, path: `/compare/${c.id}`, nav: '/compare', crumb: [['Compare', '/compare'], [`vs ${c.name}`, `/compare/${c.id}`]] }));
