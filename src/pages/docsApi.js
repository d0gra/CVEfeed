/**
 * Docs, part three: the API reference. Examples are real response shapes,
 * trimmed; fields not listed may appear and should be ignored.
 */
import { callout, code, endpoint, facts, params, table, tabs } from './docs.js';

const curlJsPy = (origin, path, { method = 'GET', key = false, body = null } = {}) => {
  const url = `${origin}${path}`;
  const curl = [
    `curl${method === 'GET' ? '' : ` -X ${method}`} "${url}"`,
    ...(key ? ['  -H "Authorization: Bearer $CVEFEED_API_KEY"'] : []),
    ...(body ? ['  -H "Content-Type: application/json"', `  -d '${JSON.stringify(body)}'`] : []),
  ].join(' \\\n');
  const jsHeaders = [key ? "Authorization: `Bearer ${process.env.CVEFEED_API_KEY}`" : '', body ? "'Content-Type': 'application/json'" : ''].filter(Boolean);
  const js = `const res = await fetch('${url}'${method !== 'GET' || key || body ? `, {
${method !== 'GET' ? `  method: '${method}',\n` : ''}${jsHeaders.length ? `  headers: { ${jsHeaders.join(', ')} },\n` : ''}${body ? `  body: JSON.stringify(${JSON.stringify(body)}),\n` : ''}}` : ''});
const data = await res.json();`;
  const py = `import os, requests

res = requests.${method.toLowerCase()}(
    "${url}",${key ? '\n    headers={"Authorization": f"Bearer {os.environ[\'CVEFEED_API_KEY\']}"},' : ''}${body ? `\n    json=${JSON.stringify(body).replace(/true/g, 'True').replace(/false/g, 'False')},` : ''}
)
data = res.json()`;
  return tabs([
    { label: 'curl', lang: 'bash', code: curl },
    { label: 'JavaScript', lang: 'js', code: js },
    { label: 'Python', lang: 'python', code: py },
  ]);
};

export const apiOverview = ({ origin }) => ({
  slug: 'api',
  title: 'API overview',
  nav: 'Overview',
  description: 'The cvefeed REST API: base URL, authentication, errors, pagination, caching and rate limits.',
  lead: 'A JSON API over HTTPS. Reads are public and need no key; dependency checks need an API key. The same data and limits back the website and the MCP server.',
  sections: [
    {
      id: 'base-url',
      title: 'Base URL',
      html: code(`${origin}/api`, { lang: 'text', title: 'Base URL' }) +
        facts([['Version', 'Unversioned, additive'], ['Format', 'JSON, UTF-8'], ['Dates', 'ISO 8601, UTC'], ['IDs', 'Case-insensitive']]),
    },
    {
      id: 'authentication',
      title: 'Authentication',
      html: `${table(
        ['Badge', 'Means'],
        [
          ['<span class="dc-auth a-none">Public</span>', 'No credentials'],
          ['<span class="dc-auth a-key">API key</span>', '<code>Authorization: Bearer cvf_live_…</code> from <a href="/account/keys">Account → API keys</a>'],
          ['<span class="dc-auth a-session">Session</span>', 'The signed-in browser session. Used by the dashboard; API keys are not accepted'],
        ],
      )}
${code(`curl ${origin}/api/dependencies/check \\\n  -H "Authorization: Bearer $CVEFEED_API_KEY" ...`, { lang: 'bash' })}`,
    },
    {
      id: 'errors',
      title: 'Errors',
      html: `<p>Errors are JSON with a human-readable <code>error</code> and, where a program needs to branch, a stable <code>code</code>.</p>
${code(`{
  "error": "An API key is required. Create one at ${origin}/account/keys and send it as \\"Authorization: Bearer cvf_live_...\\".",
  "code": "key_required"
}`, { lang: 'json', title: '401 Unauthorized' })}
${table(
  ['Status', 'When', 'code'],
  [
    ['<code>400</code>', 'Malformed input; nothing could be checked', ''],
    ['<code>401</code>', 'Missing, unknown or revoked key or session', '<code>key_required</code>, <code>key_invalid</code>, <code>session_invalid</code>'],
    ['<code>404</code>', 'No such record, or someone else\'s', ''],
    ['<code>422</code>', 'Validation failed; see <code>details</code>', ''],
    ['<code>409</code>', 'Conflict, such as a key limit or duplicate key name', '<code>key_limit</code>'],
    ['<code>429</code>', 'Rate limit or budget spent, or too many bad credentials; see <code>Retry-After</code>', '<code>deps_budget_spent</code>, <code>too_many_bad_credentials</code>'],
    ['<code>502</code>', 'The advisory source could not be reached; nothing was checked', ''],
    ['<code>503</code>', 'A dependency the answer needs is down, or sign-in could not be checked', '<code>osv_unavailable</code>, <code>auth_unavailable</code>'],
  ],
)}`,
    },
    {
      id: 'pagination',
      title: 'Pagination',
      html: `<p>List endpoints take <code>page</code> (1-based) and <code>limit</code>, and return <code>meta.total</code>, <code>meta.page</code> and <code>meta.pages</code>. The largest page is 100 records.</p>`,
    },
    {
      id: 'freshness',
      title: 'Caching and freshness',
      html: `<p>Feed responses carry <code>meta.generatedAt</code>, <code>meta.ageSeconds</code> and <code>meta.stale</code>. Data is served from cache and revalidated in the background, so a response is fast even while a refresh runs.</p>`,
    },
    {
      id: 'limits',
      title: 'Rate limits',
      html: `<p>120 requests a minute per IP for <code>/api/*</code>, reported in <code>RateLimit-Limit</code> and <code>RateLimit-Remaining</code>. Dependency checks also spend your account's hourly budget. See <a href="/docs/keys-and-limits">API keys and limits</a>.</p>
${callout('tip', 'Be a good citizen', '<p>Cache what you read: records change a few times a day at most. For bulk use, page through with <code>limit=100</code> rather than fetching records one by one.</p>')}`,
    },
  ],
});

export const apiFeed = ({ origin }) => ({
  slug: 'api/feed',
  title: 'Feed and search',
  method: 'GET',
  description: 'GET /api/feed: list, filter, search and sort vulnerability records. Also /api/stats and /api/suggest.',
  lead: 'Query the same feed the website shows: filter by exploitation, severity, package, date and more; search by identifier or name; sort for triage.',
  sections: [
    {
      id: 'list',
      title: 'List records',
      html: `${endpoint('GET', '/api/feed')}
<p>Returns a page of records, the summary statistics for the whole filtered set, and source health.</p>
${params([
  ['q', 'string', '', 'An identifier (CVE, GHSA, EUVD), vendor, product or package. Exact names first, then description words.'],
  ['match', 'string', '', '<code>words</code> skips exact matching and searches descriptions directly.'],
  ['exploited', 'boolean', '', '<code>1</code>: only records exploited in the wild (CISA KEV, VulnCheck KEV).'],
  ['exploit', 'list', '', 'Any of <code>observed</code>, <code>metasploit</code>, <code>exploitdb</code>, <code>poc</code>, <code>nuclei</code>, or <code>any</code>.'],
  ['maturity', 'string', '', 'At least this maturity: <code>observed</code>, <code>weaponized</code>, <code>public-exploit</code>, <code>proof-of-concept</code>.'],
  ['severity', 'list', '', '<code>critical</code>, <code>high</code>, <code>medium</code>, <code>low</code>, <code>none</code>.'],
  ['minScore', 'number', '', 'Minimum CVSS base score.'],
  ['minEpss', 'number', '', 'Minimum EPSS, as a percentage (0–100). Scores come from FIRST\'s daily file.'],
  ['minEpssPercentile', 'number', '', 'Minimum EPSS percentile (0–100); <code>95</code> is the top 5%.'],
  ['ssvcExploitation', 'list', '', 'CISA SSVC Exploitation (Vulnrichment): <code>none</code>, <code>poc</code>, <code>active</code>.'],
  ['ssvcAutomatable', 'list', '', 'CISA SSVC Automatable: <code>yes</code>, <code>no</code>.'],
  ['ecosystem', 'list', '', 'Registries: <code>npm</code>, <code>PyPI</code>, <code>Go</code>, <code>crates.io</code>, <code>Maven</code>, <code>NuGet</code>, <code>RubyGems</code>, <code>Packagist</code>…'],
  ['stack', 'list', '', '<code>any</code>, or AI stack categories such as <code>agents</code>, <code>mcp</code>, <code>inference</code>. See <a href="/docs/api/reference-data#stack">/api/stack</a>.'],
  ['source', 'list', '', '<code>nvd</code>, <code>euvd</code>, <code>github</code>, <code>kev</code>, <code>cisa</code>.'],
  ['kind', 'list', '', '<code>cve</code> or <code>advisory</code>.'],
  ['days', 'integer', '', 'Published within this many days.'],
  ['publishedAfter, publishedBefore', 'date', '', 'ISO date bounds on publication.'],
  ['kevAddedAfter, kevAddedBefore', 'date', '', 'When CISA added the record to KEV.'],
  ['modifiedAfter', 'date', '', 'Changed since this date. Use it to sync.'],
  ['scope', 'string', 'window', '<code>window</code>: the records the live feed carries. <code>all</code>: every stored record, including ones fetched on demand.'],
  ['sort', 'string', 'priority', 'See <a href="#sort">sorting</a>.'],
  ['page', 'integer', '1', 'Page number.'],
  ['limit', 'integer', '50', 'Records per page, at most 100.'],
], { title: 'Query parameters' })}
<p>Lists are comma-separated: <code>severity=critical,high</code>.</p>
${curlJsPy(origin, '/api/feed?exploited=1&severity=critical,high&limit=20')}
${code(`{
  "meta": {
    "generatedAt": "2026-12-18T16:27:35.935Z",
    "ageSeconds": 240,
    "stale": false,
    "sort": "priority",
    "total": 137,
    "totalUnfiltered": 5300,
    "page": 1,
    "limit": 20,
    "pages": 7
  },
  "stats": {
    "total": 137,
    "exploited": 137,
    "last24h": 6,
    "bySeverity": { "critical": 41, "high": 70, "medium": 22, "low": 2, "none": 2 },
    "byExploit": { "observed": 137, "weaponized": 9, "publicExploit": 14, "publicPoc": 59, "scannable": 31 }
  },
  "sources": [ { "id": "nvd", "name": "NVD", "ok": true, "count": 4866, "fetchedAt": "2026-12-18T16:27:35.706Z" } ],
  "items": [
    {
      "id": "CVE-2026-133146",
      "cveId": "CVE-2026-133146",
      "euvdId": "EUVD-2026-160005",
      "kind": "cve",
      "title": "An improper validation vulnerability exists in default, unhardened self-hosted deployments of PingAM…",
      "vendor": "Ping Identity",
      "product": "PingAM",
      "score": 9.5,
      "scoreVersion": "4.0",
      "severity": "critical",
      "epss": 0,
      "published": "2026-12-17T10:48:20.400Z",
      "modified": "2026-12-18T09:17:37.197Z",
      "exploited": true,
      "kev": { "dateAdded": "2026-12-17T00:00:00.000Z", "dueDate": "2026-12-20T00:00:00.000Z", "ransomware": false },
      "exploitation": { "maturity": "observed", "maturityRank": 0, "observed": true, "evidence": ["CISA KEV"] },
      "sourceIds": ["nvd", "kev", "euvd"],
      "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-133146"
    }
  ]
}`, { lang: 'json', title: 'Response 200' })}`,
    },
    {
      id: 'sort',
      title: 'Sorting',
      level: 3,
      html: table(
        ['sort', 'Order'],
        [
          ['<code>priority</code>', 'Exploited first, newest on CISA KEV first, then CVSS, then date'],
          ['<code>kevAdded</code>', 'Newest CISA KEV additions first'],
          ['<code>newest</code>', 'Publication date'],
          ['<code>updated</code>', 'Last modification'],
          ['<code>score</code>', 'CVSS base score'],
          ['<code>epss</code>', 'EPSS'],
          ['<code>severity</code>', 'Severity band, then score'],
          ['<code>exploitability</code>', 'Exploit maturity, then EPSS'],
        ],
        { compact: true },
      ),
    },
    {
      id: 'stats',
      title: 'Statistics',
      html: `${endpoint('GET', '/api/stats')}
<p>The summary statistics, metadata and source health without any records: what the dashboard tiles show.</p>
${code(`curl ${origin}/api/stats`, { lang: 'bash' })}`,
    },
    {
      id: 'suggest',
      title: 'Typeahead',
      html: `${endpoint('GET', '/api/suggest')}
${params([
  ['q', 'string', true, 'What has been typed so far.'],
  ['limit', 'integer', '8', 'At most 20.'],
], { title: 'Query parameters' })}
<p>Suggestions for a search box: vendors, products, packages and identifiers. Never errors; nothing matching is an empty list. Cacheable for a minute.</p>
${code(`{
  "q": "log4j",
  "suggestions": [
    { "value": "log4j-core", "label": "log4j-core", "kind": "package", "ecosystem": "Maven", "count": 12 },
    { "value": "Apache", "label": "Apache", "kind": "vendor", "count": 960 }
  ]
}`, { lang: 'json', title: 'Response 200' })}`,
    },
  ],
});

export const apiRecords = ({ origin }) => ({
  slug: 'api/records',
  title: 'Records and PoCs',
  method: 'GET',
  description: 'GET /api/cve/:id for one vulnerability in full, and the community proof-of-concept endpoints.',
  lead: 'Fetch one vulnerability in full by any of its identifiers, with its exploit links and the community proof-of-concept code published for it.',
  sections: [
    {
      id: 'get-record',
      title: 'Get a record',
      html: `${endpoint('GET', '/api/cve/:id')}
${params([['id', 'string', true, 'A CVE, GHSA or EUVD identifier, in any case.']], { title: 'Path parameters' })}
<p>A CVE the feed has not seen yet is fetched live from the registers, so the first request for an old CVE can take a few seconds.</p>
${curlJsPy(origin, '/api/cve/CVE-2021-44228')}
${code(`{
  "meta": { "generatedAt": "2026-12-18T16:27:35.935Z", "ageSeconds": 240 },
  "item": {
    "id": "CVE-2021-44228",
    "title": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP…",
    "score": 10,
    "severity": "critical",
    "exploited": true,
    "exploitation": {
      "maturity": "observed",
      "observed": true,
      "weaponized": true,
      "publicExploit": true,
      "publicPoc": true,
      "scannable": true,
      "evidence": ["CISA KEV", "Metasploit", "Exploit-DB", "Public PoC", "Nuclei template"]
    },
    "packages": [ { "name": "org.apache.logging.log4j:log4j-core", "ecosystem": "Maven" } ],
    "cwes": ["CWE-502", "CWE-400", "CWE-20"]
  },
  "pocRepos": [ { "url": "https://github.com/…", "label": "owner/log4shell-poc", "stars": 3400 } ]
}`, { lang: 'json', title: 'Response 200 (trimmed)' })}
${code(`{ "error": "Not found in the current feed window." }`, { lang: 'json', title: 'Response 404' })}`,
    },
    {
      id: 'list-pocs',
      title: 'List community PoCs',
      html: `${endpoint('GET', '/api/cve/:id/pocs')}
<p>Approved community proof-of-concept submissions for a CVE.</p>
${code(`{
  "cveId": "CVE-2024-3094",
  "count": 1,
  "pocs": [
    {
      "id": "…",
      "title": "Detection script for the xz backdoor",
      "code": "…",
      "writeup": "…",
      "affected": "xz 5.6.0–5.6.1",
      "author": "…",
      "license": "MIT",
      "references": ["https://…"],
      "submittedAt": "2026-03-30T12:00:00.000Z"
    }
  ]
}`, { lang: 'json', title: 'Response 200' })}`,
    },
    {
      id: 'submit-poc',
      title: 'Submit a PoC',
      html: `${endpoint('POST', '/api/cve/:id/pocs')}
<p>Submissions are anonymous, text only, CAPTCHA-checked, rate-limited and held for review: nothing is public until a moderator approves it. Use the form on any CVE page; see <a href="/earn">Get paid for research</a>.</p>
${table(
  ['Status', 'Means'],
  [
    ['<code>201</code>', 'Received; <code>status</code> says whether it is pending or published'],
    ['<code>400</code>', 'CAPTCHA failed'],
    ['<code>409</code>', 'Duplicate'],
    ['<code>422</code>', 'Validation failed; see <code>details</code>'],
    ['<code>429</code>', 'Hourly submission limit reached'],
  ],
  { compact: true },
)}`,
    },
  ],
});

export const apiDependencies = ({ origin }) => ({
  slug: 'api/dependencies',
  title: 'Dependency check',
  method: 'POST',
  description: 'POST /api/dependencies/check: check a lockfile or a package list at exact versions.',
  lead: 'Send a lockfile or a list of packages; get back every vulnerable package at its exact version, the ones with exploit code first, and the version to move to. The run is saved to your dashboard.',
  sections: [
    {
      id: 'check',
      title: 'Run a check',
      html: `${endpoint('POST', '/api/dependencies/check', { auth: 'key' })}
${params([
  ['manifest', 'string', '', 'The text of a lockfile or manifest. Up to 4 MB. One of <code>manifest</code> or <code>packages</code> is required.'],
  ['manifestType', 'string', 'detected', '<code>package-lock.json</code>, <code>yarn.lock</code>, <code>pnpm-lock.yaml</code>, <code>requirements.txt</code>, <code>poetry.lock</code>, <code>Pipfile.lock</code>, <code>go.mod</code>, <code>Cargo.lock</code>, <code>Gemfile.lock</code>, <code>composer.lock</code>, <code>package.json</code>, <code>npm-shrinkwrap.json</code>.'],
  ['packages', 'array', '', 'Packages as purls (<code>pkg:npm/lodash@4.17.15</code>), <code>"npm:lodash@4.17.15"</code>, or <code>{ name, ecosystem, version }</code>. Combined with <code>manifest</code> when both are sent.'],
  ['label', 'string', '', 'Project name in the dashboard, such as <code>acme/web/package-lock.json</code>. At most 120 characters.'],
  ['ci', 'object', '', '<code>{ provider, repo, ref, commit, runUrl }</code>, shown beside the run. <code>provider</code> is one of <code>github</code>, <code>gitlab</code>, <code>bitbucket</code>, <code>azure</code>, <code>circleci</code>, <code>jenkins</code>, <code>buildkite</code>, <code>git</code>.'],
  ['onlyExploitable', 'boolean', 'false', 'Report only vulnerabilities with exploitation observed or public exploit code.'],
  ['includeClean', 'boolean', 'false', 'Also list the packages nothing is known against.'],
], { title: 'Body (JSON)' })}
${curlJsPy(origin, '/api/dependencies/check', { method: 'POST', key: true, body: { packages: ['npm:lodash@4.17.15', 'pkg:npm/react@18.2.0'], label: 'acme/web' } })}
${code(`{
  "checked": 2,
  "ecosystems": ["npm"],
  "vulnerablePackages": 1,
  "advisories": 1,
  "withKnownExploit": 1,
  "cleanPackages": 1,
  "patchFirst": [
    {
      "package": "lodash@4.17.15",
      "upgradeTo": "4.17.21",
      "because": "CVE-2021-23337 — exploit signals: Public PoC."
    }
  ],
  "upgrades": [
    { "package": "lodash@4.17.15", "ecosystem": "npm", "upgradeTo": "4.17.21", "route": "direct", "command": "npm install lodash@4.17.21", "fixes": 1, "worstExploit": "proof-of-concept", "ids": ["CVE-2021-23337"] }
  ],
  "actions": [
    { "kind": "upgrade", "ecosystem": "npm", "package": "lodash@4.17.15", "to": "4.17.21", "route": "direct", "command": "npm install lodash@4.17.21", "closes": ["CVE-2021-23337"] }
  ],
  "packages": [
    {
      "package": "lodash",
      "ecosystem": "npm",
      "version": "4.17.15",
      "route": "direct",
      "tool": "npm",
      "fix": { "command": "npm install lodash@4.17.21" },
      "upgradeTo": "4.17.21",
      "vulnerabilities": [
        {
          "id": "CVE-2021-23337",
          "osvId": "GHSA-35jh-r3h4-6jhm",
          "summary": "Command injection in lodash",
          "severity": "high",
          "cvss": 7.2,
          "fixedBy": "4.17.21",
          "fixedIn": ["4.17.21"],
          "knownExploited": false,
          "exploitation": { "maturity": "proof-of-concept", "evidence": ["Public PoC"] },
          "inThisFeed": true,
          "advisory": "https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm"
        }
      ]
    }
  ],
  "osv": { "ok": true, "coordinatesFromCache": 1, "coordinatesQueriedUpstream": 1 },
  "caveats": ["An empty result means no advisory is known for that exact version, not that the package is safe."],
  "scanId": "bfc2a59e-370d-4722-a2f0-be3f8e371496"
}`, { lang: 'json', title: 'Response 200 (example)' })}`,
    },
    {
      id: 'fix-routes',
      title: 'What to change',
      level: 3,
      html: `<p>When a lockfile was sent, each vulnerable package gets a <code>route</code>: what the project has to change to fix it. Transitive packages carry <code>parents</code> (with the range each asks for), <code>roots</code> (the direct dependencies they hang from), <code>chain</code> and, when only dev dependencies need them, <code>dev: true</code>.</p>
${table(['route', 'Meaning', 'The fix'], [
  ['<code>direct</code>', 'The project lists it.', 'Upgrade it.'],
  ['<code>refresh</code>', 'Every parent\u2019s range already allows the fixed version; the lockfile is stale.', 'Update it in place, e.g. <code>npm update qs</code>. No manifest edit.'],
  ['<code>parent</code>', 'A parent\u2019s range excludes the fix (<code>blockedBy</code>).', 'Upgrade the dependency that pulls it in, or add the override.'],
  ['<code>go</code>', 'Go\u2019s minimal version selection.', '<code>go get</code> the module at the fixed version.'],
  ['<code>nofix</code>', 'No advisory names a fixed version.', 'Decide, or remove the package.'],
  ['<code>unknown</code>', 'The relation or the ranges could not be read.', 'Try a refresh, then an upgrade.'],
])}
<p>pnpm-lock.yaml and Cargo.lock record no ranges between packages; there the ecosystem\u2019s default caret range is assumed and <code>routeInferred: true</code> says so.</p>
<p><code>actions</code> is the same answer as one list of changes, the one closing most risk first: <code>update</code> batches every refresh for a tool into one command, <code>upgrade</code> moves one package, and <code>upgrade-parent</code> groups the packages a parent pins under the dependency to upgrade, with an <code>override</code> snippet and the file it goes in. Changes only dev dependencies need come after runtime ones unless an exploit is known.</p>
${code(`"actions": [
  { "kind": "update", "ecosystem": "npm", "tool": "npm",
    "packages": [{ "package": "qs@6.10.0", "to": "6.10.3" }, { "package": "cookie@0.4.0", "to": "0.7.0" }],
    "command": "npm update qs cookie", "closes": ["CVE-2022-24999", "CVE-2024-47764"] },
  { "kind": "upgrade-parent", "ecosystem": "npm", "tool": "npm", "package": "express@4.17.1",
    "for": [{ "package": "path-to-regexp@0.1.7", "to": "0.1.12",
              "blockedBy": [{ "name": "express", "version": "4.17.1", "range": "0.1.7" }] }],
    "command": null,
    "override": { "file": "package.json", "text": "\\"overrides\\": { \\"path-to-regexp\\": \\"^0.1.12\\" }" },
    "closes": ["CVE-2024-45296"] }
]`, { lang: 'json', title: 'actions (example)' })}`,
    },
    {
      id: 'manifest-summary',
      title: 'The manifest summary',
      level: 3,
      html: `<p>When a <code>manifest</code> was sent, the answer says how it was read. A format that states ranges is flagged:</p>
${code(`"manifest": {
  "format": "package.json",
  "ecosystem": "npm",
  "packagesFound": 1,
  "exactVersions": false,
  "note": "This format states version ranges, not installed versions. Each was coerced to the lowest version the range admits…"
}`, { lang: 'json' })}`,
    },
    {
      id: 'partial',
      title: 'Partial answers',
      level: 3,
      html: `<p>A check never reports a package clean because it could not be looked up:</p>
<ul class="dc-list">
<li><code>rejected</code> lists inputs that could not be read, with the reason for each.</li>
<li><code>unknownPackages</code> counts packages that could not be checked.</li>
<li><code>osv.ok: false</code> with <code>osv.error</code>, or <code>osv.note</code> with <code>osv.advisoriesNotDetailed</code>, says what was skipped and why.</li>
<li>If nothing could be checked at all, the status is <code>502</code>.</li>
</ul>
${code(`{
  "error": "None of the packages could be checked; see rejected for why.",
  "rejected": [ { "input": "lodash", "reason": "Expected ecosystem:name@version, e.g. npm:lodash@4.17.15, or a purl." } ],
  "manifestTypes": ["package.json", "package-lock.json", "…"]
}`, { lang: 'json', title: 'Response 400' })}`,
    },
  ],
});

export const apiReferenceData = ({ origin }) => ({
  slug: 'api/reference-data',
  title: 'Reference data',
  method: 'GET',
  description: 'The AI stack categories, exploit signal definitions and source health endpoints.',
  lead: 'Small endpoints that describe the taxonomy and the health of each source, so clients render filters from one place and read empty results correctly.',
  sections: [
    {
      id: 'stack',
      title: 'AI stack categories',
      html: `${endpoint('GET', '/api/stack')}
${code(`{
  "categories": [
    { "id": "inference", "name": "Inference & serving", "blurb": "Model servers, runtimes and LLM gateways" },
    { "id": "agents", "name": "Agent frameworks", "blurb": "Orchestration, tool-calling and workflow builders" },
    { "id": "mcp", "name": "MCP & tool servers", "blurb": "Model Context Protocol SDKs, servers and transports" },
    { "id": "retrieval", "name": "Vector & retrieval", "blurb": "Vector databases and retrieval pipelines" },
    { "id": "mlops", "name": "Training & MLOps", "blurb": "Experiment tracking, pipelines and compute clusters" },
    { "id": "runtime", "name": "Runtimes & formats", "blurb": "Tensor libraries, model formats and loaders" },
    { "id": "apps", "name": "Apps & interfaces", "blurb": "Chat UIs, notebooks and app frameworks" }
  ]
}`, { lang: 'json', title: 'Response 200 (trimmed)' })}`,
    },
    {
      id: 'exploit-sources',
      title: 'Exploit signals',
      html: `${endpoint('GET', '/api/exploit-sources')}
<p>What each exploit signal means, and whether its source answered on the last build of the exploit index.</p>
${code(`{
  "signals": [
    { "id": "metasploit", "name": "Metasploit", "signal": "weaponized", "about": "A Metasploit module exists, so exploitation is point-and-click" },
    { "id": "exploitdb", "name": "Exploit-DB", "signal": "publicExploit", "about": "An exploit is archived and downloadable" }
  ],
  "health": [ { "source": "metasploit", "ok": true } ],
  "builtAt": "2026-12-18T12:00:00.000Z",
  "ageSeconds": 15420
}`, { lang: 'json', title: 'Response 200 (trimmed)' })}`,
    },
    {
      id: 'sources',
      title: 'Sources',
      html: `${endpoint('GET', '/api/sources')}
<p>The registers the feed is built from, and which are configured.</p>
${code(`curl ${origin}/api/sources`, { lang: 'bash' })}`,
    },
  ],
});

export const apiAccount = ({ origin }) => ({
  slug: 'api/account',
  title: 'Account API',
  method: 'GET',
  description: 'The endpoints behind the dashboard: scans, findings, the inventory and the personal feed.',
  lead: 'The dashboard is built on these endpoints. They act on the signed-in account and take its browser session; API keys are not accepted here, so a leaked CI key cannot read or delete your history.',
  sections: [
    {
      id: 'auth',
      title: 'Authentication',
      html: callout('lock', 'Session only', `<p>Send the session token of a signed-in browser as <code>Authorization: Bearer …</code>. These paths live under <code>${origin}/account/api</code>. They are stable, but designed for the dashboard first.</p>`),
    },
    {
      id: 'me',
      title: 'You',
      html: `${endpoint('GET', '/account/api/me', { auth: 'session' })}
<p>Tier, each hourly budget with what is left, and your keys.</p>
${endpoint('POST', '/account/api/keys', { auth: 'session' })}
${params([['label', 'string', true, 'A name for the key, unique among your active keys.']], { title: 'Body' })}
<p>Returns the new key once, in <code>key</code>. Fails with <code>409</code> when you already have 3 active keys or one with that name.</p>
${endpoint('PATCH', '/account/api/keys/:id', { auth: 'session' })}
<p>Revoke or restore one of your keys.</p>`,
    },
    {
      id: 'scans',
      title: 'Scans',
      html: `${endpoint('GET', '/account/api/scans', { auth: 'session' })}
<p>Your checks, newest first, as summaries. Page back with <code>?before=&lt;created_at&gt;</code>.</p>
${endpoint('GET', '/account/api/scans/findings', { auth: 'session' })}
<p>Every finding across your history, each advisory once: what is open, what was fixed and when.</p>
<p>Each scan lists what it saw as <code>[finding, version, relation]</code>. <code>relation</code> points into <code>rels</code>: how that project gets the package and <a href="/docs/api/dependencies#fix-routes">what to change there</a>, since one finding can need a different fix in each project. It is absent on scans from before routes were recorded.</p>
${endpoint('GET', '/account/api/scans/:id', { auth: 'session' })}
<p>One scan in full. Another account's scan is <code>404</code>.</p>
${endpoint('DELETE', '/account/api/scans/:id', { auth: 'session' })}
${endpoint('POST', '/account/api/scans/delete', { auth: 'session' })}
<p>Delete up to 100 scans: <code>{ "ids": [...] }</code>.</p>
${endpoint('DELETE', '/account/api/scans', { auth: 'session' })}
<p>Delete every scan. No confirmation is asked here; the dashboard asks.</p>`,
    },
    {
      id: 'inventory',
      title: 'Inventory',
      html: `${endpoint('GET', '/account/api/inventory', { auth: 'session' })}
<p>Every package in use across the newest list of each project, with versions, projects, how each project gets it, and what was found.</p>
${endpoint('PUT', '/account/api/inventory/settings', { auth: 'session' })}
${params([['keepInventory', 'boolean', true, '<code>true</code> to keep package lists from now on; <code>false</code> to stop and delete every list kept.']], { title: 'Body' })}
${code(`{ "keepInventory": false, "forgotten": 4 }`, { lang: 'json', title: 'Response 200, turning it off' })}`,
    },
    {
      id: 'feed-mine',
      title: 'My dependencies feed',
      html: `${endpoint('GET', '/account/api/feed/mine', { auth: 'session' })}
<p>The feed narrowed to advisories that affect your packages. Takes the <a href="/docs/api/feed#list">feed's filters</a> plus:</p>
${params([
  ['project', 'string', '', 'Only advisories landing in this project.'],
  ['rel', 'string', '', '<code>direct</code> or <code>transitive</code>.'],
], { title: 'Extra query parameters' })}
${code(`{
  "keepInventory": true,
  "projects": [ { "name": "acme/web/package-lock.json", "scanId": "…", "at": "2026-12-18T16:20:00Z", "count": 612 } ],
  "meta": { "mine": true, "total": 3, "page": 1, "pages": 1, "asOf": "2026-12-18T16:27:51Z", "checked": 640 },
  "items": [
    {
      "id": "CVE-2022-24999",
      "title": "qs vulnerable to prototype pollution",
      "severity": "high",
      "exploitation": { "maturity": "proof-of-concept", "publicPoc": true },
      "affects": [
        { "project": "acme/admin/package-lock.json", "scanId": "…", "package": "qs", "version": "6.10.0", "rel": "direct", "fixedBy": "6.10.3" },
        { "project": "acme/web/package-lock.json", "scanId": "…", "package": "qs", "version": "6.10.0", "rel": "transitive", "via": ["express", "body-parser"], "fixedBy": "6.10.3" }
      ]
    }
  ]
}`, { lang: 'json', title: 'Response 200 (trimmed)' })}
<p>With the inventory off, the answer is <code>{ "keepInventory": false }</code>. When OSV.dev is down, the last full match is returned with <code>meta.stale: true</code>; with nothing matched before, <code>503 osv_unavailable</code>.</p>`,
    },
  ],
});

export const apiMcpTools = ({ mcp }) => ({
  slug: 'api/mcp-tools',
  title: 'MCP tools reference',
  nav: 'MCP tools',
  description: 'Inputs and behaviour of every cvefeed MCP tool.',
  lead: `The MCP server at <code>${mcp}</code> exposes these tools over streamable HTTP. Your client lists their full JSON schemas; this page summarises them.`,
  sections: [
    {
      id: 'search_cves',
      title: 'search_cves',
      html: params([
        ['q', 'string', '', 'Identifier, vendor, product, package or words.'],
        ['match', 'string', '', '<code>words</code> to search descriptions directly.'],
        ['exploit', 'string[]', '', 'Exploit signals: observed, metasploit, exploitdb, poc, nuclei, any.'],
        ['severity', 'string[]', '', 'Severity bands.'],
        ['minCvss', 'number', '', 'Minimum CVSS.'],
        ['minEpss', 'number', '', 'Minimum EPSS percentage.'],
        ['exploited', 'boolean', '', 'Only exploited in the wild.'],
        ['maturity', 'string', '', 'At least this exploit maturity.'],
        ['stack', 'string[]', '', 'AI stack categories, or any.'],
        ['ecosystem', 'string', '', 'One registry; pass it with a package name.'],
        ['days, publishedAfter, publishedBefore, kevAddedAfter', 'int / date', '', 'Recency.'],
        ['sort, limit, page', '', '', 'As the REST API.'],
        ['detail', 'boolean', 'false', 'Include descriptions, vectors, CWEs and links. Costs more tokens.'],
      ], { title: 'Input' }),
    },
    { id: 'get_cve', title: 'get_cve', html: params([['id', 'string', true, 'CVE, GHSA or EUVD ID.']], { title: 'Input' }) + '<p>One record in full, with community PoCs. Unseen CVEs are fetched live.</p>' },
    { id: 'get_exploits', title: 'get_exploits', html: params([['id', 'string', true, 'A CVE ID.']], { title: 'Input' }) + '<p>Maturity, evidence and links to the Metasploit module, Exploit-DB entry, Nuclei template and PoC repositories.</p>' },
    {
      id: 'check_dependencies',
      title: 'check_dependencies',
      html: params([
        ['manifest', 'string', '', 'Lockfile text.'],
        ['manifestType', 'string', '', 'Format; detected when omitted.'],
        ['packages', 'array', '', 'Purls, ecosystem:name@version strings, or { name, ecosystem, version }.'],
        ['onlyExploitable', 'boolean', 'false', 'Only what has exploit evidence.'],
        ['includeClean', 'boolean', 'false', 'Also list clean packages.'],
      ], { title: 'Input' }) + '<p>The same answer as <a href="/docs/api/dependencies">POST /api/dependencies/check</a>, on the same budget.</p>',
    },
    {
      id: 'list_exploited',
      title: 'list_exploited',
      html: params([
        ['days, addedAfter', 'int / date', '', 'Only entries CISA added in this window.'],
        ['stack', 'string[]', '', 'Narrow to the AI stack.'],
        ['ecosystem', 'string', '', 'Only entries affecting this registry.'],
        ['sort', 'string', 'kevAdded', '<code>kevAdded</code> or <code>priority</code>.'],
      ], { title: 'Input' }),
    },
    { id: 'feed_status', title: 'feed_status', html: '<p>No input. What is stored, when it was refreshed, and which sources answered.</p>' },
    { id: 'research_vulnerability', title: 'research_vulnerability', html: '<p>Takes a nickname or a description (for example "Log4Shell") and returns web pages that name the CVE IDs. Follow it with <code>get_cve</code> to get verified records.</p>' },
    { id: 'account', title: 'account', html: '<p>No input. Who you are signed in as, your tier, and what is left of each hourly budget.</p>' },
  ],
});

export default { apiOverview, apiFeed, apiRecords, apiDependencies, apiReferenceData, apiAccount, apiMcpTools };
