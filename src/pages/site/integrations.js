/**
 * One page per integration at /integrations/<id>, and one per language
 * ecosystem. Snippets match the docs (docsGuides.js); when the client
 * changes, change both.
 */
import { CLIENT_REPO } from '../workspace.js';

const ciPage = ({ id, name, file, code, note }) => ({
  id,
  name,
  group: 'CI',
  hint: `A job in ${file}`,
  plan: 'Free',
  title: `cvefeed in ${name}: fail builds on exploit code`,
  description: `Add a cvefeed dependency check to ${name} with the open-source CLI. Fails the build only when a package has known exploit code, and saves each run as a scan.`,
  h1: `Check dependencies in ${name}.`,
  lead: 'Fail on exploit code, report the rest.',
  lede: `The open-source cvefeed CLI runs in ${name} with Node 18.17 or later and nothing else. It finds every lockfile in the checkout, checks it, saves the run as a scan with the repository, branch and commit, and sets the exit code.`,
  blocks: [
    { type: 'code', title: 'Add the job.', label: file, code, caption: note ?? 'Store the API key as a masked or secret variable named CVEFEED_API_KEY.' },
    { type: 'steps', title: 'Set it up.', items: [
      ['Create an account', 'Free, with Google or GitHub.'],
      ['Make an API key', 'Under API keys in your account; it is shown once.'],
      ['Add the secret', 'Save it as CVEFEED_API_KEY in your CI settings.'],
      ['Add the job', 'Commit the snippet above. The next run appears in your workspace.'],
    ] },
    { type: 'table', title: 'Exit codes.', headers: ['Code', 'Means'], mono: [0], rows: [['0', 'Nothing at the --fail-on level'], ['1', 'Findings at the --fail-on level'], ['2', 'Could not check. Never a silent pass.']] },
    { type: 'related', title: 'Related', items: [['/platform/ci-gate', 'CI gate', 'How the gate decides'], ['/docs/ci', 'CI guide', 'Every option'], ['/integrations/github-app', 'GitHub App', 'If your code is on GitHub']] },
    { type: 'band', title: 'Add the gate today.', text: 'Free account, one key, one job.', secondary: ['/docs/ci', 'CI guide'], sales: false },
  ],
});

const agentPage = ({ id, name, how, steps, code }) => ({
  id,
  name,
  group: 'AI agents',
  hint: how,
  plan: 'Free',
  title: `cvefeed for ${name}: vulnerability data over MCP`,
  description: `Connect ${name} to cvefeed over MCP so it checks dependencies, exploits and KEV status from live data. ${how}.`,
  h1: `Give ${name} live vulnerability data.`,
  lead: how,
  lede: `${name} can use cvefeed as an MCP server: check a lockfile, look up a CVE, ask what is exploited now, or find the CVE IDs behind a vulnerability’s nickname, all answered from the feed instead of the model’s memory.`,
  blocks: [
    ...(code ? [{ type: 'code', title: 'Connect.', label: name, code, caption: 'The client opens a sign-in the first time it connects.' }] : []),
    { type: 'steps', title: 'Set it up.', items: steps },
    { type: 'cards', title: 'Try asking.', items: [
      { title: '"Which of my dependencies have a working exploit?"', text: 'The agent reads your lockfile and calls check_dependencies.' },
      { title: '"Is the version you are about to add vulnerable?"', text: 'A check before the install, not after.' },
      { title: '"What was added to KEV this week?"', text: 'list_exploited, newest first.' },
    ] },
    { type: 'related', title: 'Related', items: [['/platform/mcp-server', 'MCP server', 'Every tool'], ['/mcp', 'Install page', 'One-click installs'], ['/solutions/secure-ai-coding', 'Secure AI coding', 'The use case']] },
    { type: 'band', title: `Connect ${name}.`, text: 'Free, with 60 MCP calls an hour to start.', secondary: ['/mcp', 'Install page'], sales: false },
  ],
});

export const INTEGRATION_PAGES = [
  {
    id: 'github-app',
    name: 'GitHub App',
    group: 'Source control',
    hint: 'Repositories covered, nothing to commit',
    plan: 'Free',
    title: 'cvefeed GitHub App integration',
    description: 'Install the cvefeed GitHub App and choose repositories: every lockfile becomes a project, rescanned on push, with no API key or workflow.',
    h1: 'GitHub, covered with one install.',
    lede: 'Choose repositories once. Each lockfile becomes a project, rescanned when a push changes it on the default branch. No key to store, no workflow to commit, and nothing written back to your repositories.',
    secondary: ['/scans/github', 'Connect GitHub'],
    blocks: [
      { type: 'steps', title: 'Set it up.', items: [['Open GitHub in your workspace', 'Dashboard, then GitHub.'], ['Install the app', 'On your account or an organisation.'], ['Choose repositories', 'All, or a selection you can change later.'], ['See findings', 'Each repository row shows what was found.']] },
      { type: 'related', title: 'Related', items: [['/platform/github-app', 'The GitHub App', 'Feature page'], ['/integrations/github-actions', 'GitHub Actions', 'If you want a build gate too'], ['/trust', 'Trust center', 'What the app can see']] },
      { type: 'band', title: 'Connect your repositories.', text: 'Free to start.', secondary: ['/scans/github', 'Connect GitHub'], sales: false },
    ],
  },
  {
    id: 'github-actions',
    name: 'GitHub Actions',
    group: 'CI',
    hint: 'One step in a workflow',
    plan: 'Free',
    title: 'cvefeed GitHub Action: fail builds on exploit code',
    description: 'The open-source cvefeed GitHub Action checks every lockfile in a repository and fails the job only when a package has known exploit code. Findings go to the job summary.',
    h1: 'A GitHub Action that fails on exploit code.',
    lede: 'Add one step. The action checks every lockfile it finds, writes the findings to the job summary with a link to the saved scan, and fails the job only at the level you choose.',
    blocks: [
      { type: 'code', title: 'The workflow.', label: '.github/workflows/cvefeed.yml', code: `name: Dependency check\non: [push, pull_request]\njobs:\n  cvefeed:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: d0gra/cvefeed-client@v0\n        with:\n          fail-on: exploit\n          api-key: \${{ secrets.CVEFEED_API_KEY }}`, caption: `Save the key as the repository secret CVEFEED_API_KEY. Source: <a href="${CLIENT_REPO}" rel="noopener">d0gra/cvefeed-client</a>.` },
      { type: 'table', title: 'Inputs.', headers: ['Input', 'Default', 'Description'], mono: [0], rows: [['api-key', 'required', 'Your API key, from a secret'], ['fail-on', 'exploit', 'exploit, any or none'], ['files', 'all lockfiles found', 'Space-separated paths'], ['project', 'repository and path', 'Project name in the workspace']] },
      { type: 'related', title: 'Related', items: [['/integrations/github-app', 'GitHub App', 'Coverage without a workflow'], ['/platform/ci-gate', 'CI gate', 'How it decides'], ['/docs/ci', 'CI guide', 'Every option']] },
      { type: 'band', title: 'Add the action.', text: 'Free account, one secret, one step.', sales: false },
    ],
  },
  ciPage({ id: 'gitlab-ci', name: 'GitLab CI', file: '.gitlab-ci.yml', code: `cvefeed:\n  image: node:20\n  script:\n    - npx github:d0gra/cvefeed-client check\n  variables:\n    CVEFEED_API_KEY: $CVEFEED_API_KEY   # masked CI/CD variable` }),
  ciPage({ id: 'bitbucket-pipelines', name: 'Bitbucket Pipelines', file: 'bitbucket-pipelines.yml', code: `pipelines:\n  default:\n    - step:\n        image: node:20\n        script:\n          - npx github:d0gra/cvefeed-client check`, note: 'Add CVEFEED_API_KEY as a secured repository variable.' }),
  ciPage({ id: 'circleci', name: 'CircleCI', file: '.circleci/config.yml', code: `jobs:\n  cvefeed:\n    docker: [{ image: cimg/node:20.0 }]\n    steps:\n      - checkout\n      - run: npx github:d0gra/cvefeed-client check`, note: 'Add CVEFEED_API_KEY as a project environment variable or in a context.' }),
  ciPage({ id: 'jenkins', name: 'Jenkins', file: 'Jenkinsfile', code: `stage('cvefeed') {\n  environment { CVEFEED_API_KEY = credentials('cvefeed-api-key') }\n  steps { sh 'npx github:d0gra/cvefeed-client check' }\n}`, note: 'Store the key as a secret-text credential named cvefeed-api-key. The agent needs Node 18.17 or later.' }),
  {
    id: 'slack',
    name: 'Slack',
    group: 'Alerts',
    hint: 'Alerts in a channel',
    plan: 'Enterprise',
    title: 'cvefeed vulnerability alerts in Slack',
    description: 'Get one Slack message when a new advisory, KEV listing, exploit, EPSS jump or SSVC change lands on a package you run, with the fix. Enterprise.',
    h1: 'Vulnerability alerts in the Slack channel that owns the fix.',
    lede: 'Point cvefeed at a Slack incoming webhook and it posts one message per change on a package you run: what happened, which project, and the version to move to.',
    badge: 'Part of Enterprise',
    cta: 'sales',
    blocks: [
      { type: 'steps', title: 'Set it up.', items: [['Create an incoming webhook', 'In Slack, for the channel you want.'], ['Add it in cvefeed', 'Account, Alerts, then choose Slack and paste the URL.'], ['Send a test', 'Check the message lands.'], ['Done', 'Projects are re-checked every hour from then on.']] },
      { type: 'related', title: 'Related', items: [['/platform/alerts', 'Alerts', 'Every signal'], ['/integrations/microsoft-teams', 'Microsoft Teams', 'The same alerts'], ['/integrations/webhooks', 'Webhooks', 'For anything else']] },
      { type: 'band', title: 'Turn on Slack alerts.', text: 'Alerts are part of Enterprise. Book a call to set them up.' },
    ],
  },
  {
    id: 'microsoft-teams',
    name: 'Microsoft Teams',
    group: 'Alerts',
    hint: 'Alerts in a Teams channel',
    plan: 'Enterprise',
    title: 'cvefeed vulnerability alerts in Microsoft Teams',
    description: 'Get one Microsoft Teams message when something exploitable lands on a package you run. Hourly re-checks, decisions respected. Enterprise.',
    h1: 'Vulnerability alerts in Microsoft Teams.',
    lede: 'Add a Teams channel webhook and cvefeed posts one message per change on a package you run, with the project and the fix. Findings you closed stay quiet.',
    badge: 'Part of Enterprise',
    cta: 'sales',
    blocks: [
      { type: 'steps', title: 'Set it up.', items: [['Create a channel webhook', 'In Teams, for the channel you want.'], ['Add it in cvefeed', 'Account, Alerts, then choose Microsoft Teams.'], ['Send a test', 'Check the message lands.'], ['Done', 'Projects are re-checked every hour.']] },
      { type: 'related', title: 'Related', items: [['/platform/alerts', 'Alerts', 'Every signal'], ['/integrations/slack', 'Slack', 'The same alerts'], ['/integrations/webhooks', 'Webhooks', 'For anything else']] },
      { type: 'band', title: 'Turn on Teams alerts.', text: 'Alerts are part of Enterprise.' },
    ],
  },
  {
    id: 'webhooks',
    name: 'Signed webhooks',
    group: 'Alerts',
    hint: 'For SIEM, ticketing and your own code',
    plan: 'Enterprise',
    title: 'cvefeed signed webhooks for SIEM and ticketing',
    description: 'cvefeed posts alerts as signed JSON to any HTTPS endpoint, for a SIEM, a ticketing system or your own automation. Verify each with an HMAC-SHA256 signature. Enterprise.',
    h1: 'Alerts as signed JSON, wherever you want them.',
    lede: 'Send alerts to any public HTTPS endpoint: a SIEM, a ticketing system, a workflow tool or your own code. Each request is signed so you can check it came from cvefeed.',
    badge: 'Part of Enterprise',
    cta: 'sales',
    blocks: [
      { type: 'code', title: 'Verify the signature.', label: 'X-CVEfeed-Signature', code: `X-CVEfeed-Signature: t=<unix time>,v1=<hex>\n\n# v1 is HMAC-SHA256(secret, "<t>.<raw body>")\n# Compare in constant time, and reject old timestamps.`, caption: 'The signing secret starts with whsec_ and is shown when you add the webhook.' },
      { type: 'cards', title: 'Safe by default.', items: [
        { title: 'Public endpoints only', text: 'Addresses that resolve to private networks are refused.' },
        { title: 'Secrets stored encrypted', text: 'The signing secret is encrypted at rest.' },
        { title: 'Timeouts, not hangs', text: 'A slow endpoint times out after ten seconds and the delivery is recorded.' },
      ] },
      { type: 'related', title: 'Related', items: [['/platform/alerts', 'Alerts', 'Every signal'], ['/platform/api', 'REST API', 'Pull instead of push'], ['/integrations/slack', 'Slack', 'For a channel']] },
      { type: 'band', title: 'Route alerts into your tools.', text: 'Webhooks are part of Enterprise.' },
    ],
  },
  agentPage({ id: 'claude-code', name: 'Claude and Claude Code', how: 'One command, or a connector in Claude', code: ({ mcp }) => `claude mcp add --transport http cvefeed ${mcp}`, steps: [['Run the command', 'In a terminal with Claude Code installed.'], ['Sign in', 'The first call opens cvefeed’s sign-in.'], ['Ask', 'Claude now calls cvefeed’s tools when it needs to.']] }),
  agentPage({ id: 'cursor', name: 'Cursor', how: 'One-click install', steps: [['Open the install page', 'The Cursor button on cvefeed’s MCP page.'], ['Approve in Cursor', 'Cursor adds the server.'], ['Sign in', 'On first use.']] }),
  agentPage({ id: 'vs-code', name: 'VS Code', how: 'One-click install for agent mode', steps: [['Open the install page', 'The VS Code button on cvefeed’s MCP page.'], ['Approve in VS Code', 'The server is added for agent mode.'], ['Sign in', 'On first use.']] }),
  agentPage({ id: 'codex', name: 'Codex', how: 'Two commands: add, then sign in', code: ({ mcp }) => `codex mcp add cvefeed --url ${mcp} && codex mcp login cvefeed`, steps: [['Run the commands', 'Adds the server and signs in.'], ['Ask', 'Codex calls cvefeed when it needs to.'], ['Watch usage', 'Your account page shows calls and allowance.']] }),
  {
    id: 'openvex',
    name: 'OpenVEX',
    group: 'Data out',
    hint: 'Your decisions as a standard document',
    plan: 'Free',
    title: 'OpenVEX export from cvefeed',
    description: 'Export your cvefeed triage decisions (not affected, fixed, risk accepted) as an OpenVEX document for customers, auditors and other scanners.',
    h1: 'Your triage decisions, in a format other tools read.',
    lede: 'Every decision you record in cvefeed, with its reason, can be exported as an OpenVEX document. Share it with customers, attach it to an audit, or feed it to scanners that read VEX.',
    blocks: [
      { type: 'related', title: 'Related', items: [['/platform/triage-vex', 'Triage and VEX', 'The feature'], ['/solutions/vex-for-customers', 'VEX for customers', 'The use case'], ['/glossary/vex', 'What is VEX?', 'The glossary']] },
      { type: 'band', title: 'Export your first VEX.', text: 'Free with an account.', sales: false },
    ],
  },
  {
    id: 'rest-api',
    name: 'REST API',
    group: 'Data out',
    hint: 'JSON for any tool',
    plan: 'Free',
    title: 'cvefeed REST API integration',
    description: 'Pull the exploit-ranked feed, CVE records and dependency checks into any tool over a JSON API.',
    h1: 'Pull the feed into any tool.',
    lede: 'Read endpoints need no key. Dependency checks use an API key as a bearer token.',
    secondary: ['/docs/api', 'API reference'],
    blocks: [
      { type: 'code', title: 'Try it.', label: 'Terminal', code: 'curl "https://cve.zerocrew.in/api/feed?exploited=1&limit=5"' },
      { type: 'related', title: 'Related', items: [['/platform/api', 'REST API', 'Feature page'], ['/docs/api', 'Reference', 'Every endpoint'], ['/integrations/webhooks', 'Webhooks', 'Push instead of pull']] },
      { type: 'band', title: 'Build on the feed.', text: 'Open read endpoints, keys for the rest.', sales: false },
    ],
  },
];

const ECO = [
  { id: 'npm', name: 'JavaScript and TypeScript', files: 'package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, package.json', fixes: [['npm', 'npm update <pkg>'], ['Yarn', 'yarn up -R <pkg>'], ['pnpm', 'pnpm update --depth Infinity <pkg>']] },
  { id: 'python', name: 'Python', files: 'requirements.txt, poetry.lock, Pipfile.lock', fixes: [['pip', 'pip install <pkg>==<version>'], ['pip-tools', 'pip-compile --upgrade-package <pkg>==<version>'], ['Poetry', 'poetry add <pkg>@^<version>']] },
  { id: 'go', name: 'Go', files: 'go.mod', fixes: [['go', 'go get <module>@<version>']] },
  { id: 'rust', name: 'Rust', files: 'Cargo.lock', fixes: [['Cargo (refresh)', 'cargo update -p <pkg> --precise <version>'], ['Cargo (direct)', 'cargo add <pkg>@<version>']] },
  { id: 'ruby', name: 'Ruby', files: 'Gemfile.lock', fixes: [['Bundler', 'bundle update --conservative <gem>']] },
  { id: 'php', name: 'PHP', files: 'composer.lock', fixes: [['Composer', 'composer require <pkg>:^<version>']] },
];

export const ECOSYSTEM_PAGES = ECO.map((e) => ({
  id: e.id,
  name: e.name,
  group: 'Languages',
  hint: e.files.split(', ')[0],
  plan: 'Free',
  title: `${e.name} dependency vulnerabilities, ranked by exploit | cvefeed`,
  description: `Check ${e.name} lockfiles (${e.files}) for vulnerable packages at installed versions, ranked by exploit evidence, with the fix command.`,
  h1: `${e.name} dependencies, checked at the version you run.`,
  lede: `cvefeed reads ${e.files}, matches every package against advisories through OSV.dev, ranks the vulnerable ones by exploit evidence, and gives the fix in the tool your project uses.`,
  secondary: ['/dependencies', 'Check a lockfile'],
  blocks: [
    { type: 'table', title: 'Files it reads.', headers: ['File'], mono: [0], rows: e.files.split(', ').map((f) => [f]) },
    { type: 'table', title: 'The fix, in your tool.', intro: 'Each vulnerable package comes with the command for the tool the lockfile belongs to, with the exact versions filled in.', headers: ['Tool', 'Command shape'], mono: [1], rows: e.fixes.map(([t, c]) => [t, c.replace(/</g, '&lt;').replace(/>/g, '&gt;')]) },
    { type: 'related', title: 'Related', items: [['/platform/dependency-monitoring', 'Dependency monitoring', 'How checks work'], ['/blog/lockfiles-not-manifests', 'Why lockfiles', 'Exact versions, exact findings'], ['/platform/ci-gate', 'CI gate', 'Check on every build']] },
    { type: 'band', title: `Check a ${e.name} lockfile now.`, text: 'No account needed, and nothing is saved.', secondary: ['/dependencies', 'Check a lockfile'], sales: false },
  ],
}));

export const integrationSpecs = () =>
  [...INTEGRATION_PAGES, ...ECOSYSTEM_PAGES].map((i) => ({
    ...i,
    eyebrow: `${i.group} · ${i.plan}`,
    path: `/integrations/${i.id}`,
    nav: '/integrations',
    crumb: [['Integrations', '/integrations'], [i.name, `/integrations/${i.id}`]],
  }));
