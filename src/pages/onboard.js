/**
 * /scans/new: add a project to the dashboard.
 *
 * Three ways a lockfile reaches the dashboard, chosen up front rather than
 * discovered later: a CI step on GitHub Actions (recommended: it runs on every
 * push and names the project after the repository), any other CI or a
 * terminal (the same CLI), or a one-off check in the browser. The CI paths are
 * a short numbered checklist with the key created right here, the secret's
 * page one click away and a workflow ready to paste; the page then listens for
 * the first run to land.
 *
 * Private, like the rest of the workspace: the server renders the frame and
 * /assets/onboard.js does the signed-in parts.
 */
import { escapeHtml, layout } from './layout.js';
import { sessionHead } from './signin.js';
import { CLIENT_REPO, icon, workspaceRail } from './workspace.js';

const DEFAULT_API = 'https://cve.zerocrew.in';
const CLI = 'npx --yes github:d0gra/cvefeed-client check --fail-on exploit';

const I = {
  github: icon('<path d="M8 1.5a6.5 6.5 0 0 0-2.06 12.67c.33.06.44-.14.44-.31v-1.1c-1.8.39-2.18-.87-2.18-.87-.3-.75-.72-.95-.72-.95-.59-.4.04-.4.04-.4.65.05 1 .67 1 .67.58 1 1.52.71 1.89.54.06-.42.23-.71.41-.87-1.44-.16-2.95-.72-2.95-3.2 0-.71.25-1.29.67-1.74-.07-.16-.29-.82.06-1.72 0 0 .55-.18 1.79.66a6.2 6.2 0 0 1 3.26 0c1.24-.84 1.79-.66 1.79-.66.35.9.13 1.56.06 1.72.42.45.67 1.03.67 1.74 0 2.49-1.52 3.04-2.96 3.2.23.2.44.6.44 1.2v1.79c0 .17.11.37.45.31A6.5 6.5 0 0 0 8 1.5z" fill="currentColor"/>', 18),
  terminal: icon('<rect x="1.5" y="2.5" width="13" height="11" rx="2" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M4.5 6l2 2-2 2M8 10.5h3.5" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>', 18),
  upload: icon('<path d="M8 10.5V2.5M5 5.5l3-3 3 3M2.5 10v2.5a1 1 0 0 0 1 1h9a1 1 0 0 0 1-1V10" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>', 18),
  out: icon('<path d="M6 3H3.5a1 1 0 0 0-1 1v8.5a1 1 0 0 0 1 1H12a1 1 0 0 0 1-1V10M9 2.5h4.5V7M13.5 2.5L7.5 8.5" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>', 12),
  workflow: icon('<circle cx="4" cy="4" r="2" fill="none" stroke="currentColor" stroke-width="1.4"/><circle cx="12" cy="12" r="2" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M4 6v2.5A2.5 2.5 0 0 0 6.5 11H10" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>', 18),
  doc: icon('<path d="M4 1.8h5.2L12.5 5v9.2H4z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><path d="M9 1.8V5h3.5M6 8h4.5M6 10.6h4.5" fill="none" stroke="currentColor" stroke-width="1.4"/>', 13),
};

/** The workflow file, with the push branch and service address filled in by the page. */
export function githubWorkflow({ branch = 'main', api = DEFAULT_API } = {}) {
  return `name: cvefeed
on:
  push:
    branches: [${branch}]
  pull_request:
  schedule:
    - cron: '17 6 * * 1' # weekly: new advisories reach an unchanged lockfile too
permissions:
  contents: read
jobs:
  dependencies:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: d0gra/cvefeed-client@v0
        with:
          api-key: \${{ secrets.CVEFEED_API_KEY }}
          fail-on: exploit${api === DEFAULT_API ? '' : `\n          api-url: ${api}`}
`;
}

/** The same check in other CI systems. The key always comes from the system's secret store. */
export function otherCi(api = DEFAULT_API) {
  const env = api === DEFAULT_API ? '' : api;
  return {
    gitlab: {
      label: 'GitLab CI',
      file: '.gitlab-ci.yml',
      secret: 'Settings → CI/CD → Variables: add CVEFEED_API_KEY, masked and protected.',
      code: `cvefeed:
  image: node:20
  script:
    - ${CLI}${env ? `\n  variables:\n    CVEFEED_API: ${env}` : ''}
`,
    },
    bitbucket: {
      label: 'Bitbucket',
      file: 'bitbucket-pipelines.yml',
      secret: 'Repository settings → Repository variables: add CVEFEED_API_KEY, secured.',
      code: `pipelines:
  default:
    - step:
        name: cvefeed
        image: node:20
        script:${env ? `\n          - export CVEFEED_API=${env}` : ''}
          - ${CLI}
`,
    },
    circleci: {
      label: 'CircleCI',
      file: '.circleci/config.yml',
      secret: 'Project settings → Environment variables: add CVEFEED_API_KEY.',
      code: `version: 2.1
jobs:
  cvefeed:
    docker:
      - image: cimg/node:20.11
    steps:
      - checkout
      - run: ${env ? `CVEFEED_API=${env} ` : ''}${CLI}
workflows:
  check:
    jobs: [cvefeed]
`,
    },
    jenkins: {
      label: 'Jenkins',
      file: 'Jenkinsfile',
      secret: 'Manage Jenkins → Credentials: add a Secret text with the id cvefeed-api-key.',
      code: `stage('cvefeed') {
  steps {
    withCredentials([string(credentialsId: 'cvefeed-api-key', variable: 'CVEFEED_API_KEY')]) {
      sh '${env ? `CVEFEED_API=${env} ` : ''}${CLI}'
    }
  }
}
`,
    },
    shell: {
      label: 'Terminal',
      file: 'any shell with Node 20',
      secret: 'Keep the key in your shell profile or a secrets manager, not in the repository.',
      code: `export CVEFEED_API_KEY=<your key>${env ? `\nexport CVEFEED_API=${env}` : ''}
${CLI}
`,
    },
  };
}

const step = (n, title, body, { id = '' } = {}) => `<li class="ob-step"${id ? ` id="${id}"` : ''}>
          <span class="ob-step-n" aria-hidden="true">${n}</span>
          <div class="ob-step-body"><h3 class="ob-step-title">${title}</h3>${body}</div>
        </li>`;

/** Step one of both CI paths: one key, made here, shown once. */
const keyStep = (suggested) => `<p class="ob-p">The run signs in with a key and saves each check to this account. Name it after where it runs.</p>
            <form class="ob-key-form" data-key-form>
              <label class="sr-only" for="ob-key-label-${suggested}">Key name</label>
              <input class="in" id="ob-key-label-${suggested}" data-key-label value="${suggested}" maxlength="60" spellcheck="false" autocomplete="off">
              <button type="submit" class="btn sm" data-key-create>Create key</button>
              <a class="ob-quiet" href="/account/keys">Use an existing key</a>
            </form>
            <p class="ob-msg" data-key-msg role="status" hidden></p>
            <div class="ob-key" data-key-reveal hidden>
              <div class="ob-key-head"><strong>Copy it now.</strong> It is shown once; only a hash is stored.</div>
              <div class="copy-row"><code data-key-value></code><button type="button" class="copy-btn" data-ob-copy="key" aria-label="Copy the key">Copy key</button></div>
            </div>`;

const num = (v) => (typeof v === 'string' && /^\d{1,6}$/.test(v) ? Number(v) : null);

/**
 * What the GitHub App's callback said, as one line for the top of the panel.
 * Built from fixed text and validated numbers only: the query string is the
 * visitor's to type, so nothing from it is echoed as written.
 */
export function githubResultNote(result, { freeLimit = 3 } = {}) {
  const status = typeof result?.github === 'string' ? result.github : '';
  const repos = num(result?.repos);
  const enabled = num(result?.enabled);
  const limit = num(result?.limit);
  const installation = /^\d{1,20}$/.test(result?.installation ?? '') ? result.installation : null;
  const notes = {
    linked: () => {
      if (repos === 0) return { tone: 'ok', text: 'Connected. The installation has no repositories yet: add some on GitHub and they appear below.' };
      const cap = limit ?? freeLimit;
      if (result?.choose === '1') {
        return {
          tone: 'info',
          text: `Connected, with ${repos ?? 'several'} ${repos === 1 ? 'repository' : 'repositories'}. Your plan scans ${cap === 1 ? 'one' : `up to ${cap}`}, so choose ${cap === 1 ? 'it' : 'them'} below: nothing is scanned until you do.`,
        };
      }
      return {
        tone: 'ok',
        text: enabled
          ? `Connected. ${enabled === 1 ? 'Your repository is' : `${enabled} repositories are`} being scanned now; the findings appear below.`
          : 'Connected. Switch on a repository below to scan it.',
      };
    },
    claimed: () => ({ tone: 'bad', text: 'That installation is already linked to another cvefeed account. To move it, uninstall the app on GitHub, then install it again from here.' }),
    requested: () => ({ tone: 'info', text: 'Install requested. An owner of the organisation has to approve it on GitHub; once they have, come back and connect again.' }),
    finish: () => ({ tone: 'info', text: 'The app is installed on GitHub. Authorise once to link it to this account.', installation }),
    expired: () => ({ tone: 'bad', text: 'That link expired or was already used, so nothing was linked. Start again below.' }),
    mismatch: () => ({ tone: 'bad', text: 'This finished in a different browser from the one it started in, so it was not linked. Start again here.' }),
    denied: () => ({ tone: 'bad', text: 'GitHub authorisation was cancelled, so nothing was linked.' }),
    not_yours: () => ({ tone: 'bad', text: 'Your GitHub account cannot see that installation, so it was not linked.' }),
    error: () => ({ tone: 'bad', text: 'Something went wrong while linking the installation. Try again.' }),
  };
  return notes[status]?.() ?? null;
}

/** The GitHub App panel: install, then the repositories it reaches. */
function appPanel({ githubResult, freeLimit }) {
  const note = githubResultNote(githubResult, { freeLimit });
  const banner = note
    ? `<div class="ob-banner is-${note.tone}" role="status"><span>${escapeHtml(note.text)}</span>${
        note.installation
          ? ` <button type="button" class="btn sm" data-gh-connect data-installation="${escapeHtml(note.installation)}">Authorise on GitHub</button>`
          : ''
      }</div>`
    : '';
  return `<section class="ob-panel card" id="ob-app" role="tabpanel" aria-labelledby="tab-app">
      <div class="ob-panel-head">
        <div><h2 class="ob-panel-title">Connect GitHub repositories</h2>
        <p class="ob-panel-sub">Install the cvefeed app and choose repositories. It reads their lockfiles itself, so there is no key to store and no workflow to commit, and scans each one straight away. Each lockfile becomes a project, named like <code>acme/web-app/package-lock.json</code>.</p></div>
      </div>
      ${banner}
      <ol class="ob-steps">
        ${step(1, 'Install the app', `<p class="ob-p">GitHub asks which account and which repositories. The app can read code and nothing else; lockfiles are read in memory and never kept, only the findings are.</p>
            <p class="ob-actions"><button type="button" class="btn sm" data-gh-connect>${I.github}Install on GitHub</button>
            <span class="ob-hint">Free accounts scan up to ${freeLimit} ${freeLimit === 1 ? 'repository' : 'repositories'}; <a href="/pricing">Enterprise</a> scans all of them.</span></p>
            <p class="ob-msg" data-gh-msg role="status" hidden></p>`)}
        ${step(2, 'Choose what to scan', `<p class="ob-p">Every repository you gave the app is listed. Switch one on and it is scanned straight away, then again whenever you ask.</p><div class="gh-list" data-gh-list><p class="ob-hint">Nothing connected yet.</p></div>`)}
        ${step(3, 'Read the findings', `<div class="ob-wait is-idle" data-gh-wait><span class="ob-pulse" aria-hidden="true"></span><span data-gh-wait-text>Findings appear here once a repository is scanned.</span></div>`)}
      </ol>
    </section>`;
}

export function newProjectPage({ origin, assetVersion, supabaseUrl, githubApp = false, githubResult = null, freeLimit = 3 }) {
  const api = origin || DEFAULT_API;
  const others = otherCi(api);
  const tabs = Object.entries(others);

  const body = `<div class="ws">
  ${workspaceRail('new')}
  <div class="ws-main ob" data-api="${escapeHtml(api)}">
    <nav class="crumbs" aria-label="Breadcrumb"><a href="/scans?view=projects">Projects</a><span>/</span><span>Add a project</span></nav>
    <div class="ws-head">
      <div>
        <h1 class="page-title">Add a project</h1>
        <p class="page-sub">Choose how your lockfile reaches the dashboard. Every check of a project is compared with its last one, so you see what is new and what got fixed.</p>
      </div>
    </div>

    <section class="scans-gate" data-when="out">
      <div class="empty-box">
        <strong>Sign in to add a project</strong>
        <p class="scans-gate-note" id="ob-gate-note" role="status" hidden></p>
        <p>Sign in with GitHub. Your checks, keys and projects stay with your account.</p>
        <p><button type="button" class="btn sm" id="ob-signin">Sign in</button></p>
      </div>
    </section>

    <div data-when="in">
    <div class="ob-methods${githubApp ? ' has-4' : ''}" role="tablist" aria-label="How the lockfile arrives">
      ${
        githubApp
          ? `<button type="button" class="ob-method" role="tab" id="tab-app" aria-controls="ob-app" aria-selected="true" data-method="app">
        <span class="ob-method-icon">${I.github}</span>
        <span class="ob-method-text"><strong>GitHub App <span class="ob-badge">Recommended</span></strong>
        <span>Install once and pick repositories. No key, no workflow; each one is scanned straight away.</span></span>
      </button>`
          : ''
      }
      <button type="button" class="ob-method" role="tab" id="tab-github" aria-controls="ob-github" aria-selected="${githubApp ? 'false' : 'true'}" data-method="github"${githubApp ? ' tabindex="-1"' : ''}>
        <span class="ob-method-icon">${githubApp ? I.workflow : I.github}</span>
        <span class="ob-method-text"><strong>GitHub Actions${githubApp ? '' : ' <span class="ob-badge">Recommended</span>'}</strong>
        <span>Checked on every push and pull request, and weekly, and can fail the build. Named after the repository automatically.</span></span>
      </button>
      <button type="button" class="ob-method" role="tab" id="tab-ci" aria-controls="ob-ci" aria-selected="false" data-method="ci" tabindex="-1">
        <span class="ob-method-icon">${I.terminal}</span>
        <span class="ob-method-text"><strong>Other CI or a terminal</strong>
        <span>GitLab, Bitbucket, CircleCI, Jenkins or any shell with Node 20, through the same CLI.</span></span>
      </button>
      <button type="button" class="ob-method" role="tab" id="tab-upload" aria-controls="ob-upload" aria-selected="false" data-method="upload" tabindex="-1">
        <span class="ob-method-icon">${I.upload}</span>
        <span class="ob-method-text"><strong>Upload or paste</strong>
        <span>A one-off check in the browser. Good for a first look; nothing to install.</span></span>
      </button>
    </div>

    ${githubApp ? appPanel({ githubResult, freeLimit }) : ''}

    <section class="ob-panel card" id="ob-github" role="tabpanel" aria-labelledby="tab-github"${githubApp ? ' hidden' : ''}>
      <div class="ob-panel-head">
        <div><h2 class="ob-panel-title">Check a GitHub repository on every push</h2>
        <p class="ob-panel-sub">About two minutes. Each lockfile in the repository becomes a project, named like <code>acme/web-app/package-lock.json</code>, with its branch, commit and a link to the run.</p></div>
        <a class="btn2 sm" href="${CLIENT_REPO}#github-action" target="_blank" rel="noopener noreferrer">${I.doc}Action reference</a>
      </div>
      <ol class="ob-steps">
        ${step(1, 'Create an API key', keyStep('github-actions'))}
        ${step(2, 'Save it as a repository secret', `<p class="ob-p">Name the secret <code>CVEFEED_API_KEY</code> and paste the key as its value.</p>
            <div class="ob-repo">
              <label class="ob-field"><span>Repository</span><input class="in" id="ob-repo" placeholder="owner/name" spellcheck="false" autocomplete="off" maxlength="140"></label>
              <label class="ob-field ob-field-sm"><span>Default branch</span><input class="in" id="ob-branch" value="main" spellcheck="false" autocomplete="off" maxlength="80"></label>
            </div>
            <p class="ob-actions">
              <a class="btn2 sm" id="ob-secret-link" href="https://github.com" target="_blank" rel="noopener noreferrer" aria-disabled="true">Open the repository's secrets ${I.out}<span class="sr-only"> (opens in a new tab)</span></a>
              <button type="button" class="btn2 sm" data-ob-copy="secret-name">Copy name</button>
            </p>`)}
        ${step(3, 'Add the workflow', `<p class="ob-p">Commit this as <code>.github/workflows/cvefeed.yml</code>. It fails the build only when a dependency has known exploit code.</p>
            <div class="ob-code"><div class="ob-code-bar"><span>.github/workflows/cvefeed.yml</span><button type="button" class="copy-btn" data-ob-copy="workflow">Copy</button></div>
            <pre><code id="ob-workflow">${escapeHtml(githubWorkflow({ api }))}</code></pre></div>
            <p class="ob-actions"><a class="btn sm" id="ob-create-file" href="https://github.com" target="_blank" rel="noopener noreferrer" aria-disabled="true">Create the file on GitHub ${I.out}<span class="sr-only"> (opens in a new tab)</span></a>
            <span class="ob-hint" id="ob-create-hint">Enter the repository above to open it pre-filled.</span></p>`)}
        ${step(4, 'Push, and watch it arrive', `<p class="ob-p">The next push or pull request runs the check. The project shows up here by itself.</p>
            <div class="ob-wait" data-wait><span class="ob-pulse" aria-hidden="true"></span><span data-wait-text>Waiting for the first run…</span></div>`, { id: 'ob-arrive-github' })}
      </ol>
    </section>

    <section class="ob-panel card" id="ob-ci" role="tabpanel" aria-labelledby="tab-ci" hidden>
      <div class="ob-panel-head">
        <div><h2 class="ob-panel-title">Check from any CI, or your terminal</h2>
        <p class="ob-panel-sub">One command. In GitLab, Bitbucket, Azure, CircleCI, Jenkins and Buildkite the project is named after the repository automatically; elsewhere after the git remote, or set <code>CVEFEED_PROJECT</code>.</p></div>
        <a class="btn2 sm" href="${CLIENT_REPO}#quick-start" target="_blank" rel="noopener noreferrer">${I.doc}CLI reference</a>
      </div>
      <ol class="ob-steps">
        ${step(1, 'Create an API key', keyStep('ci'))}
        ${step(2, 'Add the step', `<div class="seg ob-ci-tabs" role="tablist" aria-label="CI system">
              ${tabs.map(([id, t], i) => `<button type="button" role="tab" data-ci="${id}" aria-selected="${i === 0}">${escapeHtml(t.label)}</button>`).join('')}
            </div>
            ${tabs
              .map(
                ([id, t], i) => `<div class="ob-ci-pane" data-ci-pane="${id}"${i === 0 ? '' : ' hidden'}>
              <p class="ob-p ob-secret"><strong>Secret:</strong> ${escapeHtml(t.secret)}</p>
              <div class="ob-code"><div class="ob-code-bar"><span>${escapeHtml(t.file)}</span><button type="button" class="copy-btn" data-ob-copy="ci-${id}">Copy</button></div>
              <pre><code id="ob-ci-${id}">${escapeHtml(t.code)}</code></pre></div>
            </div>`,
              )
              .join('')}
            <p class="ob-hint">Exit codes: <code>0</code> clean or below the bar, <code>1</code> findings at <code>--fail-on</code>, <code>2</code> could not check. Use <code>--fail-on any</code> to fail on every vulnerability, or <code>none</code> to only report.</p>`)}
        ${step(3, 'Run it, and watch it arrive', `<div class="ob-wait" data-wait><span class="ob-pulse" aria-hidden="true"></span><span data-wait-text>Waiting for the first run…</span></div>`)}
      </ol>
    </section>

    <section class="ob-panel card" id="ob-upload" role="tabpanel" aria-labelledby="tab-upload" hidden>
      <div class="ob-panel-head">
        <div><h2 class="ob-panel-title">Check a lockfile in the browser</h2>
        <p class="ob-panel-sub">Paste it or pick the file. Only the findings are saved, never the lockfile.</p></div>
      </div>
      <form class="ob-upload" id="ob-upload-form" action="/dependencies">
        <label class="ob-field"><span>Project name</span>
          <input class="in" id="ob-project" name="project" placeholder="e.g. acme/web-app" maxlength="120" spellcheck="false" autocomplete="off" required></label>
        <button type="submit" class="btn">Continue to the check</button>
      </form>
      <p class="ob-formats">Reads <code>package-lock.json</code> <code>yarn.lock</code> <code>npm-shrinkwrap.json</code> <code>package.json</code> <code>poetry.lock</code> <code>Pipfile.lock</code> <code>requirements.txt</code> <code>go.mod</code> <code>Cargo.lock</code> <code>Gemfile.lock</code> <code>composer.lock</code></p>
    </section>

    <p class="ob-foot">${githubApp ? 'Checks from CI, the CLI and the browser draw on your account\'s hourly allowance; the GitHub App is limited by how many repositories it scans instead.' : 'Checks draw on your account\'s allowance, whichever way they arrive.'} <a href="/account">See what is left this hour</a> · <a href="${CLIENT_REPO}#what-it-sends" target="_blank" rel="noopener noreferrer">What the client sends</a></p>
    </div>
  </div>
  </div>
  ${sessionHead(supabaseUrl, assetVersion)}
  <script src="/assets/onboard.js?v=${escapeHtml(assetVersion)}" defer></script>`;

  return layout({
    title: 'Add a project | cvefeed',
    description: 'Add a project to your cvefeed dashboard: from GitHub Actions, any CI, or the browser.',
    canonical: `${origin}/scans/new`,
    body,
    current: '/scans',
    noindex: true,
    width: 'wide',
    assetVersion,
  });
}

export default { newProjectPage, githubWorkflow, otherCi, githubResultNote };
