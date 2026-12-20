/**
 * /scans/github: the repositories the GitHub App reaches, in three states.
 *
 *   connect   no install linked yet: what the app reads, and the button.
 *   import    choose repositories to monitor, held to the plan's limit.
 *   monitor   what is monitored, its lockfiles, findings, and what is running.
 *
 * Right after an import the monitor view opens on the new repositories' first
 * scans, stage by stage. The frame is rendered here; public/assets/github.js
 * fills it from /account/api/github and /account/api/watch.
 */
import { escapeHtml, layout } from './layout.js';
import { icon, workspaceRail } from './workspace.js';
import { sessionHead } from './signin.js';
import { githubResultNote } from './onboard.js';

const GH = icon(
  '<path d="M8 1.5a6.5 6.5 0 0 0-2.06 12.67c.33.06.44-.14.44-.31v-1.1c-1.8.39-2.18-.87-2.18-.87-.3-.75-.72-.95-.72-.95-.59-.4.04-.4.04-.4.65.05 1 .67 1 .67.58 1 1.52.71 1.89.54.06-.42.23-.71.41-.87-1.44-.16-2.95-.72-2.95-3.2 0-.71.25-1.29.67-1.74-.07-.16-.29-.82.06-1.72 0 0 .55-.18 1.79.66a6.2 6.2 0 0 1 3.26 0c1.24-.84 1.79-.66 1.79-.66.35.9.13 1.56.06 1.72.42.45.67 1.03.67 1.74 0 2.49-1.52 3.04-2.96 3.2.23.2.44.6.44 1.2v1.79c0 .17.11.37.45.31A6.5 6.5 0 0 0 8 1.5z" fill="currentColor"/>',
  16,
);
const SEARCH = icon('<circle cx="7" cy="7" r="4.5" stroke="currentColor" fill="none" stroke-width="1.5"/><path d="M10.5 10.5L14 14" stroke="currentColor" stroke-width="1.5"/>', 13);

export function githubPage({ origin, assetVersion, supabaseUrl, githubResult = null, freeLimit = 3 }) {
  const note = githubResultNote(githubResult, { freeLimit });
  const banner = note
    ? `<p class="ob-banner is-${note.tone}" role="status">${escapeHtml(note.text)}${
        note.installation ? ` <button type="button" class="btn sm" data-gh-connect data-installation="${escapeHtml(note.installation)}">Authorise on GitHub</button>` : ''
      }</p>`
    : '';

  const body = `<div class="ws">
  ${workspaceRail('github')}
  <div class="ws-main gh2" data-free-limit="${escapeHtml(String(freeLimit))}">
    <nav class="crumbs" aria-label="Breadcrumb"><a href="/scans?view=projects">Projects</a><span>/</span><span>GitHub</span></nav>
    <div class="ws-head gh2-head">
      <div>
        <h1 class="page-title" id="gh2-title">GitHub repositories</h1>
        <p class="page-sub" id="gh2-sub">Repositories the cvefeed app monitors. Each lockfile in them is a project, rescanned when it changes on the default branch.</p>
      </div>
      <div class="gh2-head-acts" id="gh2-head-acts" hidden></div>
    </div>
    ${banner}

    <section class="scans-gate" data-when="out">
      <div class="empty-box">
        <strong>Sign in to connect GitHub</strong>
        <p class="scans-gate-note" id="gh2-gate-note" role="status" hidden></p>
        <p>Sign in with GitHub. Your repositories and findings stay with your account.</p>
        <p><button type="button" class="btn sm" id="gh2-signin">Sign in</button></p>
      </div>
    </section>

    <div data-when="in">
      <div id="gh2-loading" role="status" aria-label="Loading your repositories">
        <div class="stats" style="--cols:4">${'<div class="stat"><div class="skel"></div><div class="skel w60"></div></div>'.repeat(4)}</div>
        <div class="card card-pad"><div class="skel"></div><div class="skel w60"></div><div class="skel-block"></div></div>
      </div>
      <p class="dep-error" id="gh2-error" role="alert" hidden></p>
      <p class="ob-msg" id="gh2-msg" role="status" hidden></p>

      <!-- connect -->
      <section class="card gh2-connect" id="gh2-connect" hidden aria-labelledby="gh2-connect-title">
        <div class="gh2-connect-icon" aria-hidden="true">${GH}</div>
        <div class="gh2-connect-body">
          <h2 class="sec-title" id="gh2-connect-title">Connect GitHub</h2>
          <p>Install the cvefeed app on your account or organisation and choose repositories. It reads their lockfiles itself: no API key to store and no workflow to commit.</p>
          <ul class="inv-points">
            <li>Read-only access to code and metadata. It never writes to a repository.</li>
            <li>Lockfiles are read in memory and never kept; only the findings are.</li>
            <li>Rescans a repository when a push changes a lockfile on its default branch.</li>
          </ul>
          <p class="gh2-connect-acts"><button type="button" class="btn sm" data-gh-connect>${GH}Install on GitHub</button>
          <span class="small faint">Free accounts monitor up to ${escapeHtml(String(freeLimit))} ${freeLimit === 1 ? 'repository' : 'repositories'}; <a href="/pricing">Enterprise</a> monitors all of them.</span></p>
        </div>
      </section>

      <!-- import -->
      <section id="gh2-import" hidden aria-label="Import repositories">
        <div class="gh2-plan" id="gh2-plan"></div>
        <div class="ws-toolbar gh2-toolbar">
          <label class="fx-search gh2-search">${SEARCH}<input id="gh2-q" type="search" placeholder="Search repositories" autocomplete="off" aria-label="Search repositories"></label>
          <div class="seg" id="gh2-vis" role="group" aria-label="Visibility"></div>
          <span class="spacer"></span>
          <span class="small faint" id="gh2-sorted">Sorted by name</span>
        </div>
        <div class="gh2-card">
          <div class="tablewrap scroll">
            <table class="t ws-table gh2-table gh2-pick-table">
              <thead><tr>
                <th class="c-pick"><input type="checkbox" id="gh2-all" aria-label="Select every repository shown"></th>
                <th>Repository</th><th class="c-vis">Visibility</th><th class="c-branch">Default branch</th><th>Status</th>
              </tr></thead>
              <tbody id="gh2-pick-rows"></tbody>
            </table>
          </div>
          <div class="empty-box ws-none" id="gh2-pick-none" hidden><strong>No repository matches.</strong></div>
          <div class="gh2-foot">
            <span id="gh2-foot-text"></span>
            <span class="spacer"></span>
            <button type="button" class="btn2 sm" id="gh2-cancel" hidden>Cancel</button>
            <button type="button" class="btn2 sm" id="gh2-clear">Clear</button>
            <button type="button" class="btn sm" id="gh2-go" disabled>Import</button>
          </div>
        </div>
      </section>

      <!-- first scans, right after an import -->
      <section id="gh2-progress" hidden aria-labelledby="gh2-progress-title">
        <div class="gh2-progress-grid">
          <div class="gh2-runs" id="gh2-runs" aria-live="polite"></div>
          <aside class="card card-pad gh2-after">
            <h2 class="sec-title" id="gh2-progress-title">After this scan</h2>
            <ul class="gh2-after-list" id="gh2-after"></ul>
            <p class="small faint">You can leave this page. Scans carry on, and findings appear under Findings when they finish.</p>
            <p class="gh2-after-acts"><a class="btn sm" href="/scans?view=findings" id="gh2-to-findings">Open findings</a><button type="button" class="btn2 sm" id="gh2-to-list">All repositories</button></p>
          </aside>
        </div>
      </section>

      <!-- monitored -->
      <section id="gh2-monitor" hidden aria-label="Monitored repositories">
        <section class="stats gh2-kpis" id="gh2-kpis" style="--cols:4" aria-label="Summary"></section>
        <div class="ws-toolbar gh2-toolbar">
          <div class="seg" id="gh2-status" role="group" aria-label="Status"></div>
          <label class="fx-search gh2-search">${SEARCH}<input id="gh2-mq" type="search" placeholder="Filter repositories" autocomplete="off" aria-label="Filter repositories"></label>
        </div>
        <div class="gh2-card">
          <div class="tablewrap scroll">
            <table class="t ws-table gh2-table gh2-mon-table">
              <thead><tr>
                <th>Repository</th><th class="c-last">Last scan</th><th>Findings</th><th>Status</th><th class="r c-act"><span class="sr-only">Actions</span></th>
              </tr></thead>
              <tbody id="gh2-mon-rows"></tbody>
            </table>
          </div>
          <div class="empty-box ws-none" id="gh2-mon-none" hidden><strong>No repository matches.</strong></div>
        </div>
        <p class="small faint gh2-mon-foot" id="gh2-mon-foot"></p>
      </section>
      <div class="fx-menu-pop gh2-menu" id="gh2-menu" role="menu" hidden></div>
    </div>
  </div>
</div>
  ${sessionHead(supabaseUrl, assetVersion)}
  <script src="/assets/github.js?v=${escapeHtml(assetVersion)}" defer></script>`;

  return layout({
    title: 'GitHub repositories | cvefeed',
    description: 'Import GitHub repositories into cvefeed and monitor their lockfiles.',
    canonical: `${origin}/scans/github`,
    body,
    current: '/scans',
    noindex: true,
    width: 'wide',
    assetVersion,
  });
}

export default { githubPage };
