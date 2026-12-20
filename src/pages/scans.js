/**
 * Scans: the account's dependency-check history, as a workspace.
 *
 * /scans is the overview - what is exposed right now across every lockfile
 * the account checks, how that moved over the last month, and every scan
 * behind it, filterable. /scans/:id is one scan, with what changed since the
 * previous scan of the same file.
 *
 * The data is private, so the server renders only the frame: the numbers and
 * rows are filled in by /assets/scans.js with the signed-in session. Nothing
 * here is indexed.
 */
import { escapeHtml, layout } from './layout.js';
import { sessionHead } from './signin.js';
import config from '../config.js';
import { icon, workspaceRail } from './workspace.js';

const ICON_DOWNLOAD = icon('<path d="M8 2v8m0 0l-3-3m3 3l3-3M3 13h10" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>', 13);
const ICON_PLUS = icon('<path d="M8 3v10M3 8h10" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>', 13);
const rail = workspaceRail;

/**
 * Shown to a signed-out visitor. The gate and the skeleton below are both in
 * the markup; data-auth on <html>, set before the first paint, shows one.
 */
const gate = `<section class="scans-gate" id="scans-gate" data-when="out">
    <div class="empty-box">
      <strong>Sign in to see your scans</strong>
      <p class="scans-gate-note" id="scans-gate-note" role="status" hidden></p>
      <p>Every dependency check you run — in the browser, from the CLI, in CI or from an agent — is kept here,
      with what it found and what changed since the last run.</p>
      <p><button type="button" class="btn sm" id="scans-signin">Sign in</button></p>
    </div>
  </section>`;

const loading = `<div class="scans-loading" id="scans-loading" data-when="in" role="status" aria-label="Loading your scans">
    <div class="stats" style="--cols:6">${'<div class="stat"><div class="skel"></div><div class="skel w60"></div></div>'.repeat(6)}</div>
    <div class="ov-grid"><div class="card card-pad"><div class="skel"></div><div class="skel w60"></div><div class="skel-block"></div></div><div class="card card-pad"><div class="skel"></div><div class="skel w60"></div></div></div>
  </div>`;

const filtersHead = (id) => `<div class="filters-head"><span>Filters</span><button type="button" class="filters-toggle" aria-expanded="false" aria-controls="${id}-body">Filters<span class="filters-count" id="${id}-count"></span></button><button type="button" data-reset="${id}">Reset</button></div>`;

function overviewView() {
  return `<section class="ws-view" id="view-overview" aria-label="Overview" hidden>
      <section class="stats ov-kpis" id="ov-kpis" style="--cols:6" aria-label="Summary"></section>

      <div class="ov-grid">
        <section class="card ov-card" aria-labelledby="ov-trend-title">
          <div class="ov-card-head">
            <div><h2 class="sec-title" id="ov-trend-title">Open findings</h2><p class="sec-sub" id="ov-trend-sub">Across every project, as of each day's latest scans.</p></div>
            <div class="ov-legend" aria-hidden="true"><span><i style="background:var(--accent)"></i>All open</span><span><i style="background:var(--crit)"></i>Exploitable</span></div>
          </div>
          <div class="ov-chart" id="ov-trend"></div>
        </section>
        <section class="card ov-card" aria-labelledby="ov-break-title">
          <h2 class="sec-title" id="ov-break-title">Open by severity</h2>
          <div class="ov-bars" id="ov-sev"></div>
          <h2 class="sec-title ov-break-2">Exploit evidence</h2>
          <div class="ov-bars" id="ov-exploit"></div>
        </section>
      </div>

      <div class="ov-grid">
        <section aria-labelledby="ov-fix-title">
          <div class="sec-head"><div><h2 class="sec-title" id="ov-fix-title">Fix first</h2><p class="sec-sub">Open findings ranked by whether an attack is known to work, then by severity.</p></div><a class="small" href="/scans?view=findings" data-go="findings">All findings →</a></div>
          <div class="tablewrap scroll"><table class="t ws-table"><thead><tr><th>Finding</th><th>Severity</th><th class="c-x">Exploit</th><th class="c-fix">Fix</th><th class="r">Projects</th></tr></thead><tbody id="ov-fix"></tbody></table></div>
        </section>
        <section aria-labelledby="ov-proj-title">
          <div class="sec-head"><div><h2 class="sec-title" id="ov-proj-title">Projects at risk</h2><p class="sec-sub">Open findings by severity.</p></div><a class="small" href="/scans?view=projects" data-go="projects">All projects →</a></div>
          <div class="tablewrap scroll"><table class="t ws-table"><thead><tr><th>Project</th><th class="r sevh" title="Critical">C</th><th class="r sevh" title="High">H</th><th class="r sevh" title="Medium">M</th><th class="r sevh" title="Low">L</th></tr></thead><tbody id="ov-projects"></tbody></table></div>
        </section>
      </div>

      <div class="ov-grid">
        <section aria-labelledby="ov-act-title">
          <div class="sec-head"><div><h2 class="sec-title" id="ov-act-title">Recent scans</h2><p class="sec-sub">What each run changed against the run before it.</p></div><a class="small" href="/scans?view=scans" data-go="scans">All scans →</a></div>
          <div class="tablewrap scroll"><table class="t ws-table"><thead><tr><th>When</th><th>Project</th><th class="c-src">Source</th><th>Change</th></tr></thead><tbody id="ov-activity"></tbody></table></div>
        </section>
        <section aria-labelledby="ov-cov-title">
          <div class="sec-head"><div><h2 class="sec-title" id="ov-cov-title">Coverage</h2><p class="sec-sub">How fresh the picture is.</p></div></div>
          <div class="card card-pad ov-cov" id="ov-coverage"></div>
        </section>
      </div>
    </section>`;
}

function findingsView() {
  const menu = (id, label) => `<details class="fx-menu" data-menu="${id}"><summary class="fx-chip">${label} <span class="fx-val" id="${id}-val"></span><svg width="10" height="10" viewBox="0 0 10 10" aria-hidden="true"><path d="M2 4l3 3 3-3" fill="none" stroke="currentColor" stroke-width="1.4"/></svg></summary><div class="fx-pop" id="${id}"></div></details>`;
  return `<section class="ws-view" id="view-findings" aria-label="Findings" hidden>
      <a class="ff-watch" id="ff-watch" href="/scans?view=projects#monitoring" hidden>
        <span class="ff-watch-dot" aria-hidden="true"></span>
        <span class="ff-watch-text" id="ff-watch-text"></span>
        <span class="ff-watch-link">Monitoring settings →</span>
      </a>
      <section class="stats ff-kpis" id="ff-kpis" style="--cols:4" aria-label="Summary"></section>
      <div class="fx-tabs" id="ff-status" role="tablist" aria-label="Which findings">
        <button type="button" role="tab" data-status="fix" title="Open findings as upgrades, the one that closes the most risk first">Fix queue <span class="n" id="ff-n-fix"></span></button>
        <button type="button" role="tab" data-status="action" title="No decision yet, being investigated, or confirmed and being fixed">Triage inbox <span class="n" id="ff-n-action"></span></button>
        <button type="button" role="tab" data-status="decided" title="Marked not affected, risk accepted or fixed">Decided <span class="n" id="ff-n-decided"></span></button>
        <button type="button" role="tab" data-status="resolved" title="Gone from a project's next complete scan">Resolved <span class="n" id="ff-n-resolved"></span></button>
      </div>
      <div class="fx-toolbar">
        <label class="fx-search"><svg width="12" height="12" viewBox="0 0 16 16" aria-hidden="true"><circle cx="7" cy="7" r="4.5" stroke="currentColor" fill="none" stroke-width="1.5"/><path d="M10.5 10.5L14 14" stroke="currentColor" stroke-width="1.5"/></svg><input id="ff-q" type="search" placeholder="Filter by package or advisory" autocomplete="off" aria-label="Filter by package or advisory"><kbd>/</kbd></label>
        ${menu('ff-sev', 'Severity')}
        ${menu('ff-x', 'Exploit')}
        ${menu('ff-tri', 'Status')}
        ${menu('ff-proj', 'Project')}
        ${menu('ff-eco', 'Ecosystem')}
        <button type="button" class="fx-reset" data-reset="ff" id="ff-reset" hidden>Reset</button>
        <span class="spacer"></span>
        <label class="fx-chip fx-select">Group <select id="ff-group" aria-label="Group findings"><option value="">None</option><option value="package">Package upgrade</option></select></label>
        <label class="fx-chip fx-select">Sort <select id="ff-sort" aria-label="Sort findings"><option value="priority">Priority</option><option value="age">Open longest</option><option value="projects">Most projects</option></select></label>
        <button type="button" class="fx-chip" id="ff-vex" title="Your decisions as an OpenVEX document, for scanners that read VEX">Export VEX</button>
      </div>
      <div class="showing fx-showing" id="ff-showing"></div>
      <div class="fq" id="ff-queue" hidden>
        <div class="fx-card">
          <div class="fx-scroll"><table class="t ws-table fq-table">
            <thead><tr><th class="r c-rank">#</th><th>Upgrade</th><th class="c-fixes">Fixes</th><th>Why it ranks here</th><th class="c-where">Where</th><th class="r c-act"><span class="sr-only">Actions</span></th></tr></thead>
            <tbody id="fq-rows"></tbody>
          </table></div>
          <div class="fq-foot" id="fq-foot"><span id="fq-foot-text"></span><span class="spacer"></span><button type="button" class="btn sm" id="fq-copy-top">Copy the top 3 as one command</button></div>
        </div>
        <div class="empty-box ws-none" id="fq-none" hidden><strong id="fq-none-text">Nothing to upgrade.</strong></div>
        <div class="pager" id="fq-pager"></div>
      </div>
      <div class="fx-split" id="ff-split">
        <div class="fx-list">
          <div class="fx-card" id="ff-wrap">
            <div class="fx-scroll" id="ff-list"></div>
            <div class="fx-bulk" id="ff-bulk" role="toolbar" aria-label="Selected findings" hidden>
              <strong id="ff-bulk-n"></strong><span class="fx-sep"></span>
              <span class="fx-bulk-acts" id="ff-bulk-acts"></span>
              <span class="spacer"></span>
              <button type="button" class="fx-bulk-clear" id="ff-bulk-clear">Clear</button>
            </div>
            <div class="fx-foot" id="ff-foot">
              <span id="ff-foot-text"></span><span class="spacer"></span>
              <span class="fx-keys"><span><kbd>J</kbd> <kbd>K</kbd> move</span><span><kbd>X</kbd> select</span><span><kbd>1</kbd>–<kbd>4</kbd> decide</span><span><kbd>⌘</kbd> <kbd>↵</kbd> save and next</span><span><kbd>Esc</kbd> close</span></span>
            </div>
          </div>
          <div class="empty-box ws-none" id="ff-none" hidden><strong id="ff-none-text">No findings match these filters.</strong><p><button type="button" class="filter-more" data-reset="ff">Reset filters</button></p></div>
          <div class="pager" id="ff-pager"></div>
        </div>
        <aside class="fx-panel" id="ff-panel" aria-label="Finding detail" hidden></aside>
      </div>
      <div class="fx-menu-pop" id="ff-rowmenu" role="menu" hidden></div>
    </section>`;
}

function projectsView() {
  return `<section class="ws-view" id="view-projects" aria-label="Projects" hidden>
      <div class="ws-toolbar">
        <div class="seg" id="pp-status" role="group" aria-label="Status"><button type="button" data-status="all">All</button><button type="button" data-status="exposed">Exposed</button><button type="button" data-status="clean">Clean</button><button type="button" data-status="stale">Not scanned in 14 days</button><button type="button" data-status="watched">Watched</button><button type="button" data-status="unwatched">Not watched</button></div>
        <input class="in ws-search" id="pp-q" type="search" placeholder="Find a project" autocomplete="off" aria-label="Find a project">
      </div>
      <p class="sec-sub ws-note">A project is the name a check is saved under: the one you give on the dependency check, or the lockfile path from the CLI. Counts are open findings from its scans; a run that could not reach the advisory source changes nothing.</p>
      <div class="tablewrap scroll">
        <table class="t ws-table pp-table">
          <thead><tr>
            <th>Project</th><th>Status</th><th class="c-watch">Watching</th>
            <th class="r sevh" title="Critical">Crit</th><th class="r sevh" title="High">High</th><th class="r sevh c-ml" title="Medium">Med</th><th class="r sevh c-ml" title="Low">Low</th>
            <th class="r c-x">Exploitable</th><th class="r c-age">Oldest open</th><th class="c-trend">Trend</th><th>Last scan</th><th class="r c-count">Scans</th><th class="r c-act"><span class="sr-only">Actions</span></th>
          </tr></thead>
          <tbody id="pp-rows"></tbody>
        </table>
      </div>
      <div class="empty-box ws-none" id="pp-none" hidden><strong>No projects match.</strong></div>
      <section class="card pp-mon" id="monitoring" aria-labelledby="pp-mon-title">
        <div class="pp-mon-head">
          <div><h2 class="sec-title" id="pp-mon-title">Monitoring</h2>
          <p class="sec-sub">What checks your projects when nobody opens them.</p></div>
          <span class="pill sm" id="pp-mon-plan"></span>
        </div>
        <div class="pp-mon-rows" id="pp-mon-rows"></div>
      </section>
    </section>`;
}

function scansView() {
  return `<section class="ws-view" id="view-scans" aria-label="Scans" hidden>
      <div class="split ws-split">
        <aside class="side filters" id="sf" aria-label="Filters">
          ${filtersHead('sf')}
          <div class="filters-body" id="sf-body">
          <div class="filter-group"><label class="lbl" for="f-q">Search</label><input class="in" id="f-q" type="search" placeholder="File, key or ecosystem" autocomplete="off"></div>
          <div class="filter-group">
            <div class="lbl">Period</div>
            <div class="seg" id="f-range" role="group" aria-label="Period">
              <button type="button" data-range="1">24h</button><button type="button" data-range="7">7d</button><button type="button" data-range="30">30d</button><button type="button" data-range="all">All</button>
            </div>
          </div>
          <div class="filter-group"><div class="lbl">Result</div><div id="f-findings"></div></div>
          <div class="filter-group"><div class="lbl">Source</div><div id="f-source"></div></div>
          <div class="filter-group"><div class="lbl">API key</div><div id="f-key"></div></div>
          <div class="filter-group"><div class="lbl">Ecosystem</div><div id="f-eco"></div></div>
          </div>
        </aside>

        <div class="main-col">
          <div class="showing" id="scans-showing"></div>
          <div class="scans-bulk" id="scans-bulk" hidden>
            <span id="bulk-count"></span>
            <span class="spacer"></span>
            <button type="button" class="btn2 sm" id="bulk-export">${ICON_DOWNLOAD}Export selected</button>
            <button type="button" class="btn2 sm danger" id="bulk-delete">Delete selected</button>
            <button type="button" class="btn2 sm" id="bulk-clear">Cancel</button>
          </div>
          <div class="tablewrap scroll">
            <table class="t ws-table scans-table">
              <thead><tr>
                <th class="c-check"><input type="checkbox" id="sel-all" aria-label="Select every scan on this page"></th>
                <th><button type="button" class="sort" data-sort="created_at" aria-sort="descending">When</button></th>
                <th>Project</th>
                <th class="c-src">Source</th>
                <th class="r c-pkgs"><button type="button" class="sort" data-sort="checked">Packages</button></th>
                <th><button type="button" class="sort" data-sort="risk">Result</button></th>
                <th class="c-change">Change</th>
              </tr></thead>
              <tbody id="scan-rows"></tbody>
            </table>
          </div>
          <div class="empty-box ws-none" id="scans-none" hidden><strong>No scans match these filters.</strong><p><button type="button" class="filter-more" data-reset="sf">Reset filters</button></p></div>
          <div class="pager" id="scans-pager"></div>
          <div class="scans-foot">
            <p class="small faint">Deleting a scan removes it from every view here, including the findings it saw.</p>
            <button type="button" class="btn2 sm danger" id="scans-wipe">Delete all scans</button>
          </div>
        </div>
      </div>
    </section>`;
}

function listBody() {
  return `<div class="ws">
  ${rail('overview')}
  <div class="ws-main">
    <div class="ws-head">
      <div>
        <h1 class="page-title" id="ws-title">Overview</h1>
        <p class="page-sub" id="ws-sub">What is exposed across every lockfile you check, and how it is moving.</p>
      </div>
      <div class="page-actions">
        <div class="seg" id="ws-period" role="group" aria-label="Period" hidden><button type="button" data-period="7">7d</button><button type="button" data-period="30">30d</button><button type="button" data-period="90">90d</button></div>
        <div class="scans-export" id="scans-export" hidden>
          <button type="button" class="btn2 sm" data-export="csv">${ICON_DOWNLOAD}CSV</button>
          <button type="button" class="btn2 sm" data-export="json">${ICON_DOWNLOAD}JSON</button>
        </div>
        <a class="btn sm" href="/scans/new">${ICON_PLUS}Add project</a>
      </div>
    </div>

    ${gate}
    ${loading}
    <div class="notices" id="scans-notices"></div>

    <div id="scans-app" data-when="in" hidden>
      ${overviewView()}
      ${findingsView()}
      ${projectsView()}
      ${scansView()}
    </div>

    <div class="scans-empty" id="scans-empty" data-when="in" hidden>
      <section class="ob-welcome card">
        <div class="ob-welcome-head">
          <span class="lbl">Get started</span>
          <h2>Add your first project</h2>
          <p>Bring in a lockfile and this dashboard ranks what is in it by whether anyone can exploit it. Each later check of the same project is compared with the last, so you see what is new and what got fixed.</p>
        </div>
        <div class="ob-welcome-grid">
          <a class="ob-welcome-card is-primary" href="/scans/new#github">
            <span class="ob-badge">Recommended</span>
            <strong>Connect GitHub Actions</strong>
            <span>Checks every push and pull request. The project is named after the repository.</span>
            <span class="ob-welcome-go">Set up in 2 minutes →</span>
          </a>
          <a class="ob-welcome-card" href="/scans/new#ci">
            <strong>Other CI or a terminal</strong>
            <span>GitLab, Bitbucket, CircleCI, Jenkins or any shell, through one command.</span>
            <span class="ob-welcome-go">Get the snippet →</span>
          </a>
          <a class="ob-welcome-card" href="/scans/new#upload">
            <strong>Upload a lockfile</strong>
            <span>A one-off check in the browser, nothing to install.</span>
            <span class="ob-welcome-go">Check one now →</span>
          </a>
        </div>
        <ol class="ob-welcome-steps" aria-label="What happens next">
          <li><b>1</b> Add a project</li><li><b>2</b> See what is exploitable, ranked</li><li><b>3</b> Fix, re-run, and watch it close</li>
        </ol>
      </section>
    </div>
  </div>
  </div>`;
}

function detailBody(id) {
  return `<div class="ws">
  ${rail('scans')}
  <div class="ws-main">
  <nav class="crumbs" aria-label="Breadcrumb"><a href="/scans?view=scans">Scans</a><span>/</span><span id="scan-crumb">Scan</span></nav>
  <div class="page-head">
    <div>
      <h1 class="page-title scan-title" id="scan-title">Scan</h1>
      <p class="page-sub" id="scan-sub"></p>
    </div>
    <div class="page-actions" id="scan-actions" hidden>
      <div class="seg scan-nav" role="group" aria-label="Other scans of this project">
        <a id="scan-older" aria-disabled="true">← Older</a><a id="scan-newer" aria-disabled="true">Newer →</a>
      </div>
      <button type="button" class="btn2 sm" id="scan-json">${ICON_DOWNLOAD}JSON</button>
      <button type="button" class="btn2 sm danger" id="scan-delete">Delete</button>
    </div>
  </div>

  ${gate}
  ${loading}
  <div class="notices" id="scans-notices"></div>

  <div id="scan-app" data-scan-id="${escapeHtml(id)}" data-when="in" hidden>
    <section class="stats" id="scan-kpis" style="--cols:5" aria-label="Summary"></section>
    <div class="split wide-gap">
      <div class="main-col">
        <section class="card scan-diff" id="scan-diff" hidden></section>
        <div class="scan-notes" id="scan-notes"></div>
        <section class="dep-results scan-result" id="scan-result"></section>
      </div>
      <aside class="side right" aria-label="Scan details">
        <section class="card card-pad">
          <div class="lbl">Details</div>
          <div id="scan-meta"></div>
        </section>
        <section class="card card-pad" id="scan-history-card" hidden>
          <div class="lbl">This project</div>
          <div class="scan-spark" id="scan-spark"></div>
          <div id="scan-runs"></div>
          <a class="small" id="scan-project-link" href="/scans">All scans of this project →</a>
        </section>
      </aside>
    </div>
  </div>

  <div class="empty-box" id="scan-missing" hidden>
    <strong>That scan does not exist</strong>
    <p>It may have been deleted, or it belongs to another account. <a href="/scans">Back to your scans</a></p>
  </div>
  </div>
  </div>`;
}

/**
 * @param {object} p
 * @param {'list'|'detail'} p.view
 * @param {string} [p.id]
 */
export function scansPage({ origin, view = 'list', id = '', assetVersion }) {
  const detail = view === 'detail';
  const body = `<div class="scans-page" data-view="${detail ? 'detail' : 'list'}">
  ${detail ? detailBody(id) : listBody()}
  </div>
  ${sessionHead(config.supabaseUrl, assetVersion)}
  <script src="/assets/scans.js?v=${escapeHtml(assetVersion)}" type="module"></script>`;

  return layout({
    title: detail ? 'Scan | cvefeed' : 'Scans | cvefeed',
    description: 'Your dependency-check history: what is exposed across your lockfiles, and what changed between scans.',
    canonical: `${origin}${detail ? `/scans/${id}` : '/scans'}`,
    body,
    // Scans has its own link in the account corner; no section is current.
    current: '/scans',
    noindex: true,
    width: 'wide',
    assetVersion,
  });
}

export default { scansPage };
