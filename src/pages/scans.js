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

const CLIENT_REPO = 'https://github.com/d0gra/cvefeed-client';

const icon = (d, size = 15) => `<svg width="${size}" height="${size}" viewBox="0 0 16 16" aria-hidden="true">${d}</svg>`;
const ICON_DOWNLOAD = icon('<path d="M8 2v8m0 0l-3-3m3 3l3-3M3 13h10" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>', 13);
const ICON_PLUS = icon('<path d="M8 3v10M3 8h10" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>', 13);
const NAV_ICON = {
  overview: icon('<rect x="2" y="2" width="5" height="5" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.4"/><rect x="9" y="2" width="5" height="8" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.4"/><rect x="2" y="9" width="5" height="5" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.4"/><rect x="9" y="12" width="5" height="2" rx="1" fill="none" stroke="currentColor" stroke-width="1.4"/>'),
  findings: icon('<path d="M8 1.8l5.2 2v3.9c0 3.1-2.2 5.6-5.2 6.5-3-.9-5.2-3.4-5.2-6.5V3.8z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><path d="M8 5v3.2M8 10.6v.1" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>'),
  projects: icon('<path d="M2 4.5A1.5 1.5 0 0 1 3.5 3h3l1.5 1.5h4.5A1.5 1.5 0 0 1 14 6v5.5a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 2 11.5z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/>'),
  scans: icon('<path d="M2 8h2.5l1.5-4 3 8 1.5-4H14" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>'),
  check: icon('<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M8 5.2v5.6M5.2 8h5.6" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>'),
  key: icon('<circle cx="5.5" cy="10.5" r="3" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M7.7 8.3L13.5 2.5M11.5 4.5l1.8 1.8" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>'),
  ci: icon('<path d="M5 4L1.8 8 5 12M11 4l3.2 4L11 12M9.3 2.8L6.7 13.2" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>'),
};

/** The workspace's own navigation, the same on every scans page. */
function rail(active) {
  const item = (view, label, href) => `<a class="ws-link" href="${href}" data-view="${view}"${active === view ? ' aria-current="page"' : ''}>${NAV_ICON[view]}<span>${label}</span><span class="n" id="n-${view}"></span></a>`;
  return `<aside class="ws-rail" aria-label="Scans workspace">
    <div class="ws-rail-title"><span class="lbl">Dependency security</span></div>
    <nav class="ws-nav" aria-label="Views">
      ${item('overview', 'Overview', '/scans')}
      ${item('findings', 'Findings', '/scans?view=findings')}
      ${item('projects', 'Projects', '/scans?view=projects')}
      ${item('scans', 'Scans', '/scans?view=scans')}
    </nav>
    <div class="ws-rail-sec">
      <div class="lbl">Run checks</div>
      <nav class="ws-nav" aria-label="Run checks">
        <a class="ws-link" href="/dependencies">${NAV_ICON.check}<span>New check</span></a>
        <a class="ws-link" href="/mcp?show=keys">${NAV_ICON.key}<span>API keys</span></a>
        <a class="ws-link" href="${CLIENT_REPO}" rel="noopener">${NAV_ICON.ci}<span>CLI &amp; GitHub Action</span></a>
      </nav>
    </div>
    <p class="ws-rail-foot">Findings only, never your lockfile. The newest ${escapeHtml(String(config.scanHistoryKeep))} scans are kept.</p>
  </aside>`;
}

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
      <p><button type="button" class="btn sm" id="scans-signin">Sign in with GitHub</button></p>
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
  return `<section class="ws-view" id="view-findings" aria-label="Findings" hidden>
      <div class="split ws-split">
        <aside class="side filters" id="ff" aria-label="Filters">
          ${filtersHead('ff')}
          <div class="filters-body" id="ff-body">
            <div class="filter-group"><label class="lbl" for="ff-q">Search</label><input class="in" id="ff-q" type="search" placeholder="Package or advisory" autocomplete="off"></div>
            <div class="filter-group"><div class="lbl">Severity</div><div id="ff-sev"></div></div>
            <div class="filter-group"><div class="lbl">Exploit</div><div id="ff-x"></div></div>
            <div class="filter-group"><div class="lbl">Ecosystem</div><div id="ff-eco"></div></div>
            <div class="filter-group"><div class="lbl">Project</div><div id="ff-proj"></div></div>
          </div>
        </aside>
        <div class="main-col">
          <div class="ws-toolbar">
            <div class="seg" id="ff-status" role="group" aria-label="Status"><button type="button" data-status="open">Open <span class="n" id="ff-n-open"></span></button><button type="button" data-status="fixed">Fixed <span class="n" id="ff-n-fixed"></span></button></div>
            <div class="showing" id="ff-showing"></div>
          </div>
          <div class="tablewrap scroll" id="ff-wrap">
            <table class="t ws-table ff-table">
              <thead id="ff-head"></thead>
              <tbody id="ff-rows"></tbody>
            </table>
          </div>
          <div class="empty-box ws-none" id="ff-none" hidden><strong id="ff-none-text">No findings match these filters.</strong><p><button type="button" class="filter-more" data-reset="ff">Reset filters</button></p></div>
          <div class="pager" id="ff-pager"></div>
        </div>
      </div>
    </section>`;
}

function projectsView() {
  return `<section class="ws-view" id="view-projects" aria-label="Projects" hidden>
      <div class="ws-toolbar">
        <div class="seg" id="pp-status" role="group" aria-label="Status"><button type="button" data-status="all">All</button><button type="button" data-status="exposed">Exposed</button><button type="button" data-status="clean">Clean</button><button type="button" data-status="stale">Not scanned in 14 days</button></div>
        <input class="in ws-search" id="pp-q" type="search" placeholder="Find a project" autocomplete="off" aria-label="Find a project">
      </div>
      <p class="sec-sub ws-note">A project is one lockfile path. Counts are open findings from its scans; a run that could not reach the advisory source changes nothing.</p>
      <div class="tablewrap scroll">
        <table class="t ws-table pp-table">
          <thead><tr>
            <th>Project</th><th>Status</th>
            <th class="r sevh" title="Critical">Crit</th><th class="r sevh" title="High">High</th><th class="r sevh c-ml" title="Medium">Med</th><th class="r sevh c-ml" title="Low">Low</th>
            <th class="r c-x">Exploitable</th><th class="r c-age">Oldest open</th><th class="c-trend">Trend</th><th>Last scan</th><th class="r c-count">Scans</th>
          </tr></thead>
          <tbody id="pp-rows"></tbody>
        </table>
      </div>
      <div class="empty-box ws-none" id="pp-none" hidden><strong>No projects match.</strong></div>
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
        <a class="btn sm" href="/dependencies">${ICON_PLUS}New check</a>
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
      <div class="empty-box">
        <strong>No scans yet</strong>
        <p>Run your first check and it will appear here. Every later run of the same lockfile is compared with it, so you can see what is new and what got fixed.</p>
        <p class="scans-empty-actions"><a class="btn sm" href="/dependencies">Check a lockfile</a>
          <a class="btn2 sm" href="${CLIENT_REPO}" rel="noopener">Add it to CI</a></p>
      </div>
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
