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
import { pageHead } from './rows.js';
import { sessionHead } from './signin.js';
import config from '../config.js';

const CLIENT_REPO = 'https://github.com/d0gra/cvefeed-client';

const ICON_DOWNLOAD = `<svg width="13" height="13" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 2v8m0 0l-3-3m3 3l3-3M3 13h10" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg>`;
const ICON_PLUS = `<svg width="13" height="13" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 3v10M3 8h10" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/></svg>`;

/** Shown to a signed-out visitor, and to anyone while the session is checked. */
const gate = `<section class="scans-gate" id="scans-gate" hidden>
    <div class="empty-box">
      <strong>Sign in to see your scans</strong>
      <p>Every dependency check you run — in the browser, from the CLI, in CI or from an agent — is kept here,
      with what it found and what changed since the last run.</p>
      <p><button type="button" class="btn sm" id="scans-signin">Sign in with GitHub</button></p>
    </div>
  </section>`;

const loading = `<div class="scans-loading" id="scans-loading" role="status">
    <div class="stats" style="--cols:5">${'<div class="stat"><div class="skel"></div><div class="skel w60"></div></div>'.repeat(5)}</div>
  </div>`;

function listBody() {
  return `${pageHead({
    crumbs: [['Dependencies', '/dependencies'], ['Scans']],
    title: 'Scans',
    sub: 'Every dependency check on your account — from the browser, the CLI, CI and your agents — with what is exposed now and how it changed.',
    actions: `<div class="scans-export" id="scans-export" hidden>
        <button type="button" class="btn2 sm" data-export="csv">${ICON_DOWNLOAD}CSV</button>
        <button type="button" class="btn2 sm" data-export="json">${ICON_DOWNLOAD}JSON</button>
      </div>
      <a class="btn sm" href="/dependencies">${ICON_PLUS}New check</a>`,
  })}

  ${gate}
  ${loading}
  <div class="notices" id="scans-notices"></div>

  <div id="scans-app" hidden>
    <section class="stats" id="scans-kpis" style="--cols:5" aria-label="Summary"></section>

    <section class="card card-pad scans-activity" aria-labelledby="activity-title">
      <div class="sec-head">
        <div>
          <h2 class="sec-title" id="activity-title">Activity</h2>
          <p class="sec-sub">Scans per day over the last 30 days, by the worst thing each one found.</p>
        </div>
        <div class="scans-legend" aria-hidden="true">
          <span><i class="swatch" style="background:var(--crit)"></i>Exploitable</span>
          <span><i class="swatch" style="background:var(--high)"></i>Vulnerable</span>
          <span><i class="swatch" style="background:var(--low)"></i>Clean</span>
          <span><i class="swatch" style="background:var(--med)"></i>Incomplete</span>
        </div>
      </div>
      <div class="scans-chart" id="scans-chart"></div>
    </section>

    <div class="list-bar scans-tabs">
      <div class="tabs" role="tablist" aria-label="View">
        <button type="button" role="tab" id="tab-projects" aria-controls="view-projects" aria-selected="true">Projects <span class="n" id="n-projects"></span></button>
        <button type="button" role="tab" id="tab-scans" aria-controls="view-scans" aria-selected="false">All scans <span class="n" id="n-scans"></span></button>
      </div>
    </div>

    <section id="view-projects" role="tabpanel" aria-labelledby="tab-projects">
      <p class="sec-sub scans-view-note">One row per lockfile, from its most recent scan. A project is the file path the scan was run on.</p>
      <div class="tablewrap scroll">
        <table class="t scans-table">
          <thead><tr>
            <th>Project</th><th>Latest findings</th><th class="c-trend">Trend</th><th class="c-change">Change</th><th class="r c-count">Scans</th><th>Last run</th>
          </tr></thead>
          <tbody id="project-rows"></tbody>
        </table>
      </div>
    </section>

    <section id="view-scans" role="tabpanel" aria-labelledby="tab-scans" hidden>
      <div class="split">
        <aside class="side filters" id="scans-filters" aria-label="Filters">
          <div class="filters-head"><span>Filters</span><button type="button" class="filters-toggle" id="filters-toggle" aria-expanded="false" aria-controls="filters-body">Filters<span class="filters-count" id="filters-count"></span></button><button type="button" id="f-reset">Reset</button></div>
          <div class="filters-body" id="filters-body">
          <div class="filter-group">
            <label class="lbl" for="f-q">Search</label>
            <input class="in" id="f-q" type="search" placeholder="File, key or package" autocomplete="off">
          </div>
          <div class="filter-group">
            <div class="lbl">Period</div>
            <div class="seg" id="f-range" role="group" aria-label="Period">
              <button type="button" data-range="1">24h</button><button type="button" data-range="7">7d</button><button type="button" data-range="30">30d</button><button type="button" data-range="all">All</button>
            </div>
          </div>
          <div class="filter-group"><div class="lbl">Findings</div><div id="f-findings"></div></div>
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
            <table class="t scans-table">
              <thead><tr>
                <th class="c-check"><input type="checkbox" id="sel-all" aria-label="Select every scan on this page"></th>
                <th><button type="button" class="sort" data-sort="created_at" aria-sort="descending">When</button></th>
                <th>Project</th>
                <th class="c-src">Source</th>
                <th class="r c-pkgs"><button type="button" class="sort" data-sort="checked">Packages</button></th>
                <th><button type="button" class="sort" data-sort="risk">Findings</button></th>
                <th class="c-change">Change</th>
              </tr></thead>
              <tbody id="scan-rows"></tbody>
            </table>
          </div>
          <div class="empty-box scans-none" id="scans-none" hidden><strong>No scans match these filters.</strong><p><button type="button" class="filter-more" id="f-reset-2">Reset filters</button></p></div>
          <div class="pager" id="scans-pager"></div>
        </div>
      </div>
    </section>

    <section class="scans-foot">
      <p class="small faint">History keeps findings only — never your lockfile, and never the packages that came back clean.
        The newest ${escapeHtml(String(config.scanHistoryKeep))} scans are kept. Run checks from the
        <a href="/dependencies">browser</a>, the <a href="${CLIENT_REPO}" rel="noopener">CLI or GitHub Action</a>, or an
        <a href="/mcp?show=keys">API key</a>.</p>
      <button type="button" class="btn2 sm danger" id="scans-wipe">Delete all scans</button>
    </section>
  </div>

  <div class="scans-empty" id="scans-empty" hidden>
    <div class="empty-box">
      <strong>No scans yet</strong>
      <p>Run your first check and it will appear here, with every later run of the same lockfile compared against it.</p>
      <p class="scans-empty-actions"><a class="btn sm" href="/dependencies">Check a lockfile</a>
        <a class="btn2 sm" href="/mcp?show=keys">Get an API key for CI</a></p>
    </div>
  </div>`;
}

function detailBody(id) {
  return `<nav class="crumbs" aria-label="Breadcrumb"><a href="/dependencies">Dependencies</a><span>/</span><a href="/scans">Scans</a><span>/</span><span id="scan-crumb">Scan</span></nav>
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

  <div id="scan-app" data-scan-id="${escapeHtml(id)}" hidden>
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
    current: '/dependencies',
    noindex: true,
    assetVersion,
  });
}

export default { scansPage };
