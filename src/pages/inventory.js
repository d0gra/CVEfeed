/**
 * /scans/inventory: every dependency in use across your projects.
 *
 * Built from the package list each check keeps once the account has turned
 * the inventory on - off by default, because a full list of someone's
 * dependencies is more than "findings only", and that is their call. The
 * frame is rendered here; public/assets/inventory.js fills it.
 */
import { escapeHtml, layout } from './layout.js';
import { icon, workspaceRail } from './workspace.js';
import { sessionHead } from './signin.js';

const ICON_DOWNLOAD = icon('<path d="M8 2.5v7.5M4.8 7l3.2 3.2L11.2 7M3 13h10" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>', 14);

export function inventoryPage({ origin, assetVersion, supabaseUrl }) {
  const body = `<div class="ws">
  ${workspaceRail('inventory')}
  <div class="ws-main inv">
    <nav class="crumbs" aria-label="Breadcrumb"><a href="/scans?view=projects">Projects</a><span>/</span><span>Dependency inventory</span></nav>
    <div class="ws-head">
      <div>
        <h1 class="page-title">Dependency inventory</h1>
        <p class="page-sub">Every package your projects use, from the newest check of each: which versions are in use, where, and which of them are vulnerable.</p>
      </div>
    </div>

    <section class="scans-gate" data-when="out">
      <div class="empty-box">
        <strong>Sign in to see your dependencies</strong>
        <p class="scans-gate-note" id="inv-gate-note" role="status" hidden></p>
        <p>Free with a GitHub account. The inventory is built from your own checks and only you can see it.</p>
        <p><button type="button" class="btn sm" id="inv-signin">Sign in with GitHub</button></p>
      </div>
    </section>

    <div data-when="in">
      <div class="inv-loading" id="inv-loading" role="status" aria-label="Loading your dependencies">
        <div class="stats" style="--cols:5">${'<div class="stat"><div class="skel"></div><div class="skel w60"></div></div>'.repeat(5)}</div>
        <div class="card card-pad inv-skel"><div class="skel"></div><div class="skel w60"></div><div class="skel-block"></div></div>
      </div>

      <p class="dep-error" id="inv-error" role="alert" hidden></p>

      <section class="card inv-optin" id="inv-off" hidden aria-labelledby="inv-off-title">
        <div class="inv-optin-icon" aria-hidden="true">${icon('<rect x="2.5" y="2" width="11" height="12" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M5 5.5h6M5 8h6M5 10.5h3.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>', 22)}</div>
        <div class="inv-optin-body">
          <h2 class="sec-title" id="inv-off-title">Keep a list of your dependencies</h2>
          <p>Today each check keeps its findings only. Turn this on and, from your next check, each one also keeps the
          <strong>name and version of every package it covered</strong>, so this page can show everything your projects use,
          where each version is in use, and where versions have drifted apart.</p>
          <ul class="inv-points">
            <li>Never the lockfile itself: ecosystem, name and version, nothing else from it.</li>
            <li>Visible only to you, and deleted with the check it came from.</li>
            <li>Turn it off at any time, and every list kept so far is deleted with it.</li>
          </ul>
          <div class="inv-optin-actions">
            <button type="button" class="btn sm" id="inv-enable">Turn on the inventory</button>
            <span class="small faint" id="inv-enable-msg" role="status"></span>
          </div>
        </div>
      </section>

      <div id="inv-on" hidden>
        <section class="stats inv-kpis" id="inv-kpis" style="--cols:5" aria-label="Summary"></section>

        <section class="card inv-empty" id="inv-empty" hidden>
          <div class="ob-wait"><span class="ob-pulse" aria-hidden="true"></span><span>The inventory is on. It fills in as your projects are checked.</span></div>
          <p>Each project appears after its next check: the next CI run, or an upload in the browser. Checks from before you turned it on kept no list.</p>
          <p class="inv-empty-actions"><a class="btn sm" href="/scans/new#upload">Check a lockfile now</a><a class="btn2 sm" href="/scans/new#github">Set up CI</a></p>
        </section>

        <div id="inv-table-wrap" hidden>
          <div class="ws-toolbar inv-toolbar">
            <div class="seg" id="inv-status" role="group" aria-label="Show">
              <button type="button" data-status="all" aria-pressed="true">All <span class="n" id="inv-n-all"></span></button>
              <button type="button" data-status="vulnerable" aria-pressed="false">Vulnerable <span class="n" id="inv-n-vulnerable"></span></button>
              <button type="button" data-status="exploitable" aria-pressed="false">Exploitable <span class="n" id="inv-n-exploitable"></span></button>
              <button type="button" data-status="drift" aria-pressed="false">Several versions <span class="n" id="inv-n-drift"></span></button>
            </div>
            <input class="in ws-search" id="inv-q" type="search" placeholder="Find a package" autocomplete="off" aria-label="Find a package">
            <button type="button" class="btn2 sm" id="inv-export" hidden>${ICON_DOWNLOAD}Export CSV</button>
          </div>
          <div class="inv-subbar">
            <div class="showing" id="inv-showing" role="status"></div>
            <p class="small faint inv-rel-note" id="inv-rel-note" hidden>Direct or transitive shows from each project's next check.</p>
            <select class="in inv-select" id="inv-rel" aria-label="Direct or transitive"><option value="">Direct and transitive</option><option value="direct">Direct only</option><option value="transitive">Transitive only</option></select>
            <select class="in inv-select" id="inv-eco" aria-label="Ecosystem"><option value="">All ecosystems</option></select>
            <select class="in inv-select" id="inv-project" aria-label="Project"><option value="">All projects</option></select>
          </div>
          <div class="tablewrap scroll">
            <table class="t ws-table inv-table">
              <thead><tr>
                <th>Package</th>
                <th class="c-eco">Ecosystem</th>
                <th>Versions in use</th>
                <th>Used by</th>
                <th>Status</th>
              </tr></thead>
              <tbody id="inv-rows"></tbody>
            </table>
          </div>
          <div class="empty-box ws-none" id="inv-none" hidden><strong>No packages match.</strong><p><button type="button" class="filter-more" id="inv-reset">Reset filters</button></p></div>
          <p class="inv-more-wrap"><button type="button" class="btn2 sm" id="inv-more" hidden>Show more</button></p>
        </div>

        <p class="sec-sub inv-missing" id="inv-missing" hidden></p>

        <div class="scans-foot inv-foot">
          <p class="small faint" id="inv-sources"></p>
          <button type="button" class="btn2 sm danger" id="inv-disable">Turn off and delete the lists</button>
        </div>
      </div>
    </div>
  </div>
</div>
  ${sessionHead(supabaseUrl, assetVersion)}
  <script src="/assets/inventory.js?v=${escapeHtml(assetVersion)}" defer></script>`;

  return layout({
    title: 'Dependency inventory | cvefeed',
    description: 'Every dependency in use across your projects, with the versions in use and which are vulnerable.',
    canonical: `${origin}/scans/inventory`,
    body,
    current: '/scans',
    noindex: true,
    width: 'wide',
    assetVersion,
  });
}

export default { inventoryPage };
