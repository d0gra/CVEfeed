/**
 * Your account: /account (who you are and what you have left this hour) and
 * /account/keys (the keys for the CLI, CI and agents with no browser).
 *
 * Both sit in the signed-in workspace, beside Scans, under one sidebar. The
 * data is private, so the server renders the frame and /assets/account.js
 * fills it from /account/api/me with the signed-in session. data-when on each
 * block, keyed to data-auth on <html>, picks the signed-in or signed-out
 * frame before the first paint.
 */
import { escapeHtml, layout } from './layout.js';
import { sessionHead } from './signin.js';
import { mcpEndpoint } from './agents.js';
import { CLIENT_REPO, workspaceRail } from './workspace.js';
import { alertsActions, alertsBody } from './alerts.js';

const VIEWS = {
  account: {
    title: 'Usage & profile',
    sub: 'Who you are signed in as, and what your account has left this hour across MCP calls, dependency checks and web research.',
    doc: 'Account | cvefeed',
  },
  alerts: {
    title: 'Alerts',
    sub: 'Hear about it when something you run is exploited in the wild, gets a public exploit or climbs in EPSS: in Slack, Microsoft Teams or your own signed endpoint. Checked every hour.',
    doc: 'Alerts | cvefeed',
  },
  keys: {
    title: 'API keys',
    sub: 'For the CLI and GitHub Action, CI, and agents that cannot open a browser. A key draws on your account’s allowance: a second way in, not a second budget.',
    doc: 'API keys | cvefeed',
  },
};

const gate = (view) => `<section class="scans-gate" data-when="out">
    <div class="empty-box">
      <strong>Sign in to ${view === 'keys' ? 'manage your API keys' : view === 'alerts' ? 'set up alerts' : 'see your account'}</strong>
      <p class="scans-gate-note" id="acct-gate-note" role="status" hidden></p>
      <p>Sign in with GitHub: ${view === 'keys' ? 'keys for the CLI, CI and headless agents, drawing on your own allowance.' : 'your allowance, your API keys and every dependency check you run, in one place.'}</p>
      <p><button type="button" class="btn sm" id="acct-signin">Sign in</button></p>
    </div>
  </section>`;

const skeleton = (view) => `<div class="acct-skeleton" id="acct-loading" data-when="in" role="status" aria-label="Loading your account">
    ${
      view !== 'account'
        ? `<div class="card card-pad"><div class="skel" style="width:40%"></div><div class="skel w60"></div><div class="skel-block" style="height:90px"></div></div>`
        : `<div class="acct-grid"><div class="card card-pad"><div class="skel" style="width:50%"></div><div class="skel w60"></div></div><div class="card card-pad"><div class="skel" style="width:40%"></div>${'<div class="skel" style="margin-top:18px"></div><div class="skel w60"></div>'.repeat(3)}</div></div>`
    }
  </div>
  <div class="empty-box acct-error" id="acct-error" data-when="in" role="alert" hidden>
    <strong id="acct-error-text">Your account could not be loaded.</strong>
    <p><button type="button" class="btn2 sm" id="acct-retry">Try again</button></p>
  </div>`;

function overviewBody() {
  return `<div id="acct-app" data-when="in" hidden>
    <div class="acct-grid">
      <section class="card card-pad acct-profile" aria-labelledby="acct-profile-title">
        <h2 class="lbl" id="acct-profile-title">Profile</h2>
        <div class="acct-who">
          <span class="acct-avatar" id="acct-avatar" aria-hidden="true"></span>
          <div>
            <div class="acct-email" id="acct-email"></div>
            <div class="acct-meta">Signed in · <span class="pill sm" id="acct-plan"></span> <span class="pill sm" id="acct-tier"></span></div>
          </div>
        </div>
        <div class="acct-actions">
          <a class="btn2 sm" href="/account/keys">Manage API keys</a>
          <a class="btn2 sm" href="/pricing" id="acct-upgrade" hidden>Get Enterprise</a>
          <a class="btn2 sm" href="#" id="acct-admin" rel="nofollow" hidden>Admin dashboard</a>
          <button type="button" class="btn2 sm" id="acct-signout">Sign out</button>
        </div>
      </section>

      <section class="card card-pad" aria-labelledby="acct-usage-title">
        <div class="acct-card-head">
          <h2 class="lbl" id="acct-usage-title">This hour</h2>
          <span class="acct-hint">Allowances reset every hour</span>
        </div>
        <div class="budgets" id="acct-budgets"></div>
      </section>
    </div>

    <div class="acct-grid acct-links">
      <a class="card card-pad acct-link-card" href="/account/keys">
        <span class="lbl">API keys</span>
        <strong id="acct-keys-summary">–</strong>
        <span>For the CLI, CI and headless agents →</span>
      </a>
      <a class="card card-pad acct-link-card" href="/scans">
        <span class="lbl">Scans</span>
        <strong>Your dependency history</strong>
        <span>Findings across every lockfile you check →</span>
      </a>
      <a class="card card-pad acct-link-card" href="/account/alerts">
        <span class="lbl">Alerts</span>
        <strong id="acct-alerts-summary">Slack, Teams, webhooks</strong>
        <span>Hear about new findings as they land →</span>
      </a>
      <a class="card card-pad acct-link-card" href="/mcp">
        <span class="lbl">AI agents</span>
        <strong>Connect over MCP</strong>
        <span>VS Code, Cursor, Claude, Codex →</span>
      </a>
    </div>


  </div>`;
}

function keysBody(endpoint, origin) {
  return `<div id="acct-app" data-when="in" hidden>
    <section class="keys-card acct-keys" id="keys" aria-label="API keys"
      data-endpoint="${escapeHtml(endpoint)}" data-api="${escapeHtml(origin)}">
      <header class="keys-head">
        <div>
          <h2>Create a key</h2>
          <p>Name it after where it runs. It is shown once, so copy it straight into the secret store that will use it.</p>
        </div>
        <span class="keys-count" id="keys-count" aria-live="polite"></span>
      </header>

      <form class="key-create" id="key-form" novalidate>
        <label class="sr-only" for="key-label">Key name</label>
        <input id="key-label" class="in" name="label" type="text" maxlength="60" required autocomplete="off"
          spellcheck="false" placeholder="e.g. github-actions">
        <button type="submit" class="btn" id="key-create">Create key</button>
      </form>
      <p class="key-msg" id="key-msg" role="status" aria-live="polite"></p>

      <div class="key-reveal" id="key-new" data-clarity-mask="true" hidden>
        <div class="key-reveal-head">
          <strong>Copy <span id="key-new-name"></span> now</strong>
          <span>It is shown once. Only a hash is stored, so it cannot be shown again.</span>
        </div>
        <div class="copy-row">
          <code id="key-new-value"></code>
          <button type="button" class="copy-btn" data-copy-from="key-new-value" aria-label="Copy the key">Copy key</button>
        </div>
        <div class="key-uses">
          <div class="key-use">
            <span class="key-use-label">Terminal</span>
            <pre><code id="key-use-cli"></code></pre>
            <button type="button" class="copy-btn" data-copy-from="key-use-cli" aria-label="Copy the terminal commands">Copy</button>
          </div>
          <div class="key-use">
            <span class="key-use-label">GitHub Action &middot; save the key as the repository secret <code>CVEFEED_API_KEY</code></span>
            <pre><code id="key-use-action"></code></pre>
            <button type="button" class="copy-btn" data-copy-from="key-use-action" aria-label="Copy the GitHub Action step">Copy</button>
          </div>
          <div class="key-use">
            <span class="key-use-label">MCP client with no browser</span>
            <pre><code id="key-use-mcp"></code></pre>
            <button type="button" class="copy-btn" data-copy-from="key-use-mcp" aria-label="Copy the MCP client configuration">Copy</button>
          </div>
        </div>
        <button type="button" class="btn2 sm" id="key-new-done">Done, I've saved it</button>
      </div>
    </section>

    <section class="acct-keys-list" aria-labelledby="keys-active-title">
      <div class="sec-head"><div><h2 class="sec-title" id="keys-active-title">Active keys</h2>
        <p class="sec-sub">A revoked key stops working everywhere within a minute.</p></div></div>
      <div class="tablewrap scroll" id="key-table-wrap">
        <table class="t ws-table key-table" id="key-table">
          <thead><tr><th>Name</th><th>Key</th><th>Created</th><th>Last used</th><th class="r"><span class="sr-only">Actions</span></th></tr></thead>
          <tbody id="key-rows"></tbody>
        </table>
      </div>
      <div class="empty-box" id="key-empty" hidden><strong>No keys yet</strong><p>Create one above to run the CLI or the GitHub Action.</p></div>
      <details class="key-revoked" id="key-revoked" hidden>
        <summary id="key-revoked-summary"></summary>
        <ul id="key-revoked-list"></ul>
      </details>
      <p class="ws-note sec-sub">Using a key: the <a href="${CLIENT_REPO}" rel="noopener">CLI and GitHub Action</a>,
        <code>Authorization: Bearer</code> on <a href="/dependencies">the dependency check API</a>, or an
        <a href="/mcp">MCP client</a> that cannot sign in through a browser.</p>
    </section>
  </div>`;
}

/**
 * @param {object} p
 * @param {'account'|'keys'|'alerts'} p.view
 */
export function accountPage({ origin, view = 'account', assetVersion, supabaseUrl }) {
  const v = VIEWS[view] ?? VIEWS.account;
  const body = `<div class="account-page" data-view="${view}">
  <div class="ws">
  ${workspaceRail(view)}
  <div class="ws-main">
    <div class="ws-head">
      <div>
        <h1 class="page-title">${escapeHtml(v.title)}</h1>
        <p class="page-sub">${escapeHtml(v.sub)}</p>
      </div>
      ${view === 'alerts' ? alertsActions() : ''}
    </div>
    ${gate(view)}
    ${skeleton(view)}
    <div class="notices" id="acct-notices"></div>
    ${view === 'keys' ? keysBody(mcpEndpoint(origin), origin) : view === 'alerts' ? alertsBody() : overviewBody()}
  </div>
  </div>
  </div>
  ${sessionHead(supabaseUrl, assetVersion)}
  <script src="/assets/account.js?v=${escapeHtml(assetVersion)}" defer></script>
  ${view === 'alerts' ? `<script src="/assets/alerts.js?v=${escapeHtml(assetVersion)}" defer></script>` : ''}`;

  return layout({
    title: v.doc,
    description: 'Your cvefeed account: allowance, API keys and profile.',
    canonical: `${origin}${view === 'account' ? '/account' : `/account/${view}`}`,
    body,
    current: '/account',
    noindex: true,
    width: 'wide',
    assetVersion,
  });
}

export default { accountPage };
