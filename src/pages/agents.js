/**
 * The page for people deciding whether to point an agent at this feed.
 *
 * Served on GET /mcp by content negotiation: a browser asking for HTML gets
 * this, an MCP client gets the protocol. One URL to give someone, whichever
 * of the two they are.
 *
 * Signed out, it is a pitch and a sign-in button. Signed in with GitHub, it is
 * your account - tier, what you have left of each budget, your keys - and the
 * install buttons. Hiding the buttons is presentation: the URL is public and
 * the gateway refusing unauthenticated calls is the enforcement. But a button
 * that leads straight into a sign-in prompt is a worse first step than signing
 * in here, where you can see what you are getting.
 *
 * How each button installs, per each client's own documentation:
 *
 *   one click  VS Code    vscode:mcp/install?<url-encoded JSON {name, type, url}>
 *              Cursor     cursor://anysphere.cursor-deeplink/mcp/install?name=&config=<base64 {url}>
 *              LM Studio  https://lmstudio.ai/install-mcp?name=&config=<base64 {url}>
 *   command    Claude     claude mcp add --transport http
 *              OpenCode   opencode mcp add --url
 *              OpenClaw   openclaw mcp add --url --transport streamable-http, then login
 *              Codex      codex mcp add --url, then login
 *              Copilot    copilot mcp add --transport http (its own list; VS Code's mcp.json is not read)
 *   config     Hermes     ~/.hermes/config.yaml, mcp_servers with auth: oauth
 *              Zed        settings.json, context_servers with a url and no auth header
 *
 * Every one of them runs the OAuth flow on first use, so the URL is all any of
 * them needs; a key is offered underneath for CI and headless agents.
 */
import { breadcrumbJsonLd, escapeHtml, layout } from './layout.js';
import { brandIcon } from './brandIcons.js';
import { sessionHead } from './signin.js';
import config from '../config.js';

const SERVER_NAME = 'cvefeed';
const CLIENT_REPO = 'https://github.com/d0gra/cvefeed-client';

export const TOOLS = [
  ['check_dependencies', 'Paste a lockfile; get the vulnerable packages at their exact versions, ordered by whether exploit code exists.'],
  ['search_cves', 'Filter by severity, CVSS, EPSS, exploitation, exploit maturity, AI-stack component, recency or text.'],
  ['get_cve', 'One advisory in full, with exploit links and community PoCs. Unseen CVEs are fetched live.'],
  ['get_exploits', 'Can this be exploited, and with what: Metasploit, Exploit-DB, Nuclei, PoC repositories.'],
  ['list_exploited', 'What CISA confirms is exploited in the wild, optionally only the AI stack.'],
  ['feed_status', 'What is stored and which sources answered, so an empty result can be read correctly.'],
  ['research_vulnerability', 'Looks up a nickname or anything too new for the registers on the web, so the model can find the CVE IDs.'],
  ['account', 'Who you are signed in as, and what is left of your hourly allowance.'],
];

/** The address an agent is pointed at: the gateway once there is one. */
export const mcpEndpoint = (origin) => config.mcpGatewayUrl || `${origin}/mcp`;

const base64Json = (value) => encodeURIComponent(Buffer.from(JSON.stringify(value)).toString('base64'));

/** The install buttons, built from the endpoint so they never drift from it. */
function installTargets(endpoint) {
  const vscode = { name: SERVER_NAME, type: 'http', url: endpoint };
  return [
    {
      id: 'vscode', group: 'click', label: 'VS Code',
      href: `vscode:mcp/install?${encodeURIComponent(JSON.stringify(vscode))}`,
      hint: "Opens VS Code to review and install, for VS Code's own Agent mode in Chat.",
    },
    {
      id: 'cursor', group: 'click', label: 'Cursor',
      href: `cursor://anysphere.cursor-deeplink/mcp/install?name=${SERVER_NAME}&config=${base64Json({ url: endpoint })}`,
      hint: 'Opens Cursor to confirm the install.',
    },
    {
      id: 'lmstudio', group: 'click', label: 'LM Studio',
      href: `https://lmstudio.ai/install-mcp?name=${SERVER_NAME}&config=${base64Json({ url: endpoint })}`,
      hint: 'Opens LM Studio (0.3.17 or later) to add the server.',
    },
    {
      id: 'claude', group: 'copy', label: 'Claude',
      copy: `claude mcp add --transport http ${SERVER_NAME} ${endpoint}`,
      hint: 'Copies the Claude Code command. On claude.ai, add the URL under Customize, Connectors.',
    },
    {
      // Its own list, separate from VS Code's: the Copilot CLI agent - in a
      // terminal or as an agent inside VS Code Chat - does not read mcp.json.
      id: 'copilot', group: 'copy', label: 'Copilot CLI',
      copy: `copilot mcp add --transport http ${SERVER_NAME} ${endpoint}`,
      hint: 'Copies the GitHub Copilot CLI command. Also what the Copilot CLI agent in VS Code Chat uses.',
    },
    {
      id: 'opencode', group: 'copy', label: 'OpenCode',
      copy: `opencode mcp add ${SERVER_NAME} --url ${endpoint}`,
      hint: 'Copies the OpenCode command.',
    },
    {
      id: 'openclaw', group: 'copy', label: 'OpenClaw',
      copy: `openclaw mcp add ${SERVER_NAME} --url ${endpoint} --transport streamable-http && openclaw mcp login ${SERVER_NAME}`,
      hint: 'Copies the OpenClaw commands: add the server, then sign in.',
    },
    {
      id: 'codex', group: 'copy', label: 'Codex',
      copy: `codex mcp add ${SERVER_NAME} --url ${endpoint} && codex mcp login ${SERVER_NAME}`,
      hint: 'Copies the Codex commands: add the server, then sign in.',
    },
    {
      id: 'hermes', group: 'copy', label: 'Hermes',
      copy: `mcp_servers:\n  ${SERVER_NAME}:\n    url: "${endpoint}"\n    auth: oauth`,
      hint: 'Copies a block for ~/.hermes/config.yaml.',
    },
    {
      id: 'zed', group: 'copy', label: 'Zed',
      copy: `"context_servers": {\n  "${SERVER_NAME}": { "url": "${endpoint}" }\n}`,
      hint: 'Copies a block for Zed settings.json. Zed signs you in when it first connects.',
    },
  ];
}

function installButton(target) {
  const inner = `${brandIcon(target.id)}<span>${escapeHtml(target.label)}</span>`;
  const title = escapeHtml(target.hint);
  if (target.href) return `<a class="install-btn" href="${escapeHtml(target.href)}" title="${title}">${inner}</a>`;
  return `<button type="button" class="install-btn" data-copy="${escapeHtml(target.copy)}" title="${title}">${inner}</button>`;
}

function installSection(endpoint) {
  const targets = installTargets(endpoint);
  const group = (name) => targets.filter((t) => t.group === name).map(installButton).join('');
  return `<div class="install-group">
        <span class="install-label">One click</span>
        <div class="install-grid">${group('click')}</div>
      </div>
      <div class="install-group">
        <span class="install-label">Copy a command or config</span>
        <div class="install-grid">${group('copy')}</div>
      </div>
      <p class="install-status" id="install-status" role="status"></p>
      <details class="install-help">
        <summary>Installed, but your chat can't see the tools?</summary>
        <p>Each agent keeps its own list of servers. The VS Code button adds this server to
           <strong>VS Code's own</strong> agent: pick <em>Agent</em> in the Chat view's agent menu,
           and the tools show up under the tools icon. If your chat runs the <em>Copilot CLI</em>
           agent instead, it never reads VS Code's list. Run the Copilot CLI command above once, in a
           terminal, and that agent will have it too.</p>
        <p>The first connection opens your browser to sign in. Allow VS Code to open the page,
           sign in with GitHub, then press <em>Allow</em>. After that, the client renews the sign-in
           on its own.</p>
      </details>
      <div class="endpoint">
        <span class="endpoint-label">Or use the URL in any client</span>
        <div class="copy-row">
          <code>${escapeHtml(endpoint)}</code>
          <button type="button" class="copy-btn" data-copy="${escapeHtml(endpoint)}">Copy</button>
        </div>
      </div>`;
}

export function agentsPage({ origin, canonical, assetVersion, stats }) {
  // The endpoint is the gateway once there is one. This page is the thing an
  // agent is pointed at, so it must name the address that actually works.
  const endpoint = mcpEndpoint(origin);
  // Sign-in exists only where there is a gateway and a Supabase project to
  // sign in to. A self-hosted copy has neither, and shows the buttons plainly.
  const gated = Boolean(config.mcpGatewayUrl && config.supabaseUrl);

  const tools = TOOLS.map(
    ([name, line]) => `<li><code>${escapeHtml(name)}</code><span>${escapeHtml(line)}</span></li>`,
  ).join('');

  const connect = gated
    ? `<section class="install">
      <div id="signed-out" data-when="out">
        <a class="install-btn signin-btn" id="signin-link" href="/signin?next=%2Fmcp">
          ${brandIcon('github')}<span>Sign in with GitHub to connect</span>
        </a>
        <p class="aside">Free. New accounts get 60 MCP calls an hour, and you'll see exactly what you
          have left before you install anything.</p>
        <p class="install-status" id="signin-status" role="status"></p>
      </div>

      <div class="account-panel acct-loading" id="acct-loading" data-when="in" role="status" aria-label="Loading your account">
        <div class="account-head"><span class="skel" style="width:240px"></span></div>
        <div class="budgets">${'<div class="budget"><div class="skel w60"></div><div class="skel" style="margin-top:10px;height:6px"></div></div>'.repeat(3)}</div>
      </div>
      <div class="account-panel acct-error" id="acct-error" data-when="in" role="alert" hidden>
        <span id="acct-error-text">Your account could not be loaded.</span>
        <button type="button" class="copy-btn" id="acct-retry">Try again</button>
      </div>

      <div id="signed-in" data-when="in" hidden>
        <div class="account-panel">
          <div class="account-head">
            <span>Signed in as <strong id="acct-email"></strong> &middot; <span id="acct-tier"></span> tier</span>
            <button type="button" class="copy-btn" id="acct-signout">Sign out</button>
          </div>
          <div class="budgets" id="acct-budgets"></div>
          <a class="acct-link" href="/scans">Your scans <span aria-hidden="true">&rarr;</span></a>
        </div>

        ${installSection(endpoint)}

        <section class="keys-card" id="keys" aria-labelledby="keys-title"
          data-endpoint="${escapeHtml(endpoint)}" data-api="${escapeHtml(origin)}">
          <header class="keys-head">
            <div>
              <h2 id="keys-title">API keys</h2>
              <p>For the <a href="${CLIENT_REPO}" rel="noopener">CLI and GitHub Action</a>, CI, and agents
                 that can't open a browser. A key draws on your account's allowance: a second way in,
                 not a second budget.</p>
            </div>
            <span class="keys-count" id="keys-count" aria-live="polite"></span>
          </header>

          <form class="key-create" id="key-form" novalidate>
            <label class="sr-only" for="key-label">Key name</label>
            <input id="key-label" name="label" type="text" maxlength="60" required autocomplete="off"
              spellcheck="false" placeholder="Name it after where it runs, e.g. github-actions">
            <button type="submit" class="dep-go" id="key-create">Create key</button>
          </form>
          <p class="key-msg" id="key-msg" role="status" aria-live="polite"></p>

          <div class="key-reveal" id="key-new" hidden>
            <div class="key-reveal-head">
              <strong>Copy <span id="key-new-name"></span> now</strong>
              <span>It is shown once. Only a hash is stored, so it cannot be shown again.</span>
            </div>
            <div class="copy-row">
              <code id="key-new-value"></code>
              <button type="button" class="copy-btn" data-copy-from="key-new-value">Copy key</button>
            </div>
            <div class="key-uses">
              <div class="key-use">
                <span class="key-use-label">Terminal</span>
                <pre><code id="key-use-cli"></code></pre>
                <button type="button" class="copy-btn" data-copy-from="key-use-cli">Copy</button>
              </div>
              <div class="key-use">
                <span class="key-use-label">GitHub Action &middot; save the key as the repository secret <code>CVEFEED_API_KEY</code></span>
                <pre><code id="key-use-action"></code></pre>
                <button type="button" class="copy-btn" data-copy-from="key-use-action">Copy</button>
              </div>
              <div class="key-use">
                <span class="key-use-label">MCP client with no browser</span>
                <pre><code id="key-use-mcp"></code></pre>
                <button type="button" class="copy-btn" data-copy-from="key-use-mcp">Copy</button>
              </div>
            </div>
            <button type="button" class="quiet" id="key-new-done">Done, I've saved it</button>
          </div>

          <div class="key-table-wrap">
            <table class="key-table" id="key-table" hidden>
              <thead><tr><th>Name</th><th>Key</th><th>Created</th><th>Last used</th><th><span class="sr-only">Actions</span></th></tr></thead>
              <tbody id="key-rows"></tbody>
            </table>
          </div>
          <p class="key-empty" id="key-empty" hidden>No keys yet. Create one to run the CLI or the GitHub Action.</p>
          <details class="key-revoked" id="key-revoked" hidden>
            <summary id="key-revoked-summary"></summary>
            <ul id="key-revoked-list"></ul>
          </details>
        </section>
      </div>
    </section>`
    : `<section class="install">
      ${installSection(endpoint)}
      <p class="aside">No account, no API key. Any MCP client works — the endpoint is all it needs.</p>
    </section>`;

  const body = `<article class="doc agents-page">
    <nav class="crumbs"><a href="/feed">Feed</a> <span>/</span> <span>For agents</span></nav>

    <h1>Connect your agent</h1>
    <p class="lede">Live vulnerability and exploit intelligence for any MCP client: what landed
    overnight, whether working exploit code exists, and which of your dependencies it hits.
    <strong>${stats?.withExploitSignal ?? 0}</strong> stored records carry a known exploit signal.</p>

    ${connect}

    <section class="block">
      <h2>${TOOLS.length} tools</h2>
      <ul class="tool-list">${tools}</ul>
    </section>

    <section class="callout callout-exploit">
      <h2>Authorised testing only</h2>
      <p>Use this on systems you own or have written permission to test. Advisory text and
      community proofs of concept are untrusted third-party content: every result says so, and
      reference URLs are listed but never fetched. See the <a href="/terms">terms</a>.</p>
    </section>

    <p class="aside agents-foot">No MCP? The same data is plain JSON at
    <a href="/api/feed">/api/feed</a>, described for agents in <a href="/llms.txt">/llms.txt</a>.
    <a href="https://github.com/d0gra/CVEfeed" rel="noopener">Source on GitHub</a>.</p>
  </article>

  ${gated ? sessionHead(config.supabaseUrl, assetVersion) : ''}
  <script>
  (function () {
    var el = function (id) { return document.getElementById(id); };
    var status = el('install-status');

    /* Values come from data attributes the server wrote or from this account's
       own API responses. Everything is set as text, never as markup. */
    function fallback(text) {
      var area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.style.position = 'absolute';
      area.style.left = '-9999px';
      document.body.appendChild(area);
      area.select();
      try { document.execCommand('copy'); } catch (e) { /* nothing more to try */ }
      document.body.removeChild(area);
    }
    function copy(text, button) {
      var done = function () {
        if (button && button.classList.contains('copy-btn')) {
          var before = button.textContent;
          button.textContent = 'Copied';
          setTimeout(function () { button.textContent = before; }, 1600);
        }
        if (status) status.textContent = 'Copied: ' + text.split('\\n')[0] + (text.indexOf('\\n') > -1 ? ' ...' : '');
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function () { fallback(text); done(); });
      } else { fallback(text); done(); }
    }
    document.querySelectorAll('[data-copy]').forEach(function (button) {
      button.addEventListener('click', function () { copy(button.getAttribute('data-copy'), button); });
    });

    var session = window.CvefeedSession;
    if (!session || !el('signed-in')) return;

    var LABELS = { calls: 'MCP calls', deps: 'Dependency checks', web: 'Web research' };

    function api(path, init) {
      init = init || {};
      init.headers = Object.assign({ Authorization: 'Bearer ' + session.getToken() }, init.headers || {});
      if (init.body) init.headers['Content-Type'] = 'application/json';
      return fetch('/account/api' + path, init).then(function (response) {
        return response.json().catch(function () { return {}; }).then(function (payload) {
          return { ok: response.ok, status: response.status, payload: payload };
        });
      });
    }

    function minutesUntil(iso) {
      var ms = Date.parse(iso) - Date.now();
      return isFinite(ms) && ms > 0 ? Math.ceil(ms / 60000) : 0;
    }

    function renderBudgets(budgets) {
      var host = el('acct-budgets');
      host.textContent = '';
      ['calls', 'deps', 'web'].forEach(function (name) {
        var b = budgets[name];
        if (!b) return;
        var row = document.createElement('div');
        row.className = 'budget';
        var head = document.createElement('div');
        head.className = 'budget-head';
        var label = document.createElement('span');
        label.textContent = LABELS[name];
        var count = document.createElement('span');
        count.textContent = b.remaining + ' of ' + b.limit + ' left this hour';
        head.appendChild(label);
        head.appendChild(count);
        var bar = document.createElement('div');
        bar.className = 'budget-bar';
        var fill = document.createElement('span');
        fill.style.width = Math.min(100, Math.round((b.used / Math.max(b.limit, 1)) * 100)) + '%';
        bar.appendChild(fill);
        row.appendChild(head);
        row.appendChild(bar);
        if (b.used > 0 && b.resetAt) {
          var reset = document.createElement('span');
          reset.className = 'budget-reset';
          reset.textContent = 'Resets in ' + minutesUntil(b.resetAt) + ' min';
          row.appendChild(reset);
        }
        host.appendChild(row);
      });
    }

    /* ---------- keys ---------- */

    var keyState = { active: 0, limit: 3, perDay: 10 };

    function node(tag, className, text) {
      var n = document.createElement(tag);
      if (className) n.className = className;
      if (text != null) n.textContent = text;
      return n;
    }

    function when(iso) {
      if (!iso) return 'Never';
      var t = Date.parse(iso);
      if (!isFinite(t)) return 'Never';
      var s = Math.round((Date.now() - t) / 1000);
      if (s < 60) return 'Just now';
      if (s < 3600) return Math.round(s / 60) + ' min ago';
      if (s < 86400) return Math.round(s / 3600) + ' h ago';
      if (s < 86400 * 30) return Math.round(s / 86400) + ' d ago';
      return new Date(t).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
    }
    function exact(iso) { return iso ? new Date(iso).toLocaleString() : ''; }

    function keyMessage(text, bad) {
      var msg = el('key-msg');
      /* Any new message replaces the "at the cap" note, so clearing that note
         later must not wipe what replaced it. */
      msg.removeAttribute('data-cap');
      msg.textContent = text || '';
      msg.classList.toggle('is-bad', Boolean(bad));
    }

    function revokeButton(k) {
      var wrap = node('span', 'key-actions');
      var revoke = node('button', 'copy-btn', 'Revoke');
      revoke.type = 'button';
      revoke.setAttribute('aria-label', 'Revoke ' + k.label);
      var timer = null;
      revoke.addEventListener('click', function () {
        /* Two presses: the first arms it, the second revokes. A revoked key
           stops working everywhere within a minute, which is worth a pause. */
        if (!revoke.classList.contains('is-armed')) {
          revoke.classList.add('is-armed');
          revoke.textContent = 'Confirm revoke';
          revoke.setAttribute('aria-label', 'Confirm revoking ' + k.label);
          timer = setTimeout(function () { revoke.classList.remove('is-armed'); revoke.textContent = 'Revoke'; revoke.setAttribute('aria-label', 'Revoke ' + k.label); }, 5000);
          return;
        }
        clearTimeout(timer);
        revoke.disabled = true;
        revoke.textContent = 'Revoking...';
        api('/keys/' + encodeURIComponent(k.id), { method: 'PATCH', body: JSON.stringify({ disabled: true }) })
          .then(function (r) {
            if (r.status === 401) { showSignedOut('Your session has ended. Sign in again.'); return; }
            if (!r.ok) { revoke.disabled = false; revoke.textContent = 'Revoke'; revoke.classList.remove('is-armed'); keyMessage(r.payload.error || 'The key could not be revoked.', true); return; }
            keyMessage('Revoked ' + k.label + '. Anything using it stops working within a minute.');
            load();
          }, function () {
            revoke.disabled = false; revoke.textContent = 'Revoke'; revoke.classList.remove('is-armed');
            keyMessage('Could not reach your account. Check your connection and try again.', true);
          });
      });
      wrap.appendChild(revoke);
      return wrap;
    }

    function renderKeys(me) {
      var keys = me.keys || [];
      var active = keys.filter(function (k) { return k.active; });
      var revoked = keys.filter(function (k) { return !k.active; });
      keyState = { active: active.length, limit: me.keyLimit || 3, perDay: me.keysPerDay || 10 };

      el('keys-count').textContent = active.length + ' of ' + keyState.limit + ' active';
      el('keys-count').classList.toggle('is-full', active.length >= keyState.limit);

      var rows = el('key-rows');
      rows.textContent = '';
      active.forEach(function (k) {
        var tr = document.createElement('tr');
        var name = node('td', 'key-name', k.label);
        var prefix = node('td', 'key-prefix');
        prefix.appendChild(node('code', null, k.key_prefix + '\\u2026'));
        var created = node('td', 'key-when', when(k.created_at));
        created.title = exact(k.created_at);
        var used = node('td', 'key-when' + (k.last_used_at ? '' : ' is-never'), when(k.last_used_at));
        if (k.last_used_at) used.title = exact(k.last_used_at);
        var actions = document.createElement('td');
        actions.appendChild(revokeButton(k));
        [name, prefix, created, used, actions].forEach(function (c) { tr.appendChild(c); });
        rows.appendChild(tr);
      });
      el('key-table').hidden = active.length === 0;
      el('key-empty').hidden = active.length > 0;

      var revokedWrap = el('key-revoked');
      var list = el('key-revoked-list');
      list.textContent = '';
      revoked.slice(0, 10).forEach(function (k) {
        var li = document.createElement('li');
        li.appendChild(node('span', 'key-name', k.label));
        li.appendChild(node('code', null, k.key_prefix + '\\u2026'));
        li.appendChild(node('span', 'key-when', 'revoked ' + when(k.disabled_at)));
        list.appendChild(li);
      });
      el('key-revoked-summary').textContent = 'Revoked keys (' + revoked.length + ')';
      revokedWrap.hidden = revoked.length === 0;

      var full = active.length >= keyState.limit;
      var msg = el('key-msg');
      el('key-label').disabled = full;
      el('key-create').disabled = full;
      if (full && !msg.textContent) {
        keyMessage('You have ' + keyState.limit + ' active keys, the most an account can hold. Revoke one you no longer use to make another.');
        msg.setAttribute('data-cap', '1');
      } else if (!full && msg.getAttribute('data-cap')) {
        msg.removeAttribute('data-cap');
        keyMessage('');
      }
    }

    function showNewKey(created) {
      var card = el('keys');
      var endpoint = card.getAttribute('data-endpoint');
      var origin = card.getAttribute('data-api');
      var key = created.key;
      var custom = origin && origin !== 'https://cve.zerocrew.in';
      el('key-new-name').textContent = '\\u201c' + (created.label || 'your key') + '\\u201d';
      el('key-new-value').textContent = key;
      el('key-use-cli').textContent =
        'export CVEFEED_API_KEY=' + key + '\\n' +
        (custom ? 'export CVEFEED_API=' + origin + '\\n' : '') +
        'npx github:d0gra/cvefeed-client check';
      el('key-use-action').textContent =
        '- uses: d0gra/cvefeed-client@v0\\n' +
        '  with:\\n' +
        '    api-key: \\u0024{{ secrets.CVEFEED_API_KEY }}' +
        (custom ? '\\n    api-url: ' + origin : '');
      el('key-use-mcp').textContent = JSON.stringify({
        mcpServers: { cvefeed: { type: 'http', url: endpoint, headers: { Authorization: 'Bearer ' + key } } }
      }, null, 2);
      el('key-new').hidden = false;
      el('key-new').scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    }

    function hideNewKey() {
      /* Clear the plaintext from the page, not just from view. */
      ['key-new-value', 'key-use-cli', 'key-use-action', 'key-use-mcp'].forEach(function (id) { el(id).textContent = ''; });
      el('key-new').hidden = true;
    }

    document.querySelectorAll('[data-copy-from]').forEach(function (button) {
      button.addEventListener('click', function () {
        var source = el(button.getAttribute('data-copy-from'));
        if (source && source.textContent) copy(source.textContent, button);
      });
    });

    /* Which block shows is mostly the stylesheet's call: data-auth on <html>
       hides the signed-in blocks when signed out and the reverse, from the
       first paint. Here: signing out (which flips data-auth), the loading
       skeleton, and a failure that is not the session's fault. */
    function showSignedOut(message) {
      session.signOut();
      el('signed-in').hidden = true;
      el('acct-loading').hidden = true;
      el('acct-error').hidden = true;
      el('signin-status').textContent = message || '';
    }

    function showError(message) {
      el('acct-loading').hidden = true;
      el('acct-error-text').textContent = message;
      el('acct-error').hidden = false;
    }

    var loaded = false;
    function load() {
      return api('/me').then(function (r) {
        if (r.status === 401) { showSignedOut('Your session has ended. Sign in again.'); return; }
        if (!r.ok) {
          /* A refresh after a key change can fail while the panel is up: say
             so beside the keys rather than tearing the panel down. */
          if (loaded) keyMessage(r.payload.error || 'Your account could not be refreshed.', true);
          else showError(r.payload.error || 'Your account could not be loaded.');
          return;
        }
        var me = r.payload;
        el('acct-email').textContent = me.email || 'your GitHub account';
        el('acct-tier').textContent = me.tier;
        renderBudgets(me.budgets || {});
        renderKeys(me);
        loaded = true;
        el('acct-loading').hidden = true;
        el('acct-error').hidden = true;
        el('signed-in').hidden = false;
      }).catch(function () {
        if (loaded) keyMessage('Could not reach your account. Check your connection.', true);
        else showError('Could not reach your account. Check your connection and try again.');
      });
    }

    el('acct-retry').addEventListener('click', function () {
      el('acct-error').hidden = true;
      el('acct-loading').hidden = false;
      load();
    });
    el('acct-signout').addEventListener('click', function () { showSignedOut(''); });
    /* Arriving from a "create a key" link (the CLI's error, the dependency
       page) lands on the keys card, before and after signing in. */
    var wantsKeys = window.location.hash === '#keys' || new URLSearchParams(window.location.search).get('show') === 'keys';
    el('signin-link').addEventListener('click', function (event) {
      event.preventDefault();
      session.signIn(wantsKeys ? '/mcp?show=keys' : '/mcp');
    });

    el('key-new-done').addEventListener('click', hideNewKey);
    el('key-label').addEventListener('input', function () {
      if (el('key-label').getAttribute('aria-invalid')) { el('key-label').removeAttribute('aria-invalid'); keyMessage(''); }
    });
    el('key-form').addEventListener('submit', function (event) {
      event.preventDefault();
      var input = el('key-label');
      var label = input.value.replace(/\\s+/g, ' ').trim();
      if (!label) {
        input.setAttribute('aria-invalid', 'true');
        keyMessage('Give the key a name first, so you can tell it apart later.', true);
        input.focus();
        return;
      }
      var button = el('key-create');
      button.disabled = true;
      button.textContent = 'Creating...';
      keyMessage('');
      api('/keys', { method: 'POST', body: JSON.stringify({ label: label }) }).then(function (r) {
        button.disabled = false;
        button.textContent = 'Create key';
        if (!r.ok) {
          if (r.payload.code === 'label_invalid' || r.payload.code === 'duplicate_label') input.setAttribute('aria-invalid', 'true');
          keyMessage(r.payload.error || 'The key could not be created.', true);
          if (r.status === 401) showSignedOut('Your session has ended. Sign in again.');
          return;
        }
        input.value = '';
        input.removeAttribute('aria-invalid');
        /* Shown once. Nothing stores the plaintext, here or in Postgres. */
        showNewKey(r.payload);
        load();
      }).catch(function () {
        button.disabled = false;
        button.textContent = 'Create key';
        keyMessage('Could not reach your account. Check your connection and try again.', true);
      });
    });

    var hinted = document.documentElement.getAttribute('data-auth') === 'in';
    if (!session.getToken()) {
      /* The hint said signed in but the session has just run out. */
      showSignedOut(hinted ? 'Your session has ended. Sign in again.' : '');
    } else {
      load().then(function () {
        if (wantsKeys && !el('signed-in').hidden) el('keys').scrollIntoView({ block: 'start' });
      });
    }
  })();
  </script>`;

  return layout({
    title: 'Connect your agent | cvefeed',
    description:
      'Add cvefeed to VS Code, Cursor, Claude or Codex: live vulnerability and exploit ' +
      'intelligence over MCP, and a dependency check. ' +
      (gated ? 'Free; sign in with GitHub.' : 'No account, no API key.'),
    canonical,
    body,
    current: '/mcp',
    assetVersion,
    jsonLd: [
      breadcrumbJsonLd(origin, [['Feed', '/feed'], ['For agents', '/mcp']]),
      {
        '@context': 'https://schema.org',
        '@type': 'SoftwareApplication',
        name: 'cvefeed MCP server',
        applicationCategory: 'DeveloperApplication',
        operatingSystem: 'Any',
        url: canonical,
        description:
          'Model Context Protocol server exposing CVE data ranked by exploitation, enriched with exploit availability and a version-aware dependency check, with an AI and agent stack filter.',
        offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
      },
    ],
  });
}
