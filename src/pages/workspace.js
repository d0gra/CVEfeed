/**
 * The signed-in workspace: everything that is yours, under one sidebar.
 *
 * Scans (/scans) and the account (/account, /account/keys) used to live in
 * two unrelated places - a workspace with its own rail, and a panel wedged
 * into the public "Connect your agent" page. They are one product area now:
 * the same rail on every page of it, so moving between your findings, your
 * keys and your allowance never leaves the frame.
 */
import { escapeHtml } from './layout.js';
import config from '../config.js';
import { githubAppConfigured } from '../lib/github/appAuth.js';

export const CLIENT_REPO = 'https://github.com/d0gra/cvefeed-client';

export const icon = (d, size = 15) => `<svg width="${size}" height="${size}" viewBox="0 0 16 16" aria-hidden="true">${d}</svg>`;

export const ICON = {
  overview: icon('<rect x="2" y="2" width="5" height="5" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.4"/><rect x="9" y="2" width="5" height="8" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.4"/><rect x="2" y="9" width="5" height="5" rx="1.2" fill="none" stroke="currentColor" stroke-width="1.4"/><rect x="9" y="12" width="5" height="2" rx="1" fill="none" stroke="currentColor" stroke-width="1.4"/>'),
  findings: icon('<path d="M8 1.8l5.2 2v3.9c0 3.1-2.2 5.6-5.2 6.5-3-.9-5.2-3.4-5.2-6.5V3.8z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><path d="M8 5v3.2M8 10.6v.1" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>'),
  projects: icon('<path d="M2 4.5A1.5 1.5 0 0 1 3.5 3h3l1.5 1.5h4.5A1.5 1.5 0 0 1 14 6v5.5a1.5 1.5 0 0 1-1.5 1.5h-9A1.5 1.5 0 0 1 2 11.5z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/>'),
  scans: icon('<path d="M2 8h2.5l1.5-4 3 8 1.5-4H14" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>'),
  inventory: icon('<rect x="2.5" y="2" width="11" height="12" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M5 5.5h6M5 8h6M5 10.5h3.5" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>'),
  new: icon('<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M8 5.2v5.6M5.2 8h5.6" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>'),
  check: icon('<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M8 5.2v5.6M5.2 8h5.6" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>'),
  keys: icon('<circle cx="5.5" cy="10.5" r="3" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M7.7 8.3L13.5 2.5M11.5 4.5l1.8 1.8" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>'),
  ci: icon('<path d="M5 4L1.8 8 5 12M11 4l3.2 4L11 12M9.3 2.8L6.7 13.2" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>'),
  alerts: icon('<path d="M4 11.5V7.5a4 4 0 0 1 8 0v4l1.2 1.2H2.8z" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/><path d="M6.6 14.2a1.6 1.6 0 0 0 2.8 0" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>'),
  github: icon('<path d="M8 1.5a6.5 6.5 0 0 0-2.06 12.67c.33.06.44-.14.44-.31v-1.1c-1.8.39-2.18-.87-2.18-.87-.3-.75-.72-.95-.72-.95-.59-.4.04-.4.04-.4.65.05 1 .67 1 .67.58 1 1.52.71 1.89.54.06-.42.23-.71.41-.87-1.44-.16-2.95-.72-2.95-3.2 0-.71.25-1.29.67-1.74-.07-.16-.29-.82.06-1.72 0 0 .55-.18 1.79.66a6.2 6.2 0 0 1 3.26 0c1.24-.84 1.79-.66 1.79-.66.35.9.13 1.56.06 1.72.42.45.67 1.03.67 1.74 0 2.49-1.52 3.04-2.96 3.2.23.2.44.6.44 1.2v1.79c0 .17.11.37.45.31A6.5 6.5 0 0 0 8 1.5z" fill="currentColor"/>'),
  account: icon('<circle cx="8" cy="5.5" r="2.8" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M2.8 14c.6-2.6 2.7-4.2 5.2-4.2s4.6 1.6 5.2 4.2" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>'),
  agent: icon('<rect x="2.5" y="4" width="11" height="8.5" rx="2" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M8 1.8V4M5.8 8.2h.1M10.2 8.2h.1" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>'),
};

/**
 * @param {string} active one of overview, findings, projects, scans, inventory, github, new, account, alerts, keys
 */
export function workspaceRail(active) {
  const item = (view, label, href, { scansView = false, count = false } = {}) =>
    `<a class="ws-link" href="${href}"${scansView ? ` data-view="${view}"` : ''}${active === view ? ' aria-current="page"' : ''}>${ICON[view]}<span>${label}</span>${count ? `<span class="n" id="n-${view}"></span>` : ''}</a>`;
  return `<aside class="ws-rail" aria-label="Your workspace">
    <div class="ws-rail-title"><span class="lbl">Dependency security</span></div>
    <nav class="ws-nav" aria-label="Scans">
      ${item('overview', 'Overview', '/scans', { scansView: true })}
      ${item('findings', 'Findings', '/scans?view=findings', { scansView: true, count: true })}
      ${item('projects', 'Projects', '/scans?view=projects', { scansView: true, count: true })}
      ${item('scans', 'Scans', '/scans?view=scans', { scansView: true, count: true })}
      ${item('inventory', 'Inventory', '/scans/inventory')}
      ${githubAppConfigured() ? item('github', 'GitHub', '/scans/github') : ''}
      ${item('new', 'Add project', '/scans/new')}
    </nav>
    <a class="ws-watch" id="ws-watch" href="/scans?view=projects#monitoring" hidden>
      <span class="ws-watch-dot" aria-hidden="true"></span>
      <span class="ws-watch-text"><strong data-watch-title></strong><span data-watch-sub></span></span>
    </a>
    <div class="ws-rail-sec">
      <div class="lbl">Account</div>
      <nav class="ws-nav" aria-label="Account">
        ${item('account', 'Usage &amp; profile', '/account')}
        ${item('alerts', 'Alerts', '/account/alerts')}
        ${item('keys', 'API keys', '/account/keys')}
      </nav>
    </div>
    <div class="ws-rail-sec">
      <div class="lbl">Connect</div>
      <nav class="ws-nav" aria-label="Connect">
        <a class="ws-link" href="/mcp">${ICON.agent}<span>AI agents (MCP)</span></a>
        <a class="ws-link" href="/scans/new#ci">${ICON.ci}<span>CI &amp; CLI setup</span></a>
      </nav>
    </div>
    <p class="ws-rail-foot">Never your lockfile. Package lists only if you turn on the inventory. The newest ${escapeHtml(String(config.scanHistoryKeep))} scans are kept.</p>
  </aside>`;
}

export default { workspaceRail, ICON, icon, CLIENT_REPO };
