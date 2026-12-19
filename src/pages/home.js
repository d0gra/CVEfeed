/**
 * The product page at /.
 *
 * One story, top to bottom: what is being exploited, whether you run it, and
 * how to fix it. The hero shows the workspace people sign up for (an example
 * account, labelled as one) and a tour of the other screens. The proof is the
 * feed's own data - the last 30 days of CISA KEV additions - plus the logos of
 * teams who use it. Every count, row and deadline below the hero is read from
 * the feed when the page is rendered; nothing is invented.
 */
import { escapeHtml, layout, organizationJsonLd, websiteJsonLd } from './layout.js';
import { copyButton, deadlineHtml, exploitPills, fmt, rowData, scoreCell, shortDate, vulnCell } from './rows.js';
import { mcpEndpoint, TOOLS } from './agents.js';
import { CLIENT_REPO } from './workspace.js';
import { BRAND_PATHS } from './brandIcons.js';
import { MANIFEST_TYPES } from '../lib/manifests.js';
import config from '../config.js';

/** Teams that use cvefeed, shown under the hero. Width/height keep the row from shifting as they load. */
const LOGOS = [
  { file: 'eazyrent.svg', name: 'EazyRent', w: 113, h: 25 },
  { file: 'kolabry.svg', name: 'Kolabry', w: 113, h: 26 },
  { file: 'huzzle.svg', name: 'Huzzle', w: 104, h: 21 },
  { file: 'himalayan-squad.png', name: 'The Himalayan Squad', w: 133, h: 34 },
  { file: 'filmypopcorn.svg', name: 'Filmy Popcorn', w: 168, h: 18 },
];

/* ---------- watch and alert ---------- */

// Integration marks. Slack's is its published four-colour mark; Teams and the
// webhook get plain drawn badges rather than a copied logo file. They say
// where an alert can go, nothing more.
const SLACK_MARK = `<svg viewBox="0 0 54 54" width="20" height="20" aria-hidden="true"><path fill="#36C5F0" d="M19.712.133a5.381 5.381 0 0 0-5.376 5.387 5.381 5.381 0 0 0 5.376 5.386h5.376V5.52A5.381 5.381 0 0 0 19.712.133m0 14.365H5.376A5.381 5.381 0 0 0 0 19.884a5.381 5.381 0 0 0 5.376 5.387h14.336a5.381 5.381 0 0 0 5.376-5.387 5.381 5.381 0 0 0-5.376-5.386"/><path fill="#2EB67D" d="M53.76 19.884a5.381 5.381 0 0 0-5.376-5.386 5.381 5.381 0 0 0-5.376 5.386v5.387h5.376a5.381 5.381 0 0 0 5.376-5.387m-14.336 0V5.52A5.381 5.381 0 0 0 34.048.133a5.381 5.381 0 0 0-5.376 5.387v14.364a5.381 5.381 0 0 0 5.376 5.387 5.381 5.381 0 0 0 5.376-5.387"/><path fill="#ECB22E" d="M34.048 54a5.381 5.381 0 0 0 5.376-5.387 5.381 5.381 0 0 0-5.376-5.386h-5.376v5.386A5.381 5.381 0 0 0 34.048 54m0-14.365h14.336a5.381 5.381 0 0 0 5.376-5.386 5.381 5.381 0 0 0-5.376-5.387H34.048a5.381 5.381 0 0 0-5.376 5.387 5.381 5.381 0 0 0 5.376 5.386"/><path fill="#E01E5A" d="M0 34.249a5.381 5.381 0 0 0 5.376 5.386 5.381 5.381 0 0 0 5.376-5.386v-5.387H5.376A5.381 5.381 0 0 0 0 34.25m14.336-.001v14.364A5.381 5.381 0 0 0 19.712 54a5.381 5.381 0 0 0 5.376-5.387V34.25a5.381 5.381 0 0 0-5.376-5.387 5.381 5.381 0 0 0-5.376 5.387"/></svg>`;
const TEAMS_MARK = `<svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true"><circle cx="18.2" cy="6.2" r="2.6" fill="#7B83EB"/><rect x="13.5" y="9.6" width="9.5" height="8.6" rx="2.6" fill="#7B83EB"/><circle cx="11.6" cy="4.6" r="3.2" fill="#5059C9"/><rect x="1" y="6.4" width="13.6" height="13.6" rx="2.4" fill="#4B53BC"/><path d="M4.4 9.8h6.8v1.9H8.8v6.1H6.8v-6.1H4.4z" fill="#fff"/></svg>`;
const HOOK_MARK = `<svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true"><rect width="24" height="24" rx="6" fill="#1C2130"/><g fill="none" stroke="#9DB4FF" stroke-width="1.8" stroke-linecap="round"><path d="M9.2 8.6a3.1 3.1 0 1 1 4.4 2.8l2.6 4.5"/><path d="M7.9 17.6a3.1 3.1 0 1 1 0-4.6h5.3"/><path d="M16.2 18.6a3.1 3.1 0 1 1 1.8-5.3"/></g></svg>`;
const GH_SMALL = `<svg viewBox="0 0 24 24" width="13" height="13" aria-hidden="true"><path fill="currentColor" d="${BRAND_PATHS.github}"/></svg>`;

/** The packages in the example project; one of them is about to go bad. */
const WATCHED = [
  ['react', '18.3.1'],
  ['express', '4.21.2'],
  ['next', '14.2.3', true],
  ['axios', '1.7.9'],
  ['zod', '3.24.1'],
];

const WATCH_SECTION = `<section class="home-sec hw hw-top" aria-labelledby="hw-title">
      <div class="hw-copy">
        <p class="home-eyebrow">Watch and alert <span class="hw-plan">Enterprise</span></p>
        <h2 id="hw-title" class="home-h2 hw-h2">Your dependencies, watched every hour. <span>Alerts land where your team already works.</span></h2>
        <p class="home-body">Scan a project once and cvefeed keeps watching it. When an advisory, a CISA KEV listing or new exploit code lands on a version you actually run, it tells you once, in the channel you choose, with the fix.</p>
        <ol class="hw-steps">
          <li><b>Scan once</b><span>From CI, the CLI or a pasted lockfile. With the inventory on we keep package names and versions, never the file.</span></li>
          <li><b>Re-checked every hour</b><span>Against new advisories, CISA KEV, public exploit code, EPSS and CISA SSVC.</span></li>
          <li><b>Told once, where you work</b><span>Each change alerts one time. Findings you marked not affected stay quiet.</span></li>
        </ol>
        <ul class="hw-dest" aria-label="Where alerts can go">
          <li>${SLACK_MARK}<span>Slack</span></li>
          <li>${TEAMS_MARK}<span>Microsoft Teams</span></li>
          <li>${HOOK_MARK}<span>Signed webhook</span></li>
        </ul>
        <div class="hm-actions">
          <a class="btn home-btn" href="/account/alerts" data-when="in">Set up alerts</a>
          <a class="btn home-btn" href="/pricing" data-when="out">See Enterprise</a>
          <a class="home-text-link" href="/feed?mine=1" data-when="in">Open My dependencies →</a>
          <a class="home-text-link" href="/docs/inventory" data-when="out">How watching works →</a>
        </div>
      </div>

      <div class="hw-stage" aria-hidden="true">
        <div class="hw-watch">
          <div class="hw-watch-head">
            <span class="hw-repo">${GH_SMALL}acme/web</span>
            <span class="hw-live"><span class="hw-live-dot"></span>Watching</span>
          </div>
          <div class="hw-watch-sub">package-lock.json · 1,284 packages · checked hourly</div>
          <ul class="hw-pkgs">
            ${WATCHED.map(([name, ver, hit]) => `<li${hit ? ' class="hw-hit"' : ''}><span class="hw-pkg">${name}<i>@${ver}</i></span><span class="hw-ok">No known exploit</span>${hit ? '<span class="hw-bad">Public exploit</span>' : ''}</li>`).join('')}
          </ul>
          <span class="hw-scan"></span>
          <div class="hw-watch-foot"><span class="mono">CVE-2025-29927</span> matched <span class="mono">next@14.2.3</span></div>
        </div>

        <svg class="hw-wires" viewBox="0 0 80 300" preserveAspectRatio="none">
          <path class="hw-wire" d="M0 150 C 40 150, 40 52, 80 52"/>
          <path class="hw-wire" d="M0 150 C 40 150, 40 150, 80 150"/>
          <path class="hw-wire" d="M0 150 C 40 150, 40 248, 80 248"/>
          <path class="hw-pulse hw-p1" d="M0 150 C 40 150, 40 52, 80 52"/>
          <path class="hw-pulse hw-p2" d="M0 150 C 40 150, 40 150, 80 150"/>
          <path class="hw-pulse hw-p3" d="M0 150 C 40 150, 40 248, 80 248"/>
        </svg>

        <div class="hw-out">
          <div class="hw-card hw-slack">
            <div class="hw-card-head">${SLACK_MARK}<b>#security-alerts</b><span>Slack</span></div>
            <div class="hw-msg">
              <span class="hw-app">cvefeed <i>APP</i></span>
              <strong>1 finding needs a look</strong>
              <p><u>CVE-2025-29927</u> · Public exploit available</p>
              <p><code>next@14.2.3</code> in <b>acme/web</b> · critical 9.1 · fix: 14.2.25</p>
            </div>
          </div>
          <div class="hw-card hw-teams">
            <div class="hw-card-head">${TEAMS_MARK}<b>Security · Alerts</b><span>Teams</span></div>
            <div class="hw-msg">
              <strong>1 finding needs a look</strong>
              <p><u>CVE-2025-29927</u> · next@14.2.3 in acme/web</p>
              <span class="hw-teams-btn">Open My dependencies</span>
            </div>
          </div>
          <div class="hw-card hw-hook">
            <div class="hw-card-head">${HOOK_MARK}<b>POST acme.dev/hooks</b><span class="hw-200">200 OK</span></div>
            <pre class="hw-json"><span class="t-dim">X-CVEfeed-Signature: t=1734700000,v1=9f2c…</span>
{ <span class="t-acc">"type"</span>: "cvefeed.alert",
  <span class="t-acc">"signals"</span>: ["exploit_published"],
  <span class="t-acc">"package"</span>: "next", <span class="t-acc">"fixedBy"</span>: "14.2.25" }</pre>
          </div>
        </div>
      </div>
    </section>`;

/** The four screens of the hero tour. */
const TOUR = [
  { id: 'workspace', tab: 'Your workspace', sub: 'Every project, ranked by what is exploited' },
  { id: 'feed', tab: 'The feed', sub: 'Every new CVE, exploited first' },
  { id: 'cve', tab: 'One CVE', sub: 'Deadline, exploits, fixed versions' },
  { id: 'agent', tab: 'In your agent', sub: 'The same answers over MCP' },
];

export const HOME_FAQ = [
  [
    'How does cvefeed decide what goes first?',
    'Vulnerabilities confirmed exploited in the wild come first, and among those the ones most recently added to the CISA Known Exploited Vulnerabilities catalog, since their remediation deadline is nearest. After that: public exploit code, CVSS score, then publication date.',
  ],
  [
    'Can it tell me whether my dependencies are affected?',
    'Yes. Paste a lockfile or manifest into the dependency check. Each package is resolved at its installed version, and the file itself is not stored; only package names and versions are sent upstream.',
  ],
  [
    'Can an AI agent use it?',
    'Yes. cvefeed is an MCP server, so Claude, Cursor, VS Code, Codex and other MCP clients can search vulnerabilities, read a CVE, list what is exploited and check dependencies. There is also a JSON API.',
  ],
  [
    'Can I publish a proof of concept here?',
    'Yes, for any vulnerability with a published CVE, from testing you were authorised to do. Open its page and choose Submit a PoC. A person reviews it before it appears, you choose the licence, and it is credited to your name or handle unless you leave that blank.',
  ],
  [
    'What does it cost?',
    'There are two plans. Free covers the feed, every vulnerability page, the dependency check, your workspace, API keys and the MCP server, within hourly limits. Enterprise sizes those limits to your volume and adds onboarding and direct support; it is priced with you. Browsing the feed needs no account.',
  ],
];


const SIGN_UP = '/signin?next=%2Fscans%2Fnew';

/** How each ecosystem is named to people, in the order the hero lists them. */
const ECOSYSTEM_LABEL = { npm: 'JavaScript (npm, Yarn)', PyPI: 'Python', Go: 'Go', 'crates.io': 'Rust', RubyGems: 'Ruby', Packagist: 'PHP' };

/** Every lockfile the check reads, grouped by ecosystem, straight from the parser's own list. */
export function supportedEcosystems() {
  const groups = new Map(Object.keys(ECOSYSTEM_LABEL).map((id) => [id, []]));
  for (const [file, { ecosystem }] of Object.entries(MANIFEST_TYPES)) {
    if (!groups.has(ecosystem)) groups.set(ecosystem, []);
    groups.get(ecosystem).push(file);
  }
  return [...groups].filter(([, files]) => files.length).map(([id, files]) => ({ id, label: ECOSYSTEM_LABEL[id] ?? id, files }));
}

const GITHUB_MARK = `<svg width="15" height="15" viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="${BRAND_PATHS.github}"/></svg>`;

/** A day key (YYYY-MM-DD) as "16 Dec". */
const dayLabel = (day) => {
  const t = Date.parse(`${day}T00:00:00Z`);
  return Number.isFinite(t) ? new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' }) : '';
};

function dueRows(items) {
  return items
    .map(
      (item, i) => `<tr ${rowData(item, { order: i })}>
        <td>${item.score != null ? scoreCell(item) : '<span class="home-unscored" title="NVD has not published a CVSS score for this CVE yet">Not yet scored</span>'}</td>
        <td>${vulnCell(item, { showStack: false })}</td>
        <td>${exploitPills(item, { inWild: false })}</td>
        <td class="nowrap">${deadlineHtml(item)}</td>
      </tr>`,
    )
    .join('');
}

/** The radar behind the hero: rings, a sweeping beam, a dot grid and a few blips. Decoration only. */
const HERO_BG = `<div class="home-bg" aria-hidden="true">
  <div class="home-rings"></div><div class="home-sweep"></div><div class="home-dots"></div>
  <span class="home-blip home-blip-crit" style="right:21%;top:132px"></span>
  <span class="home-blip home-blip-high" style="right:33%;top:250px;animation-delay:1.1s"></span>
  <span class="home-blip home-blip-crit" style="right:9%;top:300px;animation-delay:2.2s"></span>
  <span class="home-blip home-blip-quiet" style="right:27%;top:48px;animation-delay:.6s"></span>
  <span class="home-blip home-blip-high" style="right:14%;top:420px;animation-delay:1.7s"></span>
</div>`;

/** An example workspace, drawn in the app's own components. Labelled as an example on the page. */
const WORKSPACE = `<div class="home-app">
  <div class="home-app-bar">
    <span class="home-app-crumb"><strong>cvefeed</strong><span class="faint">/</span>acme-payments</span>
    <span class="pill pill-quiet sm">Example workspace</span>
    <span class="home-app-meta">Last scan 12 min ago · GitHub Actions</span>
  </div>
  <div class="home-app-body">
    <div class="home-app-rail" aria-hidden="true">
      <span class="on">Overview</span><span>Findings <em class="crit">14</em></span><span>Projects <em>3</em></span><span>Inventory</span><span>Scans</span>
      <span class="home-app-rail-h">Account</span><span>API keys</span><span>Connect an agent</span>
    </div>
    <div class="home-app-main">
      <div class="home-kpis">
        <div><span>Open findings</span><strong>14</strong><small class="ok">−6 this week</small></div>
        <div><span>Exploited in the wild</span><strong class="crit">1</strong><small>KEV due today</small></div>
        <div><span>With exploit code</span><strong class="high">3</strong><small>PoC or module</small></div>
        <div><span>Packages watched</span><strong>1,284</strong><small>3 projects</small></div>
      </div>
      <div class="home-app-h"><h3>Fix first</h3><span class="faint small">Open findings, exploited first</span></div>
      <div class="tablewrap scroll"><table class="t home-fix">
        <thead><tr><th>Package</th><th>Vulnerability</th><th>Evidence</th><th>Fix</th><th>Project</th></tr></thead>
        <tbody>
          <tr><td class="mono">next 14.1.0</td><td><span class="vid">CVE-2025-29927</span><div class="vdesc">Middleware authorization bypass</div></td><td><span class="pill pill-crit"><span class="dot dot-crit"></span>In the wild</span> <span class="pill pill-high">Metasploit</span></td><td class="mono ok">14.2.25</td><td class="faint">web</td></tr>
          <tr><td class="mono">minimist 1.2.0</td><td><span class="vid">CVE-2021-44906</span><div class="vdesc">Prototype pollution</div></td><td><span class="pill pill-med">Proof of concept</span></td><td class="mono ok">1.2.6</td><td class="faint">api</td></tr>
          <tr><td class="mono">lodash 4.17.15</td><td><span class="vid">CVE-2020-8203</span><div class="vdesc">Prototype pollution in zipObjectDeep</div></td><td><span class="pill pill-med">Proof of concept</span></td><td class="mono ok">4.17.19</td><td class="faint">api</td></tr>
          <tr><td class="mono">axios 1.6.0</td><td><span class="vid">CVE-2024-39338</span><div class="vdesc">Server-side request forgery</div></td><td><span class="pill pill-quiet">None known</span></td><td class="mono ok">1.7.4</td><td class="faint">worker</td></tr>
        </tbody>
      </table></div>
    </div>
  </div>
</div>
<p class="home-caption">An example workspace. Yours fills in after the first scan from CI, the CLI or a pasted lockfile.</p>`;

export function homePage({
  top = [],
  exploitedTotal = 0,
  needsPoc = [],
  needsPocTotal = 0,
  kevMonth = null,
  dueSoon = [],
  generatedAt = null,
  origin,
  canonical,
  assetVersion,
}) {
  const endpoint = mcpEndpoint(origin);
  const gated = Boolean(config.mcpGatewayUrl && config.supabaseUrl);
  const claudeCommand = `claude mcp add --transport http cvefeed ${endpoint}`;
  const v = assetVersion ? `?v=${encodeURIComponent(assetVersion)}` : '';
  const asOf = generatedAt ? new Date(generatedAt) : null;
  const asOfTime = asOf && !Number.isNaN(asOf.getTime()) ? `${asOf.toISOString().slice(11, 16)} UTC` : '';
  const rows = dueSoon.length ? dueSoon : top;

  const tabs = TOUR.map(
    (s, i) => `<button type="button" role="tab" id="home-tab-${s.id}" aria-controls="home-panel-${s.id}" aria-selected="${i === 0}" tabindex="${i === 0 ? 0 : -1}"><strong>${escapeHtml(s.tab)}</strong><span>${escapeHtml(s.sub)}</span></button>`,
  ).join('');

  const shot = (id, alt) => `<img class="home-shot" src="/assets/shots/${id}.webp${v}" width="2000" height="1250" alt="${escapeHtml(alt)}" loading="lazy" decoding="async">`;
  const agentPanel = `<div class="home-agent">
    <div class="home-agent-connect">
      <p class="home-body">cvefeed is an MCP server. Claude, Cursor, VS Code and Codex answer from the feed, with deadlines and fixed versions, instead of from what the model remembers.</p>
      <div class="hm-field"><span class="hm-field-lbl">Claude Code</span><div class="hm-field-row"><code>${escapeHtml(claudeCommand)}</code>${copyButton('Copy', claudeCommand, 'Command copied')}</div></div>
      <div class="hm-field"><span class="hm-field-lbl">Server URL</span><div class="hm-field-row"><code>${escapeHtml(endpoint)}</code>${copyButton('Copy', endpoint, 'Server URL copied')}</div></div>
      <ul class="home-tools" aria-label="Tools">${TOOLS.map(([name, line]) => `<li title="${escapeHtml(line)}"><code>${escapeHtml(name)}</code></li>`).join('')}</ul>
      <p class="home-note">${gated ? 'Your client opens a sign-in the first time it connects. ' : ''}<a href="/mcp">One-click installs and what each tool does →</a></p>
    </div>
    <pre class="hm-transcript" aria-label="An agent asking cvefeed which dependencies have a working exploit"><span class="t-dim">&gt;</span> Which of my dependencies have a working exploit?

<span class="t-acc">check_dependencies</span> <span class="t-dim">package-lock.json</span>

Two to patch first, both with public exploit code:
  minimist  1.2.0    →  <span class="t-ok">1.2.6</span>    CVE-2021-44906
  lodash    4.17.15  →  <span class="t-ok">4.17.19</span>  CVE-2020-8203</pre>
  </div>`;

  const panels = [
    WORKSPACE,
    `${shot('feed', 'The cvefeed feed: vulnerabilities ranked by exploitation, with federal deadlines, exploit evidence and filters')}<p class="home-caption">Every new vulnerability in one list, exploited first. <a href="/feed">Open the feed →</a></p>`,
    `${shot('cve', 'A vulnerability page with the remediation deadline, exploit evidence, timeline and affected products')}<p class="home-caption">One page per CVE: the deadline, every known exploit by maturity, EPSS and the versions that fix it. <a href="/exploited">Browse exploited →</a></p>`,
    agentPanel,
  ]
    .map((html, i) => `<div class="home-panel" role="tabpanel" id="home-panel-${TOUR[i].id}" aria-labelledby="home-tab-${TOUR[i].id}"${i === 0 ? '' : ' hidden'}>${html}</div>`)
    .join('');

  const logo = (l) => `<img src="/assets/logos/${l.file}${v}" width="${l.w}" height="${l.h}" alt="${escapeHtml(l.name)}" loading="lazy" decoding="async">`;
  const logos = `<div class="home-logos">
      <p>Watching dependencies for teams at</p>
      <div class="home-marquee"><div class="home-track">${LOGOS.map(logo).join('')}${LOGOS.map((l) => logo(l).replace('<img ', '<img aria-hidden="true" ')).join('')}</div></div>
    </div>`;

  // The data story: only when the feed has KEV additions in the window.
  const k = kevMonth && kevMonth.total ? kevMonth : null;
  const max = k ? Math.max(...k.perDay.map((d) => d.count), 1) : 1;
  const bars = k
    ? k.perDay
        .map((d, i) => {
          const h = d.count ? Math.max(4, Math.round((d.count / max) * 100)) : 1;
          const peak = d.day === k.peak.day && d.count > 1;
          return `<div class="home-bar${peak ? ' is-peak' : ''}${d.count ? '' : ' is-zero'}" style="--h:${h}%;--i:${i}" title="${escapeHtml(dayLabel(d.day))}: ${d.count}">${peak ? `<span>${d.count}</span>` : ''}</div>`;
        })
        .join('')
    : '';
  const splitPart = (n, cls, label) => (n ? `<i class="${cls}" style="flex:${n}"></i>` : '');
  const splitKey = (n, cls, label) => `<span><i class="${cls}"></i><b>${fmt(n)}</b> ${label}</span>`;
  const story = k
    ? `<section class="home-sec home-story" aria-labelledby="home-story-title">
      <div class="home-story-copy">
        <p class="home-eyebrow">Last 30 days, from the feed</p>
        <p class="home-big" aria-hidden="true">${fmt(k.total)}</p>
        <h2 id="home-story-title" class="home-story-h"><span class="sr-only">${fmt(k.total)} </span>vulnerabilities joined CISA's Known Exploited list.${k.peak.count > 1 ? ` ${fmt(k.peak.count)} of them on ${escapeHtml(dayLabel(k.peak.day))}.` : ''}</h2>
        <p class="home-body">Each one is on cvefeed with its federal deadline and every piece of public exploit code we can find for it, so you see these, not the thousands of other CVEs published alongside them.</p>
      </div>
      <div class="home-chart">
        <div class="home-bars" role="img" aria-label="CISA KEV additions per day for the last 30 days: ${fmt(k.total)} in total${k.peak.count ? `, most on ${escapeHtml(dayLabel(k.peak.day))} with ${k.peak.count}` : ''}">${bars}</div>
        <div class="home-axis"><span>${escapeHtml(dayLabel(k.perDay[0].day))}</span><span>${escapeHtml(dayLabel(k.perDay[14].day))}</span><span>${escapeHtml(dayLabel(k.perDay[29].day))}</span></div>
        <div class="home-split" aria-hidden="true">${splitPart(k.split.module, 'e-module')}${splitPart(k.split.code, 'e-code')}${splitPart(k.split.template, 'e-template')}${splitPart(k.split.none, 'e-none')}</div>
        <div class="home-split-key">${splitKey(k.split.module, 'e-module', 'Metasploit module')}${splitKey(k.split.code, 'e-code', 'public exploit or PoC')}${splitKey(k.split.template, 'e-template', 'Nuclei template only')}${splitKey(k.split.none, 'e-none', 'no public code yet')}</div>
      </div>
    </section>`
    : '';

  const due = rows.length
    ? `<section class="home-sec" aria-labelledby="home-due-title">
      <div class="home-sec-head">
        <div><p class="home-eyebrow">Exploited this week</p><h2 id="home-due-title" class="home-h2">Due now, with the code that exists for each.</h2></div>
        <div class="home-sec-aside"><span class="home-live"><span class="home-live-dot"></span>Live${asOfTime ? ` · <span class="mono">${escapeHtml(asOfTime)}</span>` : ''}</span><a href="/exploited">All ${fmt(exploitedTotal || rows.length)} exploited →</a></div>
      </div>
      <div class="tablewrap home-due"><table class="t hm-live-table"><thead><tr><th>CVSS</th><th>Vulnerability</th><th>Exploit code</th><th>KEV deadline</th></tr></thead><tbody>${dueRows(rows)}</tbody></table></div>
      <p class="home-source">IDs, dates and deadlines as published in <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" rel="noopener">CISA's Known Exploited Vulnerabilities catalog</a>; exploit code from Metasploit, Exploit-DB, Nuclei and public PoC repositories. New entries often reach KEV before NVD scores them. Each row links to its full record and sources.</p>
    </section>`
    : '';

  const research = needsPoc.length
    ? `<section class="home-sec" id="research" aria-labelledby="home-research-title">
      <div class="home-research">
        <div>
          <p class="home-eyebrow home-eyebrow-high">For researchers</p>
          <h2 id="home-research-title" class="home-h2">${fmt(needsPocTotal || needsPoc.length)} exploited ${needsPocTotal === 1 ? 'vulnerability has' : 'vulnerabilities have'} no public proof of concept.</h2>
          <p class="home-body">Defenders cannot reproduce them and scanners cannot check for them. Publish a working PoC from testing you were authorised to do: a person reviews it, you choose the licence, and it is credited to you.</p>
          <div class="hm-actions"><a class="btn2 home-btn" href="/exploited">See what is waiting →</a><a class="home-text-link" href="/earn">Programs that pay for findings</a></div>
        </div>
        <ul class="home-needs">${needsPoc
          .map(
            (item) => `<li><a class="vid" href="/cve/${encodeURIComponent(item.cveId)}">${escapeHtml(item.cveId)}</a><span class="clip">${escapeHtml([item.vendor, item.product].filter(Boolean).join(' ') || item.title || '')}</span><a href="/cve/${encodeURIComponent(item.cveId)}#poc-submit">Submit →</a></li>`,
          )
          .join('')}</ul>
      </div>
    </section>`
    : '';

  const body = `
  <div class="home">
    <section class="home-hero">
      ${HERO_BG}
      <div class="home-hero-row">
        <div class="home-hero-copy">
          <h1 class="home-title">Know what's exploited.<span>Know if you run it.</span></h1>
          <p class="home-lede">cvefeed ranks every new CVE by evidence that attackers use it, then checks your lockfiles against that list on every build, in the browser, in CI and in your coding agent.</p>
        </div>
        <div class="home-cta">
          <div class="hm-actions">
            <a class="btn home-btn" href="${SIGN_UP}" data-when="out">Create an account</a>
            <a class="btn home-btn" href="/scans" data-when="in">Open your workspace</a>
            <a class="btn2 home-btn" href="/feed">Browse the feed</a>
          </div>
          <p class="home-cta-note" data-when="out">Then add your first project. Need more for your team? <a href="/pricing">See plans</a>.</p>
          <a class="home-gh" href="${CLIENT_REPO}" rel="noopener">${GITHUB_MARK}<span>The CLI and GitHub Action are open source: <strong>d0gra/cvefeed-client</strong></span></a>
        </div>
      </div>
      ${WATCH_SECTION}
      <div class="home-tour">
        <div class="home-tabs" role="tablist" aria-label="Product tour">${tabs}</div>
        ${panels}
      </div>
      ${logos}
    </section>

    <section class="home-sec home-try" id="try" aria-labelledby="home-try-title">
        <form class="home-try-form" id="home-try-form">
          <div class="home-try-head">
            <label id="home-try-title" for="home-try-input"><strong>Check a lockfile now</strong><span>No account needed, and nothing is saved.</span></label>
            <div class="home-try-samples" role="group" aria-label="Load a sample lockfile"><span>Try a sample:</span>${[['npm', 'npm'], ['python', 'Python'], ['go', 'Go'], ['rust', 'Rust']]
              .map(([id, label]) => `<button type="button" data-sample="${id}">${label}</button>`)
              .join('')}</div>
          </div>
          <textarea id="home-try-input" name="manifest" rows="6" spellcheck="false" autocomplete="off" required placeholder="Paste a lockfile here: package-lock.json, requirements.txt, go.mod, Cargo.lock…"></textarea>
          <div class="home-try-foot">
            <dl class="home-eco" aria-label="Supported lockfiles">${supportedEcosystems()
              .map((e) => `<div><dt>${escapeHtml(e.label)}</dt><dd>${e.files.map((f) => `<code>${escapeHtml(f)}</code>`).join(' ')}</dd></div>`)
              .join('')}</dl>
            <button class="btn home-btn" type="submit">Check for exploitable versions</button>
          </div>
          <p class="home-try-status" id="home-try-status" role="status"></p>
        </form>
        <div class="home-try-result" id="home-try-result" hidden></div>
      </section>

    ${story}
    ${due}

    <section class="home-sec" aria-labelledby="home-places-title">
      <p class="home-eyebrow">One answer, three places</p>
      <h2 id="home-places-title" class="home-h2">Wherever the question comes up, the ranking is the same.</h2>
      <div class="home-places">
        <div>
          <h3>In CI</h3>
          <p>Every build sends its lockfile. The scan shows what changed since the last one, and can fail the job when something exploited lands.</p>
          <pre class="home-code home-code-yaml"><span class="t-dim"># .github/workflows/cvefeed.yml</span>
- uses: d0gra/cvefeed-client@v0
  with:
    fail-on: exploit
    api-key: \${{ secrets.CVEFEED_API_KEY }}</pre>
          <span class="home-links"><a href="/docs">Set up CI →</a><a href="${CLIENT_REPO}" rel="noopener">Source on GitHub</a></span>
        </div>
        <div>
          <h3>In the browser</h3>
          <p>Paste a lockfile, or open any CVE: the deadline and required action, each exploit by maturity, EPSS, and the versions that fix it.</p>
          <div class="home-mini">
            <span class="vid">CVE-2025-29927</span>
            <strong>Next.js middleware authorization bypass</strong>
            <span class="pill pill-crit"><span class="dot dot-crit"></span>In the wild</span>
            <dl><div><dt>Metasploit</dt><dd>nextjs_middleware_auth_bypass</dd></div><div><dt>Exploit-DB</dt><dd>52124</dd></div><div><dt>Fixed in</dt><dd class="ok">12.3.5 · 13.5.9 · 14.2.25 · 15.2.3</dd></div></dl>
          </div>
          <a href="/dependencies">Check a lockfile →</a>
        </div>
        <div>
          <h3>In your agent</h3>
          <p>An MCP server for Claude, Cursor, VS Code and Codex. The model answers from the feed, not from memory.</p>
          <pre class="home-code"><span class="t-dim">$</span> ${escapeHtml(claudeCommand)}</pre>
          <a href="/mcp">Connect your agent →</a>
        </div>
      </div>
    </section>

    ${research}

    <section class="home-sec" aria-labelledby="home-compare-title">
      <p class="home-eyebrow">Compared</p>
      <h2 id="home-compare-title" class="home-h2">What you would otherwise piece together.</h2>
      <div class="tablewrap scroll home-compare"><table class="t">
        <thead><tr><th><span class="sr-only">Capability</span></th><th class="home-us">cvefeed</th><th>CVE databases</th><th>Vendor alert feeds</th><th>Commercial exploit intel</th></tr></thead>
        <tbody>
          <tr><td>Ranked by exploit evidence</td><td class="ok">Yes</td><td class="faint">No</td><td class="faint">No</td><td>Yes</td></tr>
          <tr><td>KEV deadline and exploit links on each CVE</td><td class="ok">Yes</td><td class="faint">Partly</td><td class="faint">Partly</td><td>Yes</td></tr>
          <tr><td>Lockfile check at installed versions</td><td class="ok">Yes</td><td class="faint">No</td><td class="faint">No</td><td>Varies</td></tr>
          <tr><td>MCP server for coding agents</td><td class="ok">Yes</td><td class="faint">No</td><td class="faint">No</td><td>Varies</td></tr>
          <tr><td>Plans</td><td class="home-us"><a href="/pricing">Free and Enterprise</a></td><td>Free</td><td>Free tier</td><td>Talk to sales</td></tr>
        </tbody>
      </table></div>
    </section>

    <section class="home-sec home-faq" aria-labelledby="home-faq-title">
      <h2 id="home-faq-title" class="home-h2">Questions</h2>
      <dl>${HOME_FAQ.map(([q, a]) => `<div><dt>${escapeHtml(q)}</dt><dd>${escapeHtml(a)}</dd></div>`).join('')}</dl>
    </section>
  </div>
  <script>
  (function () {
    var tabs = [].slice.call(document.querySelectorAll('.home-tabs [role="tab"]'));
    function show(tab, focus) {
      tabs.forEach(function (t) {
        var on = t === tab;
        t.setAttribute('aria-selected', on);
        t.tabIndex = on ? 0 : -1;
        document.getElementById(t.getAttribute('aria-controls')).hidden = !on;
      });
      if (focus) tab.focus();
    }
    tabs.forEach(function (t, i) {
      t.addEventListener('click', function () { show(t); });
      t.addEventListener('keydown', function (e) {
        var d = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
        if (d) { e.preventDefault(); show(tabs[(i + d + tabs.length) % tabs.length], true); }
      });
    });
  })();
  // The watch-and-alert animation runs only while it is on screen.
  (function () {
    var stage = document.querySelector('.hw-stage');
    if (!stage || !window.IntersectionObserver) return;
    stage.classList.add('js-anim');
    new IntersectionObserver(function (entries) {
      entries.forEach(function (e) { stage.classList.toggle('is-on', e.isIntersecting); });
    }, { threshold: 0.35 }).observe(stage);
  })();
  </script>`;

  // WebMCP: the tools a browser agent can call on this page. Loaded deferred,
  // and inert in browsers that have no navigator.modelContext.
  const webmcp = `<script src="/assets/webmcp.js${v}" defer></script><script type="module" src="/assets/homeTry.js${v}"></script>`;

  return layout({
    title: 'cvefeed: know what is exploited, and whether you run it',
    description:
      'cvefeed ranks every new CVE by evidence of exploitation and checks your lockfiles against it on every build: a live feed, a dependency check and an MCP server.',
    canonical,
    body: body + webmcp,
    current: '/',
    assetVersion,
    jsonLd: [
      websiteJsonLd(origin),
      organizationJsonLd(origin),
      {
        '@context': 'https://schema.org',
        '@type': 'WebApplication',
        name: 'cvefeed',
        url: `${origin}/`,
        applicationCategory: 'SecurityApplication',
        operatingSystem: 'Any',
        description: 'Vulnerability intelligence ranked by real-world exploitation, with a dependency check and an MCP server for AI agents.',
        offers: { '@type': 'Offer', name: 'Free plan', price: '0', priceCurrency: 'USD', url: `${origin}/pricing` },
        screenshot: `${origin}/og.png`,
      },
      {
        '@context': 'https://schema.org',
        '@type': 'FAQPage',
        mainEntity: HOME_FAQ.map(([q, a]) => ({ '@type': 'Question', name: q, acceptedAnswer: { '@type': 'Answer', text: a } })),
      },
    ],
  });
}

/**
 * The homepage as Markdown, for an agent that asks for it with
 * Accept: text/markdown. The same facts as the HTML - the feed's own numbers,
 * the top of the exploited list, the screens, the tools and the questions -
 * without the chrome, so it costs a fraction of the tokens.
 */
export function homeMarkdown({ top = [], exploitedTotal = 0, origin }) {
  const link = (path) => `${origin}${path}`;
  const line = (item) => {
    const deadline = item.kev?.dueDate ? `, KEV deadline ${String(item.kev.dueDate).slice(0, 10)}` : '';
    const score = item.score != null ? `CVSS ${item.score}` : 'unscored';
    const title = String(item.title ?? '').replace(/\s+/g, ' ').trim();
    return `- [${item.cveId}](${link(`/cve/${encodeURIComponent(item.cveId)}`)}) - ${score}${deadline}${title ? `: ${title}` : ''}`;
  };

  return `# cvefeed

> Vulnerabilities, ranked by whether anyone is exploiting them. A live feed of every new CVE, a dependency check, and an MCP server for AI agents. No account needed to browse.

## Pages

- [Feed](${link('/feed')}): every new CVE, ranked by exploitation
- [Exploited](${link('/exploited')}): ${exploitedTotal} vulnerabilities confirmed exploited in the wild
- [Dependency check](${link('/dependencies')}): paste a lockfile; get vulnerable packages at their installed versions
- [AI stack](${link('/ai-stack')}): inference servers, agent frameworks, MCP servers, vector stores
- [API and MCP](${link('/mcp')}): connect an agent or call the HTTP API
- [About](${link('/about')}) and [contact](${link('/about#contact')})
- [Terms](${link('/terms')})
- [llms.txt](${link('/llms.txt')}): the full description for agents
- [MCP Server Card](${link('/.well-known/mcp/server-card.json')})

## Exploited now

${top.length ? top.map(line).join('\n') : '- No exploited vulnerabilities in the current window.'}

## MCP tools

Endpoint: ${origin}/mcp (streamable HTTP, no authentication)

${TOOLS.map(([name, text]) => `- \`${name}\` - ${text}`).join('\n')}

## HTTP API

- \`GET ${origin}/api/feed\` - the feed, with query, severity, source, stack, exploited, sort and paging
- \`GET ${origin}/api/cve/:id\` - one record
- \`POST ${origin}/api/dependencies/check\` - dependency sweep (needs an API key from ${origin}/mcp as a bearer token)
`;
}
