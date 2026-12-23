/**
 * Pricing at /pricing: two plans.
 *
 * Free is what an account gets today, with the limits the service actually
 * enforces (docs/dependencies#limits, the MCP gateway's new-account tier).
 * Enterprise has no list price: "Talk to sales" opens a Cal.com booking over
 * the page (public/assets/cal.js) and falls back to the booking page itself.
 */
import { breadcrumbJsonLd, escapeHtml, faqJsonLd, layout, ICON_CHECK } from './layout.js';

/** The Cal.com event the Enterprise button books. */
export const CAL_LINK = 'cve.zerocrew.in/30min';

/** A "Talk to sales" control: opens the Cal.com popup, or the booking page without script. */
export function salesButton(label = 'Talk to sales', cls = 'btn') {
  return `<a class="${cls}" href="https://cal.com/${CAL_LINK}" target="_blank" rel="noopener" data-cal-link="${CAL_LINK}" data-cal-namespace="30min" data-cal-config='{"layout":"week_view","useSlotsViewOnSmallScreen":"true"}'>${escapeHtml(label)}</a>`;
}

/** Load once on any page that shows salesButton(). */
export const calScript = (v = '') => `<script src="/assets/cal.js${v}" defer></script>`;

const FREE = [
  ['The full feed', 'Every new CVE ranked by exploit evidence, with KEV deadlines, exploit links and EPSS. No account needed to browse.'],
  ['Dependency checks', '10 checks an hour, up to 2,000 packages each, from the browser, the CLI or CI.'],
  ['Your workspace', 'Projects, scan history, a feed of your own dependencies and the opt-in inventory.'],
  ['Triage decisions', 'Mark findings not affected, fixed or risk accepted, with a reason and an end date, and export them as OpenVEX.'],
  ['MCP server', '60 calls an hour for Claude, Cursor, VS Code and Codex.'],
  ['API keys', 'For CI and headless agents, drawing on your account’s allowance.'],
  ['Community support', 'Through the public issue tracker.'],
];

const ENTERPRISE = [
  ['Everything in Free', ''],
  ['Alerts in Slack, Teams or a webhook', 'Hear within the hour when a new advisory hits one of your packages, lands in CISA KEV, gets a public exploit, or an accepted risk is about to end.'],
  ['Hourly dependency refresh', 'Every project you keep is re-matched against OSV.dev each hour, so your feed is current before anyone opens it.'],
  ['Higher limits from day one', '600 MCP calls and 60 dependency checks an hour, raised further to match your volume.'],
  ['Limits set for your volume', 'MCP calls, dependency checks and API usage sized to your teams and pipelines.'],
  ['Onboarding with the team', 'Help wiring cvefeed into your CI, your agents and your triage process.'],
  ['Direct support', 'A named contact instead of the public tracker.'],
  ['Invoicing and agreed terms', 'Billing, procurement and security review handled with you.'],
];

const QUESTIONS = [
  ['Do I need an account to use cvefeed?', 'No. The feed, every vulnerability page and the API’s read endpoints work without one. An account adds the dependency check, your workspace, API keys and the MCP server.'],
  ['What happens when I reach a Free limit?', 'Requests over the hourly allowance are refused until the hour rolls over, and the meter on your account page shows what is left. Nothing is charged.'],
  ['How is Enterprise priced?', 'By the volume and support you need. Book a call and we will agree it with you.'],
  ['Can I move from Free to Enterprise later?', 'Yes. Your account, projects, scan history and API keys stay as they are; only the limits and support change.'],
];

const list = (items) =>
  `<ul class="price-list">${items
    .map(([t, d]) => `<li>${ICON_CHECK}<div><strong>${escapeHtml(t)}</strong>${d ? `<span>${escapeHtml(d)}</span>` : ''}</div></li>`)
    .join('')}</ul>`;

export function pricingPage({ origin, canonical, assetVersion }) {
  const v = assetVersion ? `?v=${encodeURIComponent(assetVersion)}` : '';
  const body = `<div class="price">
    <header class="price-head">
      <h1>Pricing</h1>
      <p class="lede">Start on Free with the feed, dependency checks and the MCP server. Move to Enterprise when your teams need more volume and a direct line to us.</p>
    </header>

    <div class="price-plans">
      <section class="price-plan" aria-labelledby="plan-free">
        <h2 id="plan-free">Free</h2>
        <p class="price-tag"><strong>$0</strong><span>For individuals and small teams</span></p>
        <a class="btn2 price-cta" href="/signin?next=%2Fscans%2Fnew" data-when="out">Create an account</a>
        <a class="btn2 price-cta" href="/scans" data-when="in">Open your workspace</a>
        ${list(FREE)}
      </section>

      <section class="price-plan price-plan-ent" aria-labelledby="plan-ent">
        <h2 id="plan-ent">Enterprise</h2>
        <p class="price-tag"><strong>Custom</strong><span>For security and platform teams</span></p>
        ${salesButton('Talk to sales', 'btn price-cta')}
        ${list(ENTERPRISE)}
      </section>
    </div>

    <section class="price-faq" aria-labelledby="price-faq-title">
      <h2 id="price-faq-title">Questions</h2>
      <dl>${QUESTIONS.map(([q, a]) => `<div><dt>${escapeHtml(q)}</dt><dd>${escapeHtml(a)}</dd></div>`).join('')}</dl>
    </section>
  </div>`;

  return layout({
    title: 'Pricing: Free and Enterprise plans | cvefeed',
    description: 'cvefeed plans: Free, with the exploit-ranked feed, dependency checks and an MCP server, and Enterprise, with limits sized to your volume and direct support.',
    canonical,
    body: body + calScript(v),
    current: '/pricing',
    assetVersion,
    jsonLd: [breadcrumbJsonLd(origin, [['Home', '/'], ['Pricing', '/pricing']]), faqJsonLd(QUESTIONS)],
  });
}
