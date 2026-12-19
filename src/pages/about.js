/**
 * About and contact.
 *
 * The page that answers "is this a real service, who runs it and how do I
 * reach them". It names what the service is and where its data comes from,
 * and gives the contact routes that exist: the public issue tracker always,
 * and an address only when CONTACT_EMAIL is set. No address is invented.
 */
import config from '../config.js';
import { breadcrumbJsonLd, escapeHtml, ISSUES_URL, layout, REPO_URL } from './layout.js';

export function aboutPage({ origin, canonical, assetVersion }) {
  const email = config.contactEmail
    ? `<li>Email: <a href="mailto:${escapeHtml(config.contactEmail)}">${escapeHtml(config.contactEmail)}</a></li>`
    : '';

  const body = `<div class="split" style="margin-top:0"><article class="doc main-col">
    <nav class="crumbs"><a href="/feed">Feed</a> <span>/</span> <span>About</span></nav>
    <h1>About cvefeed</h1>
    <p class="lede">cvefeed ranks published vulnerabilities by evidence that someone is exploiting them,
    and makes that ranking available to people and to AI agents. Browsing needs no account; accounts start on the Free plan, and teams can move to Enterprise (see <a href="/pricing">pricing</a>).</p>

    <section class="block" id="what-it-is">
      <h2>What it is</h2>
      <p>Every new CVE is merged by identifier from five public registers: NVD, CISA's Known Exploited
      Vulnerabilities catalog, GitHub Advisories, ENISA's EUVD and CISA advisories. Each record is then
      enriched with whether exploit code exists and how reachable it is: Metasploit modules, Exploit-DB
      entries, Nuclei templates and public proof-of-concept code.</p>
      <p>The same data is served as a web feed, a JSON API, a dependency check, and an
      <a href="/mcp">MCP server</a> for agent clients.</p>
    </section>

    <section class="block" id="where-the-data-comes-from">
      <h2>Where the data comes from</h2>
      <p>Records are only as current as the registers they come from. When a register is slow or refuses
      requests, the feed says so: check <a href="/healthz">the health endpoint</a> or <code>feed_status</code>
      before reading an empty result as "nothing exists".</p>
    </section>

    <section class="block" id="contact">
      <h2>Contact</h2>
      <p>For bugs, data problems, removal requests and corrections, open an issue on the public tracker:</p>
      <ul class="term-list">
        <li>Issues: <a href="${ISSUES_URL}" rel="noopener">${escapeHtml(ISSUES_URL)}</a></li>
        <li>Source code: <a href="${REPO_URL}" rel="noopener">${escapeHtml(REPO_URL)}</a></li>
        ${email}
      </ul>
      <p>To report a security flaw in cvefeed itself, do not open a public issue: follow the
      <a href="/security">vulnerability disclosure policy</a>.</p>
      <p>Community proof-of-concept removals and submission questions are covered in the
      <a href="/terms">terms of service</a>.</p>
    </section>

    <section class="block" id="terms">
      <h2>Terms</h2>
      <p>How community proofs of concept may be submitted and used is set out in the
      <a href="/terms">terms</a>. Vulnerability data is third-party content, supplied as published.</p>
    </section>
  </article></div>`;

  return layout({
    title: 'About cvefeed: what it is and how to contact us',
    description:
      'What cvefeed is, where its vulnerability data comes from, and how to contact the operator: the public issue tracker and, where configured, an email address.',
    canonical,
    body,
    current: '',
    assetVersion,
    width: 'narrow',
    jsonLd: [
      breadcrumbJsonLd(origin, [
        ['Home', '/'],
        ['About', '/about'],
      ]),
    ],
  });
}
