/**
 * /terms - the Terms of Service: using cvefeed, accounts, the API and MCP,
 * and the terms for submitting and using community proofs of concept.
 *
 * Written to be read, not to be hidden behind. Google asks for a public Terms
 * of Service URL before it will show the app's name on its sign-in screen;
 * this is that page. The proof-of-concept sections keep their old anchors so
 * existing links still land.
 *
 * No governing law or company is named: that is the operator's to state, not
 * something to guess here.
 */
import config from '../config.js';
import { breadcrumbJsonLd, escapeHtml, ISSUES_URL, layout } from './layout.js';
import { ACKNOWLEDGEMENTS, LICENSES } from '../lib/validatePoc.js';

export const TERMS_UPDATED = '2026-12-19';

export function termsPage({ origin, canonical, assetVersion }) {
  const acks = Object.values(ACKNOWLEDGEMENTS)
    .map((t) => `<li>${escapeHtml(t)}</li>`)
    .join('');
  const licenses = Object.values(LICENSES)
    .map((t) => `<li>${escapeHtml(t)}</li>`)
    .join('');
  const contact = config.contactEmail
    ? `email <a href="mailto:${escapeHtml(config.contactEmail)}">${escapeHtml(config.contactEmail)}</a>`
    : `open an issue on the <a href="${ISSUES_URL}" rel="noopener">public tracker</a>`;
  const updated = new Date(`${TERMS_UPDATED}T00:00:00Z`).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

  const sections = [
    ['agreement', 'Agreeing to these terms'],
    ['the-service', 'What cvefeed is'],
    ['accounts', 'Accounts'],
    ['acceptable-use', 'Acceptable use'],
    ['api-and-limits', 'The API, MCP and limits'],
    ['your-content', 'Your content'],
    ['what-you-may-submit', 'Submitting a proof of concept'],
    ['licensing-of-your-contribution', 'Licensing of your contribution'],
    ['using-what-is-shown', 'Using what is shown here'],
    ['earning-and-what-this-is-not', 'Earning, and what this is not'],
    ['third-party-data', 'Third-party data'],
    ['disclaimers', 'Disclaimers and liability'],
    ['ending', 'Suspension and closing an account'],
    ['changes', 'Changes to these terms'],
    ['removal', 'Removal and contact'],
  ];

  const body = `<div class="split" style="margin-top:0"><article class="doc main-col">
    <nav class="crumbs"><a href="/feed">Feed</a> <span>/</span> <span>Terms</span></nav>
    <h1>Terms of Service</h1>
    <p class="lede">The terms for using cvefeed: the website, the API, the MCP server and the CLI, and for
    submitting and using community proofs of concept. Plain language; it is not legal advice.
    Last updated ${escapeHtml(updated)}.</p>

    <section class="block" id="agreement">
      <h2>Agreeing to these terms</h2>
      <p>By using cvefeed, or by creating an account, you agree to these terms and to the
      <a href="/privacy">privacy policy</a>. If you use cvefeed on behalf of an organisation, you agree for
      it and confirm you may. If you do not agree, do not use the service.</p>
    </section>

    <section class="block" id="the-service">
      <h2>What cvefeed is</h2>
      <p>cvefeed gathers public vulnerability information, ranks it by evidence of real-world exploitation,
      and lets you check your own dependencies against it, from the browser, the API, the CLI, CI, or an AI
      agent over MCP. It is offered on two <a href="/pricing">plans</a>: Free, within the limits shown on the
      pricing page, and Enterprise, which is arranged with the operator under a separate written agreement.
      Nothing is charged without your agreement.</p>
      <p>Features may change, be limited or be withdrawn. We try to keep the service available but do not
      promise that it always will be.</p>
    </section>

    <section class="block" id="accounts">
      <h2>Accounts</h2>
      <ul class="term-list">
        <li>You sign in with Google or GitHub. You must be at least 16, and the account is for one person.</li>
        <li>Keep your API keys secret. Anything done with your account or keys is your responsibility; revoke a
        key from <a href="/account/keys">API keys</a> as soon as you think it has leaked.</li>
        <li>Do not create accounts to get around limits, or use someone else's account without permission.</li>
      </ul>
    </section>

    <section class="block" id="acceptable-use">
      <h2>Acceptable use</h2>
      <p>You agree not to:</p>
      <ul class="term-list">
        <li>attack, probe or disrupt cvefeed itself, or try to reach other people's data (report flaws through the <a href="/security">security policy</a> instead);</li>
        <li>get around rate limits or quotas, for example by rotating keys, accounts or network addresses;</li>
        <li>scrape the site in bulk instead of using the documented <a href="/docs/api">API</a>;</li>
        <li>use anything here to access, test or harm systems you do not own or have explicit permission to test;</li>
        <li>upload material you have no right to share, or that contains personal data or live credentials;</li>
        <li>break the law, or help anyone else do so.</li>
      </ul>
    </section>

    <section class="block" id="api-and-limits">
      <h2>The API, MCP and limits</h2>
      <p>Use of the API and the MCP server is metered. Signed-in accounts get the allowance shown on the
      <a href="/account">account page</a>; anonymous use gets less. We may change allowances, and may slow or
      block traffic that threatens the service for everyone. Keys and MCP authorisations can be revoked.</p>
      <p>You may build on the API, including in commercial tools, within these limits. Say where the data came
      from, and do not present cvefeed's rankings as your own analysis.</p>
    </section>

    <section class="block" id="your-content">
      <h2>Your content</h2>
      <p>Lockfiles, manifests and the results of your checks stay yours. You let us process them only to run
      the service for you: reading package versions, matching them to advisories and keeping the history and
      inventory described in the <a href="/privacy">privacy policy</a>. The lockfile itself is never kept.</p>
    </section>

    <section class="block" id="what-you-may-submit">
      <h2>Submitting a proof of concept</h2>
      <p>Proofs of concept for <strong>publicly disclosed</strong> vulnerabilities only, ones that
      already have a published CVE. Text only; there are no file uploads. By submitting, you confirm each
      of the following:</p>
      <ul class="term-list">${acks}</ul>
      <p>Submissions are <strong>reviewed before they appear</strong> and may be edited for formatting or
      rejected for any reason. We may remove anything at any time. What is stored with a submission is set
      out in the <a href="/privacy#proofs-of-concept">privacy policy</a>.</p>
    </section>

    <section class="block" id="licensing-of-your-contribution">
      <h2>Licensing of your contribution</h2>
      <p>You choose how your PoC may be reused. The options are:</p>
      <ul class="term-list">${licenses}</ul>
      <p>You keep ownership; you grant this site a non-exclusive right to host and display the submission
      under the licence you pick, and to remove it.</p>
    </section>

    <section class="callout callout-exploit" id="using-what-is-shown">
      <h2>Using what is shown here</h2>
      <p>Community PoCs are <strong>unverified</strong> and provided for authorised security testing,
      defence and education. Run them only against systems you own or have explicit permission to test.
      Unauthorised access to computer systems is a crime in most jurisdictions (for example the US
      Computer Fraud and Abuse Act and the UK Computer Misuse Act). You are responsible for how you use them.</p>
    </section>

    <section class="block" id="earning-and-what-this-is-not">
      <h2>Earning, and what this is not</h2>
      <p>This platform does not buy, sell, or broker exploits, and does not pay for submissions. For
      legitimate ways to be paid for vulnerability research, see <a href="/earn">earning</a>.</p>
    </section>

    <section class="block" id="third-party-data">
      <h2>Third-party data</h2>
      <p>Vulnerability records come from public sources, among them NVD, the CISA Known Exploited
      Vulnerabilities catalogue, the GitHub Advisory Database, the EU Vulnerability Database and OSV.dev, and are
      supplied as those sources publish them, under their own terms. Exploit references point to third-party
      sites we do not control. Those sources can be late, incomplete or wrong, and so can our matching and
      ranking built on them.</p>
    </section>

    <section class="block" id="disclaimers">
      <h2>Disclaimers and liability</h2>
      <p>cvefeed is provided <strong>“as is” and “as available”</strong>, without warranties of any kind,
      including accuracy, completeness, fitness for a purpose and uninterrupted service. A clean check does not
      mean you are not vulnerable; it is one input to your security decisions, not a replacement for them.</p>
      <p>To the fullest extent the law allows, the operator of cvefeed is not liable for indirect or
      consequential loss, lost profits or data, or harm arising from security decisions made using the
      service, and total liability for any claim is limited to the amount you paid for the service in the
      twelve months before it (on the Free plan, nothing). Nothing here limits liability that the law does
      not allow to be limited.</p>
    </section>

    <section class="block" id="ending">
      <h2>Suspension and closing an account</h2>
      <p>You can stop using cvefeed at any time, and ask for your account to be deleted as the
      <a href="/privacy#your-choices">privacy policy</a> describes. We may suspend or close an account, revoke
      keys or block access that breaks these terms or puts the service or others at risk, with notice where
      that is practical.</p>
    </section>

    <section class="block" id="changes">
      <h2>Changes to these terms</h2>
      <p>We may update these terms. The current version is always on this page with its date; for a change
      that matters, we will say so on the site before it takes effect. Using cvefeed after a
      change means you accept it.</p>
    </section>

    <section class="block" id="removal">
      <h2>Removal and contact</h2>
      <p>If you are an affected vendor or the author and want a submission removed, or you believe content
      here infringes your rights or breaches these terms, ${contact} and it will be reviewed promptly. For any
      other question about these terms, ${contact}.</p>
    </section>
  </article>
  <aside class="side right terms-toc"><div class="card card-pad"><div class="lbl">On this page</div><nav class="toc">${sections
    .map(([id, label]) => `<a href="#${id}">${escapeHtml(label)}</a>`)
    .join('')}</nav></div>
    <div class="card card-pad"><div class="lbl">Related</div><nav class="toc"><a href="/privacy">Privacy policy</a><a href="/security">Security</a><a href="/earn">Getting paid for research</a><a href="/docs/api">API reference</a></nav></div></aside></div>`;

  return layout({
    title: 'Terms of Service | cvefeed',
    description:
      'The terms for using cvefeed: accounts, acceptable use, the API and MCP limits, your content, community proofs of concept, and disclaimers.',
    canonical,
    body,
    current: '',
    assetVersion,
    jsonLd: [breadcrumbJsonLd(origin, [['Feed', '/feed'], ['Terms', '/terms']])],
  });
}

export default { termsPage };
