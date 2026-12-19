/**
 * /privacy - what cvefeed collects, why, who else sees it, and how to have it
 * removed.
 *
 * Written from what the code does, not from a template: if a change here
 * starts keeping or sending something new, this page changes with it. Google
 * also requires a privacy policy URL before it will show the app's name on
 * its sign-in screen.
 *
 * Analytics is described only when it is switched on (CLARITY_PROJECT_ID),
 * and the contact email only when one is configured, so the page never claims
 * something this host does not do.
 */
import config from '../config.js';
import { breadcrumbJsonLd, escapeHtml, ISSUES_URL, layout } from './layout.js';

export const PRIVACY_UPDATED = '2026-12-19';

export function privacyPage({ origin, canonical, assetVersion }) {
  const analytics = Boolean(config.clarityProjectId);
  const contact = config.contactEmail
    ? `email <a href="mailto:${escapeHtml(config.contactEmail)}">${escapeHtml(config.contactEmail)}</a>`
    : `open an issue on the <a href="${ISSUES_URL}" rel="noopener">public tracker</a> (do not include personal details there; say you want to be contacted)`;
  const updated = new Date(`${PRIVACY_UPDATED}T00:00:00Z`).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

  const sections = [
    ['short-version', 'The short version'],
    ['without-an-account', 'Without an account'],
    ['your-account', 'Your account'],
    ['dependency-checks', 'Dependency checks'],
    ['agents-and-api', 'AI agents and the API'],
    ['proofs-of-concept', 'Proof-of-concept submissions'],
    ['who-else', 'Who else processes data'],
    ['browser-storage', 'Cookies and browser storage'],
    ['your-choices', 'Your choices and deleting data'],
    ['changes', 'Changes and contact'],
  ];

  const body = `<div class="split" style="margin-top:0"><article class="doc main-col">
    <nav class="crumbs"><a href="/feed">Feed</a> <span>/</span> <span>Privacy</span></nav>
    <h1>Privacy policy</h1>
    <p class="lede">What cvefeed collects, why, who else handles it, and how to have it removed.
    Plain language; it is not legal advice. Last updated ${escapeHtml(updated)}.</p>

    <section class="block" id="short-version">
      <h2>The short version</h2>
      <ul class="term-list">
        <li>Reading the feed needs no account, and we do not build a profile of you.</li>
        <li>An account holds your name, email and the ID from the provider you signed in with (Google or GitHub). No password is ever stored here.</li>
        <li>Dependency checks keep the findings, never the lockfile. Your full package list is kept only if you turn the inventory on.</li>
        <li>We do not sell personal data, and we do not use it for advertising.</li>
      </ul>
    </section>

    <section class="block" id="without-an-account">
      <h2>Without an account</h2>
      <p>Browsing the site and calling the public API needs no sign-in. Like any web server, ours sees your
      network address with each request. We use it to apply rate limits, and where we keep anything for
      abuse prevention we keep a one-way hash of the address, not the address itself.</p>
      ${
        analytics
          ? `<p>We use Microsoft Clarity to understand how pages are used: which pages are visited, clicks,
      scrolling and errors, so we can fix what is confusing or broken. Clarity sets its own cookies and
      processes this on Microsoft's behalf under the
      <a href="https://privacy.microsoft.com/privacystatement" rel="noopener">Microsoft privacy statement</a>.</p>`
          : '<p>We run no third-party analytics or advertising trackers.</p>'
      }
    </section>

    <section class="block" id="your-account">
      <h2>Your account</h2>
      <p>You sign in with Google or GitHub. From the provider we receive your name, email address, profile
      picture where there is one, and the provider's ID for your account. We use these only to identify
      your account, show it back to you, and contact you about it if we must. We never see or store your
      Google or GitHub password, and we ask for no access beyond your basic profile.</p>
      <p>With your account we keep: your usage against the hourly limits; the API keys you create (stored as a
      one-way hash, so the key itself is shown to you once and cannot be recovered); and the dependency
      checks described below.</p>
    </section>

    <section class="block" id="dependency-checks">
      <h2>Dependency checks</h2>
      <p>When you check a lockfile or manifest, from the browser, the CLI or CI, we read it to find the
      package names and versions, match them against advisories, and then discard the file. <strong>The
      lockfile itself is never kept.</strong></p>
      <p>Signed in, each check is saved to your history: the project name, the vulnerable packages found and
      what to upgrade to, and, for checks run in CI, the CI provider, repository, branch, commit and a link
      to the run, as your CI reports them.</p>
      <p>If you turn on the <a href="/scans/inventory">dependency inventory</a>, each check also keeps the
      full list of packages it found, as ecosystem, name and version, so the feed can show advisories that
      affect you later. It is off by default and visible only to you.</p>
    </section>

    <section class="block" id="agents-and-api">
      <h2>AI agents and the API</h2>
      <p>When an AI agent uses cvefeed over MCP or an API key, we log each call: the tool used, a short
      summary of its arguments, the outcome, the client's name and a hash of the network address. We use the
      log to enforce limits, show you your usage, and find abuse and bugs.</p>
      <p>When an agent asks to research a vulnerability by name, only the search phrase is sent to a
      third-party web search provider. Your dependency lists, lockfiles and account details are never sent.</p>
    </section>

    <section class="block" id="proofs-of-concept">
      <h2>Proof-of-concept submissions</h2>
      <p>If you submit a proof of concept, we keep the submission, any contact you give (kept private, never
      displayed) and a one-way hash of your network address. See the <a href="/terms">terms</a> for how
      submissions are reviewed and licensed.</p>
    </section>

    <section class="block" id="who-else">
      <h2>Who else processes data</h2>
      <p>These services handle data on our behalf, or receive it because the feature needs them:</p>
      <ul class="term-list">
        <li><strong>Supabase</strong> runs sign-in and stores accounts, keys, usage and check history.</li>
        <li><strong>Google and GitHub</strong> handle sign-in when you choose them, under their own privacy policies.</li>
        <li><strong>OSV.dev</strong> (run by Google) receives package names and versions to look up advisories. Nothing that identifies you is sent with them.</li>
        <li><strong>A web search provider</strong> receives research phrases, as described above.</li>
        <li><strong>Google Fonts</strong> serves the site's typefaces, so your browser contacts Google when it loads a page.</li>
        ${analytics ? '<li><strong>Microsoft Clarity</strong> provides usage analytics, as described above.</li>' : ''}
        <li><strong>Our hosting provider</strong> runs the servers and sees ordinary request traffic.</li>
      </ul>
      <p>Some of these are in other countries, including the United States. We share personal data with no one
      else, except where the law requires it.</p>
    </section>

    <section class="block" id="browser-storage">
      <h2>Cookies and browser storage</h2>
      <p>cvefeed sets no cookies of its own. When you sign in, your session is kept in your browser's local
      storage for up to an hour and removed when you sign out.${
        analytics ? ' Microsoft Clarity sets its own cookies, described above.' : ''
      }</p>
    </section>

    <section class="block" id="your-choices">
      <h2>Your choices and deleting data</h2>
      <ul class="term-list">
        <li>Delete any saved check, or all of them, from your <a href="/scans">dashboard</a>.</li>
        <li>Turn the dependency inventory off at any time from <a href="/scans/inventory">its page</a>; that also deletes the package lists it kept.</li>
        <li>Revoke API keys from <a href="/account/keys">API keys</a>.</li>
        <li>To have your account and everything attached to it deleted, or to get a copy of what we hold, ${contact}. We act on requests within 30 days.</li>
      </ul>
      <p>We keep account data for as long as the account exists, and delete it when the account is deleted.
      Depending on where you live, you may have further rights over your data, including to object or
      complain to a data protection authority.</p>
    </section>

    <section class="block" id="changes">
      <h2>Changes and contact</h2>
      <p>If this policy changes, the new version goes on this page with a new date. For any question about
      privacy, ${contact}. To report a security problem, follow the <a href="/security">security policy</a>.</p>
      <p>cvefeed is not intended for children under 16.</p>
    </section>
  </article>
  <aside class="side right terms-toc"><div class="card card-pad"><div class="lbl">On this page</div><nav class="toc">${sections
    .map(([id, label]) => `<a href="#${id}">${escapeHtml(label)}</a>`)
    .join('')}</nav></div>
    <div class="card card-pad"><div class="lbl">Related</div><nav class="toc"><a href="/terms">Terms</a><a href="/security">Security</a><a href="/about#contact">Contact</a></nav></div></aside></div>`;

  return layout({
    title: 'Privacy policy | cvefeed',
    description:
      'What cvefeed collects and why: sign-in with Google or GitHub, dependency checks that never keep the lockfile, and how to have your data deleted.',
    canonical,
    body,
    current: '',
    assetVersion,
    jsonLd: [breadcrumbJsonLd(origin, [['Feed', '/feed'], ['Privacy', '/privacy']])],
  });
}

export default { privacyPage };
