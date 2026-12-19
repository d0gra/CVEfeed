/**
 * Vulnerability disclosure policy, and the security.txt that points to it.
 *
 * This covers flaws in cvefeed itself: the site, its API, the MCP server and
 * the source repository. It is not a place to report bugs in the third-party
 * software the feed lists; those go to that vendor or its CNA, and the page
 * says so, because people will try.
 *
 * Private reports go through GitHub's private vulnerability reporting, which
 * always exists, and to CONTACT_EMAIL when that is set. No address is invented.
 */
import config from '../config.js';
import { breadcrumbJsonLd, escapeHtml, ISSUES_URL, layout, REPO_URL } from './layout.js';

export const ADVISORY_REPORT_URL = `${REPO_URL}/security/advisories/new`;
export const ADVISORIES_URL = `${REPO_URL}/security/advisories`;

/** Days from first acknowledgement to public disclosure, unless agreed otherwise. */
export const DISCLOSURE_DAYS = 90;

export function securityPage({ origin, canonical, assetVersion }) {
  const email = config.contactEmail
    ? `<li>Email: <a href="mailto:${escapeHtml(config.contactEmail)}">${escapeHtml(config.contactEmail)}</a>, with "Security" in the subject.</li>`
    : '';

  const body = `<div class="split" style="margin-top:0"><article class="doc main-col">
    <nav class="crumbs"><a href="/feed">Feed</a> <span>/</span> <span>Security</span></nav>
    <h1>Vulnerability disclosure policy</h1>
    <p class="lede">If you have found a security flaw in cvefeed, we want to hear about it, and we will
    not take action against you for looking in good faith. This page says what is in scope, how to
    report, what happens next, and how CVE IDs are handled.</p>

    <section class="block" id="report">
      <h2>How to report</h2>
      <p>Report privately. Please do not open a public issue for a security problem.</p>
      <ul class="term-list">
        <li>Preferred: <a href="${ADVISORY_REPORT_URL}" rel="noopener">GitHub private vulnerability reporting</a>.
        Only the maintainers can see it, and it is where the fix and the advisory are prepared.</li>
        ${email}
      </ul>
      <p>A useful report includes:</p>
      <ul class="term-list">
        <li>the affected URL, API route, MCP tool or source file;</li>
        <li>steps to reproduce, with the requests you sent;</li>
        <li>what an attacker gains, as far as you have shown it;</li>
        <li>whether you want to be credited, and under what name.</li>
      </ul>
    </section>

    <section class="block" id="scope">
      <h2>Scope</h2>
      <p><strong>In scope</strong>:</p>
      <ul class="term-list">
        <li>this website and its pages;</li>
        <li>the JSON API under <code>/api/</code>;</li>
        <li>the <a href="/mcp">MCP server</a>, its OAuth flow and its tools;</li>
        <li>sign-in, accounts and the community proof-of-concept submission and moderation flow;</li>
        <li>the source code in <a href="${REPO_URL}" rel="noopener">the public repository</a>.</li>
      </ul>
      <p><strong>Out of scope</strong>:</p>
      <ul class="term-list">
        <li><strong>Vulnerabilities in the software this feed lists.</strong> Report those to the vendor,
        its project, or the CNA that covers it. We cannot assign CVE IDs for other people's software.</li>
        <li>Wrong or outdated data copied from NVD, CISA, GitHub Advisories or EUVD. Please
        <a href="${ISSUES_URL}" rel="noopener">open an issue</a> for those.</li>
        <li>Denial of service, load testing, and automated scanning that generates heavy traffic.</li>
        <li>Social engineering or phishing of anyone, and physical attacks.</li>
        <li>Flaws in Supabase, GitHub, Cloudflare or other providers we use, unless they are caused by
        how we configured them.</li>
        <li>Scanner reports with no demonstrated impact, such as a missing header, version disclosure,
        or clickjacking on pages with no state-changing action.</li>
      </ul>
    </section>

    <section class="block" id="rules">
      <h2>Rules for testing</h2>
      <ul class="term-list">
        <li>Use only accounts you own. Do not access, change or delete other users' data. If you reach
        some by accident, stop, keep no copy, and say so in the report.</li>
        <li>Do not degrade the service for other users.</li>
        <li>Do not submit live credentials or personal data through the proof-of-concept form.</li>
        <li>Keep the details private until the issue is fixed or the disclosure deadline passes.</li>
      </ul>
    </section>

    <section class="block" id="safe-harbor">
      <h2>Safe harbor</h2>
      <p>If you follow this policy in good faith, we consider your research authorised. We will not
      pursue or support legal action against you for it, including under anti-hacking or
      anti-circumvention laws. If a third party takes action against you over research that followed
      this policy, we will make it known that you acted with our authorisation.</p>
      <p>This covers cvefeed only. We cannot authorise testing of systems owned by anyone else.</p>
    </section>

    <section class="block" id="what-happens">
      <h2>What happens after you report</h2>
      <ul class="term-list">
        <li><strong>Within 3 business days</strong>: we confirm we have received it.</li>
        <li><strong>Within 10 business days</strong>: we tell you whether we can reproduce it and how
        severe we think it is, scored with CVSS v4.0.</li>
        <li><strong>While we fix it</strong>: we keep you updated, and you can review the fix before release.</li>
        <li><strong>Disclosure</strong>: we publish an advisory once a fix is deployed, or after
        ${DISCLOSURE_DAYS} days from our acknowledgement, whichever comes first. We may agree a different
        date with you when a fix needs longer or the issue is being actively exploited.</li>
      </ul>
      <p>This is a volunteer-run project with no bug bounty, so we do not pay for reports. We will
      credit you in the advisory unless you ask us not to. For paid research programmes, see
      <a href="/earn">getting paid for research</a>.</p>
    </section>

    <section class="block" id="cve">
      <h2>CVE IDs</h2>
      <p>For a confirmed vulnerability in cvefeed that affects people running or using the code, we
      request a CVE ID through GitHub, which is a CVE Numbering Authority, and publish the advisory on
      <a href="${ADVISORIES_URL}" rel="noopener">the repository's security advisories page</a>. The ID
      and the advisory credit you as the finder.</p>
      <p>A flaw that only affected our hosted service and was fixed there, with nothing for users to
      update, may get an advisory without a CVE ID. CVE IDs are meant for issues that users must act on.</p>
    </section>
  </article>
  <aside class="side right terms-toc"><div class="card card-pad"><div class="lbl">On this page</div><nav class="toc"><a href="#report">How to report</a><a href="#scope">Scope</a><a href="#rules">Rules for testing</a><a href="#safe-harbor">Safe harbor</a><a href="#what-happens">What happens next</a><a href="#cve">CVE IDs</a></nav></div>
    <div class="card card-pad"><div class="lbl">Related</div><nav class="toc"><a href="/.well-known/security.txt">security.txt</a><a href="${ADVISORIES_URL}" rel="noopener">Published advisories</a><a href="/terms">Terms of Service</a></nav></div></aside></div>`;

  return layout({
    title: 'Vulnerability disclosure policy | cvefeed',
    description:
      'How to report a security flaw in cvefeed: scope, safe harbor, response times, a 90-day disclosure deadline, and how CVE IDs are requested.',
    canonical,
    body,
    current: '',
    assetVersion,
    jsonLd: [
      breadcrumbJsonLd(origin, [
        ['Feed', '/feed'],
        ['Security', '/security'],
      ]),
    ],
  });
}

/**
 * RFC 9116 security.txt. Generated rather than static so Expires never goes
 * stale: it is always 180 days out, well inside the one-year limit.
 */
export function securityTxt(origin, now = new Date()) {
  const expires = new Date(now.getTime() + 180 * 24 * 60 * 60 * 1000);
  expires.setUTCHours(0, 0, 0, 0);
  const lines = [];
  if (config.contactEmail) lines.push(`Contact: mailto:${config.contactEmail}`);
  lines.push(
    `Contact: ${ADVISORY_REPORT_URL}`,
    `Expires: ${expires.toISOString()}`,
    `Policy: ${origin}/security`,
    `Acknowledgments: ${ADVISORIES_URL}`,
    `Canonical: ${origin}/.well-known/security.txt`,
    'Preferred-Languages: en',
    '',
  );
  return lines.join('\n');
}
