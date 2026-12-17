/**
 * The dependency check, for people rather than agents.
 *
 * This page exists because the search box cannot answer the question people
 * actually arrive with. Searching "lodash" looks for the word in advisory
 * prose, which is neither the set of advisories affecting the npm package
 * lodash nor a subset of it - and even with a perfect index it could not tell
 * 4.17.15 from 4.17.21, which is the only part that decides the answer.
 *
 * So this takes a lockfile instead and resolves coordinates, exactly as the
 * MCP tool does, through the same endpoint. The page itself renders without
 * JavaScript - the form, the explanation and the format list are all here in
 * the markup - and the result is filled in client-side.
 */
import { breadcrumbJsonLd, escapeHtml, layout } from './layout.js';
import { MANIFEST_TYPES } from '../lib/manifests.js';

const EXAMPLE = `{
  "dependencies": {
    "lodash": "4.17.15",
    "minimist": "1.2.0",
    "axios": "0.21.0"
  }
}`;

export function depsPage({ origin, canonical, assetVersion }) {
  const formats = Object.entries(MANIFEST_TYPES)
    .map(
      ([name, { ecosystem, exact }]) =>
        `<li><code>${escapeHtml(name)}</code> <span class="dep-eco">${escapeHtml(ecosystem)}</span>${
          exact ? '' : ' <span class="dep-warn">ranges only</span>'
        }</li>`,
    )
    .join('');

  const body = `<article class="doc doc-wide">
    <nav class="crumbs"><a href="/feed">Feed</a> <span>/</span> <span>Dependency check</span></nav>

    <h1>Know which dependencies can actually hurt you</h1>
    <p class="lede">Paste a lockfile and get back a patch list, not a wall of advisories. Every
    package is matched at its exact installed version, and every finding is ranked by whether
    working exploit code exists for it — so the first line of the result is the first thing to fix.</p>

    <ul class="dep-points">
      <li><strong>Exact versions</strong><span>4.17.15 and 4.17.21 are not the same answer. Matched by ecosystem, name and version — no keyword guessing.</span></li>
      <li><strong>Exploit-first ranking</strong><span>Metasploit modules, Exploit-DB entries, public PoCs, Nuclei templates and CISA KEV, surfaced per finding.</span></li>
      <li><strong>A fix, not just a flag</strong><span>Patch first tells you which packages to upgrade, in what order, and to which version.</span></li>
      <li><strong>Free, no signup</strong><span>In the browser, over HTTP, or as an MCP tool your agent calls itself.</span></li>
    </ul>

    <form class="dep-form" id="dep-form">
      <label class="dep-label" for="dep-input">Your manifest or lockfile</label>
      <textarea id="dep-input" class="dep-input" spellcheck="false" rows="12"
        placeholder="Paste package-lock.json, yarn.lock, requirements.txt, go.mod, Cargo.lock, Gemfile.lock, composer.lock&hellip;"></textarea>

      <div class="dep-controls">
        <button type="submit" id="dep-submit" class="dep-go">Check dependencies</button>
        <label class="toggle">
          <input type="checkbox" id="dep-exploitable">
          <span>Only what is exploitable</span>
        </label>
        <button type="button" class="quiet" id="dep-example">Use an example</button>
        <span class="dep-detected" id="dep-detected" aria-live="polite"></span>
      </div>
      <p class="dep-privacy">Your manifest is used to run the query and is not stored. Only the
      package names and versions in it are sent upstream \u2014 never the rest of the file.</p>
    </form>

    <section class="dep-results" id="dep-results" aria-live="polite" hidden></section>

    <section class="block">
      <h2>Built for the question you actually have</h2>
      <p>“Am I affected?” is a question about installed software, and keyword search can’t
      answer it. It doesn’t know ecosystems, so the npm package <code>zip</code> and the crates.io
      crate <code>zip</code> look identical. It doesn’t know versions, so a patched release and a
      vulnerable one read the same. And it only sees recent headlines, when your lockfile needs every
      advisory ever published against every package in it.</p>
      <p>The dependency check works on coordinates instead — ecosystem, package, exact version —
      matched against affected version ranges across the full history of each package. Same-name
      packages in different ecosystems never get mixed up, and a version that has been patched
      never shows up as vulnerable.</p>
    </section>

    <section class="block">
      <h2>Why not just <code>npm audit</code>?</h2>
      <p>Audit tools tell you what applies. They can’t tell you what matters, so they sort by a
      severity label and hand you forty rows that all look equally urgent. Here every finding also
      carries its real-world threat: known exploitation in the wild, a Metasploit module, an archived
      Exploit-DB entry, published proof-of-concept code, a Nuclei template, plus CVSS and EPSS
      — and the list is ordered by that first.</p>
      <p>That changes the work. A moderate with a working exploit is a worse afternoon than a critical
      nobody has written anything for. <strong>Patch first</strong>, at the top of every result, is
      that ordering made actionable: the package, the reason, and the version to upgrade to.</p>
    </section>

    <section class="block">
      <h2>Formats it reads</h2>
      <ul class="dep-formats">${formats}</ul>
      <p class="aside">A lockfile is much better than a manifest. A lockfile states the version that
      is installed; <code>package.json</code> states a range, which has to be coerced to its lowest
      version to be queryable at all \u2014 so findings from one are flagged as approximate.</p>
    </section>

    <section class="block">
      <h2>Put it in CI, or hand it to your agent</h2>
      <p>The same check over HTTP, with no API key — drop it into a pipeline and fail the build
      on anything exploitable:</p>
      <pre><code>curl -X POST ${escapeHtml(origin)}/api/dependencies/check \\
  -H 'Content-Type: application/json' \\
  --data "{\\"manifest\\": $(jq -Rs . &lt; package-lock.json)}"</code></pre>
      <p>Or as a tool your agent can call itself \u2014 <code>check_dependencies</code> over
      <a href="/mcp">MCP</a>, which parses the lockfile for you.</p>
    </section>

    <section class="callout callout-exploit">
      <h2>What a clean result means</h2>
      <p>No advisory is known for that exact version in any of the sources we check. It is not a
      statement that the package is safe, that your configuration is safe, or that nothing will be
      published tomorrow.</p>
      <p class="aside">Exploit maturity says whether exploit code exists publicly \u2014 not whether
      you are reachable or affected in practice. Confirm against the upstream advisory before you
      act.</p>
    </section>
  </article>

  <script type="application/json" id="dep-example-data">${JSON.stringify(EXAMPLE).replace(/</g, '\\u003c')}</script>
  <script src="/assets/deps.js?v=${escapeHtml(assetVersion)}" type="module"></script>`;

  return layout({
    title: 'Check your dependencies for exploitable vulnerabilities | cvefeed',
    description:
      'Free dependency vulnerability scanner. Paste a lockfile and get the vulnerabilities in your exact installed versions, ranked by real exploit availability, with the version to upgrade to. npm, PyPI, Go, Cargo, RubyGems, Composer.',
    canonical,
    body,
    current: '/dependencies',
    assetVersion,
    jsonLd: [
      breadcrumbJsonLd(origin, [['Feed', '/feed'], ['Dependency check', '/dependencies']]),
      {
        '@context': 'https://schema.org',
        '@type': 'WebApplication',
        name: 'Dependency vulnerability check',
        applicationCategory: 'SecurityApplication',
        operatingSystem: 'Any',
        url: canonical,
        description:
          'Checks a manifest or lockfile at each exact installed version and reports the vulnerabilities affecting it, ranked by whether public exploit code exists, with the version to upgrade to.',
        offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
      },
    ],
  });
}

export default { depsPage };
