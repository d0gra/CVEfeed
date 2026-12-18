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
import { sessionHead } from './signin.js';
import { depsAuthRequired } from '../lib/depsAuth.js';
import config from '../config.js';

const CLIENT_REPO = 'https://github.com/d0gra/cvefeed-client';

const EXAMPLE = `{
  "dependencies": {
    "lodash": "4.17.15",
    "minimist": "1.2.0",
    "axios": "0.21.0"
  }
}`;

export function depsPage({ origin, canonical, assetVersion }) {
  // Checks need an account wherever there are accounts: the page signs in with
  // the same GitHub session as /mcp, and every check lands in your history.
  const gated = depsAuthRequired();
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
      <li><strong>${gated ? 'Free, with history' : 'Free, no signup'}</strong><span>${
        gated
          ? 'Sign in with GitHub once. Every check is saved to Scans, from the browser, the CLI or CI, and compared with the last run.'
          : 'In the browser, over HTTP, or as an MCP tool your agent calls itself.'
      }</span></li>
    </ul>


    <form class="dep-form" id="dep-form" data-gated="${gated ? '1' : ''}">
      ${
        gated
          ? `<div class="dep-project">
        <label class="dep-label" for="dep-project">Project</label>
        <input id="dep-project" class="in dep-project-input" type="text" maxlength="120" autocomplete="off" spellcheck="false"
          list="dep-project-list" placeholder="e.g. acme/web-app" aria-describedby="dep-project-hint">
        <datalist id="dep-project-list"></datalist>
        <p class="dep-project-hint" id="dep-project-hint">The check is saved under this name, and compared with the last check of the same project.</p>
      </div>`
          : ''
      }
      <label class="dep-label" for="dep-input">Your manifest or lockfile</label>
      <textarea id="dep-input" class="dep-input" spellcheck="false" rows="12"
        placeholder="Paste package-lock.json, yarn.lock, requirements.txt, go.mod, Cargo.lock, Gemfile.lock, composer.lock&hellip;"></textarea>

      <div class="dep-controls">
        <button type="submit" id="dep-submit" class="dep-go">${
          gated
            ? '<span class="dep-go-idle" data-when="out">Sign in and check</span><span class="dep-go-idle" data-when="in">Check dependencies</span>'
            : '<span class="dep-go-idle">Check dependencies</span>'
        }<span class="dep-go-busy" hidden><span class="spinner"></span><span class="dep-go-busy-text">Checking…</span></span></button>
        <label class="toggle">
          <input type="checkbox" id="dep-exploitable">
          <span>Only what is exploitable</span>
        </label>
        <button type="button" class="quiet" id="dep-example">Use an example</button>
        <span class="dep-detected" id="dep-detected" aria-live="polite"></span>
      </div>
      ${
        gated
          ? `<p class="dep-account" id="dep-account" data-when="out">Free with a GitHub account, and every check is saved to your scans.
        <button type="button" class="quiet dep-signin" id="dep-account-signin">Sign in with GitHub</button></p>
      <p class="dep-account" data-when="in"><span class="dep-account-dot"></span>Signed in. Each check is saved to
        <a href="/scans">Scans</a>, where you can compare it with the last run.</p>`
          : ''
      }
      <p class="dep-privacy">${
        gated
          ? 'Your lockfile is never stored. Only package names and versions are sent upstream. Your history keeps the findings \u2014 what is vulnerable and what to upgrade to \u2014 and, only if you turn on the dependency inventory, the name and version of each package. Visible only to you, and you can delete any scan.'
          : 'Your manifest is used to run the query and is not stored. Only the package names and versions in it are sent upstream \u2014 never the rest of the file.'
      }</p>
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
      ${
        gated
          ? `<p>The <a href="${CLIENT_REPO}" rel="noopener">cvefeed client</a> runs the same check from a terminal
      or a GitHub Action and fails the build on anything exploitable. It needs an
      <a href="/account/keys">API key</a>, and every run lands in <a href="/scans">Scans</a>, compared with the run before it.</p>
      <pre><code>- uses: d0gra/cvefeed-client@v0
  with:
    api-key: \${{ secrets.CVEFEED_API_KEY }}</code></pre>
      <p>Or call the API directly with the key as a bearer token:</p>
      <pre><code>curl -X POST ${escapeHtml(origin)}/api/dependencies/check \\
  -H "Authorization: Bearer $CVEFEED_API_KEY" \\
  -H 'Content-Type: application/json' \\
  --data "{\\"manifest\\": $(jq -Rs . &lt; package-lock.json)}"</code></pre>`
          : `<p>The same check over HTTP, with no API key — drop it into a pipeline and fail the build
      on anything exploitable:</p>
      <pre><code>curl -X POST ${escapeHtml(origin)}/api/dependencies/check \\
  -H 'Content-Type: application/json' \\
  --data "{\\"manifest\\": $(jq -Rs . &lt; package-lock.json)}"</code></pre>`
      }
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

  ${gated ? sessionHead(config.supabaseUrl, assetVersion) : ''}
  <script type="application/json" id="dep-example-data">${JSON.stringify(EXAMPLE).replace(/</g, '\\u003c')}</script>
  <script src="/assets/deps.js?v=${escapeHtml(assetVersion)}" type="module"></script>`;

  return layout({
    title: 'Check your dependencies for exploitable vulnerabilities | cvefeed',
    description:
      'Free dependency vulnerability scanner with scan history. Paste a lockfile and get the vulnerabilities in your exact installed versions, ranked by real exploit availability, with the version to upgrade to. npm, PyPI, Go, Cargo, RubyGems, Composer.',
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
