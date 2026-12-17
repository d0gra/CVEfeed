/**
 * /signin - GitHub, and nothing else.
 *
 * The email magic link is gone: Supabase's built-in mail is capped at 30 an
 * hour and can only reach the organisation's own addresses, so it could never
 * have served the public. GitHub needs no SMTP, and for a tool that serves
 * exploit intelligence a verified developer identity is the better account.
 *
 * ?next= says where to go afterwards, restricted to this site's own paths by
 * session.js so the page cannot be used as an open redirect.
 */
import { escapeHtml, layout } from './layout.js';
import { brandIcon } from './brandIcons.js';

/** The two tags every signed-in page needs. */
export const sessionHead = (supabaseUrl, assetVersion = '') =>
  `<meta name="cvefeed-auth" content="${escapeHtml(`${supabaseUrl}/auth/v1`)}">` +
  `<script src="/assets/session.js${assetVersion ? `?v=${encodeURIComponent(assetVersion)}` : ''}"></script>`;

export function signinPage({ canonical, assetVersion, supabaseUrl }) {
  const configured = Boolean(supabaseUrl);
  const tick = '<span class="tick" aria-hidden="true"><svg width="12" height="12" viewBox="0 0 16 16"><path d="M3 8.5l3 3 7-7" fill="none" stroke="currentColor" stroke-width="1.8"/></svg></span>';
  const body = `<div class="solo-stack">
    <div class="card solo-card signin-page">
      <h1>Sign in to cvefeed</h1>
      ${
        configured
          ? `<p class="muted signin-onward" data-when="in" role="status"><span class="spinner"></span> You are signed in. Taking you back…</p>
          <div data-when="out">
          <p class="muted">One click with GitHub. You can see exactly what you have used once you are in.</p>
          <button type="button" id="signin-github" class="install-btn signin-btn">
            ${brandIcon('github')}<span>Continue with GitHub</span>
          </button>
          <p class="small faint">We read your GitHub profile and email to identify your account, and
             nothing else. No password is stored here.</p>
          </div>
          ${sessionHead(supabaseUrl, assetVersion)}
          <script>
          (function () {
            var next = new URLSearchParams(window.location.search).get('next');
            var target = window.CvefeedSession.safeNext(next);
            /* Already signed in, or just arrived back from GitHub: go on. */
            if (window.CvefeedSession.getToken()) { window.location.replace(target); return; }
            document.getElementById('signin-github').addEventListener('click', function (event) {
              window.CvefeedSession.signIn(target, event.currentTarget);
            });
          })();
          </script>`
          : '<p class="muted">Sign-in is not configured on this host.</p>'
      }
    </div>
    <div class="solo-perks">
      <div class="lbl">What a free account gets</div>
      ${[
        '60 MCP calls an hour, with the meter in view',
        'Dependency checks for your lockfiles',
        'API keys for CI and headless agents',
        'Credit on the proofs of concept you submit',
      ]
        .map((t) => `<div class="row" style="gap:10px">${tick}${escapeHtml(t)}</div>`)
        .join('')}
    </div>
  </div>`;

  return layout({
    title: 'Sign in | cvefeed',
    description: 'Sign in to cvefeed with GitHub to connect an AI agent over MCP.',
    canonical,
    body,
    noindex: true,
    assetVersion,
    bare: true,
  });
}

export default { signinPage, sessionHead };
