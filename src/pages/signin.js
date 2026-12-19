/**
 * /signin - GitHub or Google, through Supabase Auth.
 *
 * The email magic link is gone: Supabase's built-in mail is capped at 30 an
 * hour and can only reach the organisation's own addresses, so it could never
 * have served the public. OAuth providers need no SMTP.
 *
 * Every provider round trip returns here (session.js sends it back to
 * /signin?next=...), so this page claims the session and forwards on. ?next=
 * is restricted to this site's own paths by session.js so the page cannot be
 * used as an open redirect.
 */
import { escapeHtml, layout } from './layout.js';
import { brandIcon } from './brandIcons.js';

/** Google's four-colour G, drawn as Google's sign-in guidelines ask. */
const GOOGLE_G = `<svg class="brand-icon" width="18" height="18" viewBox="0 0 48 48" aria-hidden="true">
  <path fill="#EA4335" d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"/>
  <path fill="#4285F4" d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"/>
  <path fill="#FBBC05" d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"/>
  <path fill="#34A853" d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"/>
</svg>`;

/** The two tags every signed-in page needs. */
export const sessionHead = (supabaseUrl, assetVersion = '') =>
  `<meta name="cvefeed-auth" content="${escapeHtml(`${supabaseUrl}/auth/v1`)}">` +
  `<script src="/assets/session.js${assetVersion ? `?v=${encodeURIComponent(assetVersion)}` : ''}"></script>`;

export function signinPage({ canonical, assetVersion, supabaseUrl }) {
  const configured = Boolean(supabaseUrl);
  const tick = '<span class="tick" aria-hidden="true"><svg width="12" height="12" viewBox="0 0 16 16"><path d="M3 8.5l3 3 7-7" fill="none" stroke="currentColor" stroke-width="1.8"/></svg></span>';
  const perks = [
    ['A feed of only your dependencies', 'Advisories that hit the exact versions you run, direct and transitive.'],
    ['Checks from CI, the CLI or a lockfile', 'Every run saved and compared with the last.'],
    ['60 MCP calls an hour', 'Connect Claude, Cursor or VS Code, with the meter in view.'],
    ['API keys for headless agents', 'For CI and anything without a browser.'],
  ];
  const body = `<div class="signin-wrap">
    <section class="signin-card" aria-labelledby="signin-title">
      <h1 id="signin-title">Sign in to cvefeed</h1>
      ${
        configured
          ? `<p class="signin-onward" data-when="in" role="status"><span class="spinner"></span> You are signed in. Taking you back…</p>
          <div data-when="out">
            <p class="signin-sub">No password needed. Accounts start on the Free plan.</p>
            <p class="signin-error" id="signin-error" role="alert" hidden></p>
            <div class="signin-providers">
              <button type="button" class="provider-btn provider-google" data-provider="google">
                ${GOOGLE_G}<span>Continue with Google</span>
              </button>
              <button type="button" class="provider-btn provider-github" data-provider="github">
                ${brandIcon('github')}<span>Continue with GitHub</span>
              </button>
            </div>
            <p class="signin-fine">We read your name and email from the provider to identify your account, and nothing else.
              By continuing you agree to the <a href="/terms">terms</a> and <a href="/privacy">privacy policy</a>.</p>
          </div>
          ${sessionHead(supabaseUrl, assetVersion)}
          <script>
          (function () {
            var session = window.CvefeedSession;
            var query = new URLSearchParams(window.location.search);
            var target = session.safeNext(query.get('next'));
            /* Already signed in, or just arrived back from the provider: go on. */
            if (session.getToken()) { window.location.replace(target); return; }
            /* The provider said no (cancelled, or not set up): say so. */
            var hash = new URLSearchParams(window.location.hash.slice(1));
            var err = query.get('error_description') || hash.get('error_description') || query.get('error') || hash.get('error');
            if (err) {
              var box = document.getElementById('signin-error');
              box.textContent = 'Sign-in did not complete: ' + err.replace(/\\+/g, ' ') + '. Try again, or use the other provider.';
              box.hidden = false;
              history.replaceState(null, '', window.location.pathname + '?next=' + encodeURIComponent(target));
            }
            document.querySelectorAll('[data-provider]').forEach(function (button) {
              button.addEventListener('click', function (event) {
                session.signIn(target, event.currentTarget, button.getAttribute('data-provider'));
              });
            });
          })();
          </script>`
          : '<p class="signin-sub">Sign-in is not configured on this host.</p>'
      }
    </section>
    <aside class="signin-aside" aria-label="What the Free plan includes">
      <div class="lbl">What the Free plan includes</div>
      <ul class="signin-perks">
        ${perks
          .map(([t, d]) => `<li>${tick}<div><strong>${escapeHtml(t)}</strong><span>${escapeHtml(d)}</span></div></li>`)
          .join('')}
      </ul>
    </aside>
  </div>`;

  return layout({
    title: 'Sign in | cvefeed',
    description: 'Sign in to cvefeed with Google or GitHub to track your dependencies and connect an AI agent over MCP.',
    canonical,
    body,
    noindex: true,
    assetVersion,
    bare: true,
  });
}

export default { signinPage, sessionHead };
