/**
 * The dependency check's client half.
 *
 * It does three things: detect the format as you paste so you know it was
 * understood before you submit, post the manifest, and render the result
 * worst-first. The rendering lives in depResult.js, shared with the saved-scan
 * page; history lives on /scans.
 */

// Imported with this file's own fingerprint: assets are cached for a week, so
// an unversioned import could pair a new page with an old renderer.
const { el, renderResult, renderError: drawError } = await import(`./depResult.js${new URL(import.meta.url).search}`);

const form = document.getElementById('dep-form');
const input = document.getElementById('dep-input');
const submit = document.getElementById('dep-submit');
const onlyExploitable = document.getElementById('dep-exploitable');
const detected = document.getElementById('dep-detected');
const results = document.getElementById('dep-results');
const exampleButton = document.getElementById('dep-example');

/* Links from before /scans existed: /dependencies#scan=<id> and #history. */
{
  const saved = /^#scan=([0-9a-f-]{36})$/i.exec(location.hash)?.[1];
  if (saved) location.replace(`/scans/${saved}`);
  else if (location.hash === '#history') location.replace('/scans');
}

if (form && input && results) {
  /* ---------- format detection, mirrored from the server ---------- */

  /**
   * Deliberately rough: this is a hint shown while typing, not the decision.
   * The server detects the format properly and its answer is what the result
   * reports, so a wrong guess here costs nothing.
   */
  function guessFormat(text) {
    const head = text.slice(0, 4000);
    if (/^\s*\{/.test(text)) {
      if (/"lockfileVersion"\s*:/.test(head)) return 'package-lock.json';
      if (/"pipfile-spec"/i.test(head)) return 'Pipfile.lock';
      if (/"packages-dev"\s*:|"content-hash"\s*:/.test(head)) return 'composer.lock';
      if (/"dependencies"\s*:|"devDependencies"\s*:/.test(head)) return 'package.json';
      return null;
    }
    if (/^\s*module\s+\S+/m.test(head) || /^\s*go\s+\d+\.\d+/m.test(head)) return 'go.mod';
    if (/^\s*GEM\s*$/m.test(head)) return 'Gemfile.lock';
    if (/^\[\[package\]\]/m.test(head)) return /python-versions|\[metadata\]/.test(text) ? 'poetry.lock' : 'Cargo.lock';
    if (/^__metadata:|^# yarn lockfile/m.test(head)) return 'yarn.lock';
    if (/^[A-Za-z0-9._-]+\s*(?:\[[^\]]*\])?\s*[=<>~!]=/m.test(head)) return 'requirements.txt';
    return null;
  }

  const showDetected = () => {
    const text = input.value.trim();
    if (!text) {
      detected.textContent = '';
      return;
    }
    const guess = guessFormat(text);
    detected.textContent = guess ? `Looks like ${guess}` : 'Format not recognised yet';
    detected.classList.toggle('is-unknown', !guess);
  };

  input.addEventListener('input', showDetected);

  /**
   * Arriving from a search for a package name.
   *
   * Deliberately a hint rather than a prefilled manifest: a synthetic
   * `{"lodash": ""}` has no concrete version, coerceVersion refuses it, and
   * the visitor would land on "No usable package coordinates" - an error in
   * place of help. The version is the one thing only they have.
   */
  const params = new URLSearchParams(location.search);
  const wanted = params.get('pkg');
  if (wanted) {
    const eco = params.get('eco');
    const hint = el('p', 'dep-prefill');
    hint.append(
      document.createTextNode('Looking for '),
      el('strong', null, eco ? `${wanted} (${eco})` : wanted),
      document.createTextNode('? Paste the lockfile that pins its version — that is the part a search cannot know.'),
    );
    form.insertBefore(hint, form.firstChild);
    input.focus();
  }

  if (exampleButton) {
    exampleButton.addEventListener('click', () => {
      const raw = document.getElementById('dep-example-data');
      try {
        input.value = JSON.parse(raw.textContent);
      } catch {
        return;
      }
      showDetected();
      input.focus();
    });
  }

  const render = (data) => renderResult(results, data);
  const renderError = (message) => drawError(results, message);

  /* ---------- the account ---------- */

  // Checks need an account where the server says so. session.js is a classic
  // script loaded ahead of this module, so it is already there when gated.
  const gated = form.dataset.gated === '1';
  const session = window.CvefeedSession ?? null;
  const token = () => (gated && session ? session.getToken() : null);
  const account = document.getElementById('dep-account');
  const PENDING = 'cvefeed.deps.pending';
  const IDLE_LABEL = () => (gated && !token() ? 'Sign in and check' : 'Check dependencies');

  function signInButton(text) {
    const button = el('button', 'quiet dep-signin', text);
    button.type = 'button';
    button.addEventListener('click', () => {
      stash();
      session?.signIn('/dependencies');
    });
    return button;
  }

  function showAccount() {
    if (!account) return;
    account.replaceChildren();
    if (token()) {
      account.append(
        el('span', 'dep-account-dot'),
        document.createTextNode('Signed in. Each check is saved to '),
        Object.assign(el('a', null, 'Scans'), { href: '/scans' }),
        document.createTextNode(', where you can compare it with the last run.'),
      );
    } else {
      account.append(
        document.createTextNode('Free with a GitHub account, and every check is saved to your scans. '),
        signInButton('Sign in with GitHub'),
      );
    }
    submit.textContent = IDLE_LABEL();
  }

  /** Keep what was pasted across the GitHub round trip, in this tab only. */
  function stash() {
    try {
      const manifest = input.value.trim();
      if (manifest) sessionStorage.setItem(PENDING, JSON.stringify({ manifest, onlyExploitable: Boolean(onlyExploitable?.checked) }));
    } catch {
      /* storage refused or the lockfile is too big for it: they paste again */
    }
  }

  function takeStash() {
    try {
      const raw = sessionStorage.getItem(PENDING);
      sessionStorage.removeItem(PENDING);
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }

  function signedOutError(message) {
    const box = el('div', 'dep-error');
    box.append(document.createTextNode(`${message} `), signInButton('Sign in again'));
    results.replaceChildren(box);
    results.hidden = false;
  }

  /** Where a finished check was saved, and the way to it. */
  function savedBanner(scanId) {
    const bar = el('div', 'dep-scan-banner');
    const text = el('div', 'dep-scan-banner-text');
    text.append(el('strong', null, 'Saved to your scans'), el('span', null, 'Compare it with earlier runs of this lockfile, or export it.'));
    const open = Object.assign(el('a', 'copy-btn', 'Open scan →'), { href: `/scans/${encodeURIComponent(scanId)}` });
    bar.append(text, open);
    return bar;
  }

  /* ---------- submitting ---------- */

  let inFlight = false;

  async function runCheck({ manifest, onlyExploitable: exploitableOnly }) {
    if (inFlight) return;
    inFlight = true;
    submit.disabled = true;
    submit.textContent = 'Checking…';
    results.hidden = false;
    results.replaceChildren(el('p', 'dep-working', 'Checking every package at its exact version…'));

    try {
      const headers = { 'Content-Type': 'application/json' };
      if (token()) headers.Authorization = `Bearer ${token()}`;
      const response = await fetch('/api/dependencies/check', {
        method: 'POST',
        headers,
        body: JSON.stringify({ manifest, onlyExploitable: exploitableOnly }),
      });
      const data = await response.json().catch(() => ({}));

      if (response.status === 401 && gated) {
        session?.signOut();
        showAccount();
        signedOutError(token() ? 'Your session has ended.' : 'Sign in with GitHub to run the check.');
        return;
      }
      if (!response.ok) {
        renderError(
          response.status === 429
            ? data.error || 'Too many checks. Try again shortly.'
            : data.error || `The check failed (HTTP ${response.status}).`,
        );
        return;
      }
      render(data);
      if (data.scanId) results.prepend(savedBanner(data.scanId));
    } catch (error) {
      renderError(`The check could not be run: ${error.message}`);
    } finally {
      inFlight = false;
      submit.disabled = false;
      submit.textContent = IDLE_LABEL();
    }
  }

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    if (inFlight) return;

    const manifest = input.value.trim();
    if (!manifest) {
      renderError('Paste a manifest or lockfile first.');
      return;
    }
    // Signed out: keep the paste, sign in, and run it on the way back.
    if (gated && !token()) {
      if (!session) {
        renderError('Sign-in is not available on this page right now. Reload and try again.');
        return;
      }
      stash();
      session.signIn('/dependencies');
      return;
    }
    runCheck({ manifest, onlyExploitable: Boolean(onlyExploitable?.checked) });
  });

  /* ---------- arriving ---------- */

  showAccount();
  if (token()) {
    const pending = takeStash();
    if (pending?.manifest) {
      input.value = pending.manifest;
      if (onlyExploitable) onlyExploitable.checked = Boolean(pending.onlyExploitable);
      showDetected();
      runCheck(pending);
    }
  }
}
