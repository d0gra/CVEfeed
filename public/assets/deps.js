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
const project = document.getElementById('dep-project');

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
    if (/^(?:---\s*\n)?lockfileVersion:\s*['"]?\d/.test(text.trimStart())) return 'pnpm-lock.yaml';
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

  /** Results arrive below the form; bring them into view if they are not. */
  function reveal() {
    const top = results.getBoundingClientRect().top;
    if (top > window.innerHeight - 120 || top < 0) results.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  const render = (data) => renderResult(results, data);

  /** The server's format error names an API field; on the page, say what to do. */
  function friendly(message) {
    if (/^Could not tell which manifest format/.test(message)) {
      return 'That does not look like a manifest or lockfile we can read. Paste the whole file — package-lock.json, yarn.lock, pnpm-lock.yaml, requirements.txt, poetry.lock, go.mod, Cargo.lock, Gemfile.lock or composer.lock.';
    }
    return message;
  }
  const renderError = (message) => {
    drawError(results, friendly(message));
    reveal();
  };

  /* ---------- the account ---------- */

  // Checks need an account where the server says so. session.js is a classic
  // script loaded ahead of this module, so it is already there when gated.
  // Which account line and button label show is decided before the first
  // paint by data-auth on <html>; nothing here swaps text on arrival.
  const gated = form.dataset.gated === '1';
  const session = window.CvefeedSession ?? null;
  const token = () => (gated && session ? session.getToken() : null);
  const PENDING = 'cvefeed.deps.pending';
  const busyText = submit.querySelector('.dep-go-busy-text');

  /** The button says what is happening, with a spinner, and cannot be pressed twice. */
  function setBusy(text) {
    submit.disabled = Boolean(text);
    submit.classList.toggle('is-working', Boolean(text));
    submit.setAttribute('aria-busy', text ? 'true' : 'false');
    const busy = submit.querySelector('.dep-go-busy');
    if (busy) busy.hidden = !text;
    if (text && busyText) busyText.textContent = text;
  }

  function goSignIn(trigger) {
    if (!session) {
      renderError('Sign-in is not available on this page right now. Reload and try again.');
      return;
    }
    stash();
    if (trigger === submit) setBusy('Redirecting to GitHub…');
    session.signIn('/dependencies', trigger);
  }

  function signInButton(text) {
    const button = el('button', 'quiet dep-signin', text);
    button.type = 'button';
    button.addEventListener('click', () => goSignIn(button));
    return button;
  }
  document.getElementById('dep-account-signin')?.addEventListener('click', (event) => goSignIn(event.currentTarget));

  /** Keep what was pasted across the GitHub round trip, in this tab only. */
  function stash() {
    try {
      const manifest = input.value.trim();
      if (manifest) sessionStorage.setItem(PENDING, JSON.stringify({ manifest, project: project?.value.trim() ?? '', onlyExploitable: Boolean(onlyExploitable?.checked) }));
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
    reveal();
  }

  /** Where a finished check was saved, and the way to it. */
  function savedBanner(scanId, name) {
    const bar = el('div', 'dep-scan-banner');
    const text = el('div', 'dep-scan-banner-text');
    text.append(
      el('strong', null, name ? `Saved to ${name}` : 'Saved to your scans'),
      el('span', null, 'Compare it with earlier checks of this project, or export it.'),
    );
    const open = Object.assign(el('a', 'copy-btn', 'Open scan →'), { href: `/scans/${encodeURIComponent(scanId)}` });
    bar.append(text, open);
    return bar;
  }

  /* ---------- the project ---------- */

  const LAST_PROJECT = 'cvefeed.deps.project';
  const hintEl = document.getElementById('dep-project-hint');
  const HINT = hintEl?.textContent ?? '';
  function projectHint(text, bad) {
    if (!hintEl) return;
    hintEl.textContent = text || HINT;
    hintEl.classList.toggle('is-bad', Boolean(bad));
  }
  function remember(name) {
    try {
      if (name) localStorage.setItem(LAST_PROJECT, name);
    } catch {
      /* storage refused: they type it next time */
    }
  }
  if (project) {
    project.addEventListener('input', () => {
      if (project.getAttribute('aria-invalid')) {
        project.removeAttribute('aria-invalid');
        projectHint('');
      }
    });
    try {
      // A name passed in (from "Add a project") wins over the last one used.
      const passed = new URLSearchParams(location.search).get('project')?.replace(/\s+/g, ' ').trim().slice(0, 120);
      project.value = passed || (localStorage.getItem(LAST_PROJECT) ?? '');
      if (passed) input.focus({ preventScroll: true });
    } catch {
      /* nothing remembered */
    }
    // The projects already in your history, offered as you type, so the next
    // check of the same lockfile lands beside the last one.
    if (token()) {
      fetch('/account/api/scans?limit=100', { headers: { Authorization: `Bearer ${token()}` } })
        .then((r) => (r.ok ? r.json() : { scans: [] }))
        .then(({ scans = [] }) => {
          const names = [...new Set(scans.map((s) => s.label).filter(Boolean))].slice(0, 50);
          document.getElementById('dep-project-list')?.replaceChildren(...names.map((n) => Object.assign(document.createElement('option'), { value: n })));
        })
        .catch(() => {});
    }
  }

  /* ---------- progress ---------- */

  /**
   * What the page shows while a check runs: a live spinner, the stages of
   * the work and the time so far, above a skeleton of the result in its
   * final shape, so nothing jumps when the answer lands. The stages advance
   * on a clock, not on the server's word; they describe the work, and the
   * elapsed time is the honest part.
   */
  const STAGES = ['Reading your lockfile', 'Matching every package at its exact version', 'Ranking findings by exploit evidence'];
  function progress() {
    const guess = guessFormat(input.value);
    const box = el('div', 'dep-progress');
    box.setAttribute('role', 'status');
    const head = el('div', 'dep-progress-head');
    const title = el('strong', null, guess ? `Checking your ${guess}` : 'Checking your dependencies');
    const clock = el('span', 'dep-progress-time', '0s');
    head.append(el('span', 'spinner lg'), title, clock);
    const steps = el('ol', 'dep-steps');
    const items = STAGES.map((text) => steps.appendChild(el('li', null, text)));
    const hint = el('p', 'dep-progress-hint');
    box.append(head, steps, hint);

    const skeleton = el('div', 'dep-skeleton');
    skeleton.setAttribute('aria-hidden', 'true');
    const stats = el('div', 'dep-summary');
    for (let i = 0; i < 4; i++) {
      const stat = el('div', 'dep-stat');
      stat.append(el('div', 'skel', ''), el('div', 'skel w60', ''));
      stats.append(stat);
    }
    skeleton.append(stats);
    for (let i = 0; i < 3; i++) {
      const row = el('div', 'dep-skel-row');
      row.append(el('div', 'skel', ''), el('div', 'skel w60', ''));
      skeleton.append(row);
    }

    const started = Date.now();
    const tick = () => {
      const secs = Math.floor((Date.now() - started) / 1000);
      clock.textContent = `${secs}s`;
      const at = secs < 1 ? 0 : secs < 3 ? 1 : 2;
      items.forEach((li, i) => {
        li.className = i < at ? 'is-done' : i === at ? 'is-now' : '';
      });
      if (secs >= 12) hint.textContent = 'Large lockfiles take longer: every package is looked up on its own. Keep this tab open.';
    };
    tick();
    const timer = setInterval(tick, 500);
    return { nodes: [box, skeleton], stop: () => clearInterval(timer) };
  }

  /* ---------- submitting ---------- */

  const TIMEOUT_MS = 120_000;
  let inFlight = false;

  async function runCheck({ manifest, project: name = '', onlyExploitable: exploitableOnly }) {
    if (inFlight) return;
    inFlight = true;
    setBusy('Checking…');
    const shown = progress();
    results.hidden = false;
    results.setAttribute('aria-busy', 'true');
    results.replaceChildren(...shown.nodes);
    reveal();

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), TIMEOUT_MS);
    try {
      const headers = { 'Content-Type': 'application/json' };
      if (token()) headers.Authorization = `Bearer ${token()}`;
      const response = await fetch('/api/dependencies/check', {
        method: 'POST',
        headers,
        body: JSON.stringify({ manifest, onlyExploitable: exploitableOnly, ...(name ? { label: name } : {}) }),
        signal: controller.signal,
      });
      const data = await response.json().catch(() => ({}));

      if (response.status === 401 && gated) {
        const hadSession = Boolean(token());
        session?.signOut();
        signedOutError(hadSession ? 'Your session has ended.' : 'Sign in to run the check.');
        return;
      }
      if (!response.ok) {
        renderError(
          response.status === 429
            ? data.error || 'Too many checks. Try again shortly.'
            : response.status === 413
              ? 'That lockfile is larger than one check accepts. Split it (one per workspace or service) and check each part.'
              : data.error || `The check failed (HTTP ${response.status}).`,
        );
        return;
      }
      render(data);
      if (data.scanId) {
        results.prepend(savedBanner(data.scanId, name));
        remember(name);
      }
    } catch (error) {
      renderError(
        error.name === 'AbortError'
          ? 'The check took too long to answer. Try again, or check a smaller lockfile.'
          : `The check could not be run: ${error.message}`,
      );
    } finally {
      clearTimeout(timeout);
      shown.stop();
      results.removeAttribute('aria-busy');
      inFlight = false;
      setBusy(null);
    }
  }

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    if (inFlight) return;

    // A saved check needs a project to file it under: asked for here, before
    // anything is sent, so history never fills with unnamed pastes.
    const name = project ? project.value.replace(/\s+/g, ' ').trim() : '';
    if (project && !name) {
      project.setAttribute('aria-invalid', 'true');
      projectHint('Name the project this lockfile belongs to, so the check is saved under it.', true);
      project.focus();
      return;
    }
    const manifest = input.value.trim();
    if (!manifest) {
      renderError('Paste a manifest or lockfile first.');
      input.focus({ preventScroll: true });
      return;
    }
    // Signed out: keep the paste, sign in, and run it on the way back.
    if (gated && !token()) {
      goSignIn(submit);
      return;
    }
    runCheck({ manifest, project: name, onlyExploitable: Boolean(onlyExploitable?.checked) });
  });

  /* ---------- arriving ---------- */

  if (token()) {
    const pending = takeStash();
    if (pending?.manifest) {
      input.value = pending.manifest;
      if (project && pending.project) project.value = pending.project;
      if (onlyExploitable) onlyExploitable.checked = Boolean(pending.onlyExploitable);
      showDetected();
      // Signed in from the account line before naming a project: ask first.
      if (project && !pending.project) {
        project.setAttribute('aria-invalid', 'true');
        projectHint('Name the project this lockfile belongs to, then run the check.', true);
        project.focus();
      } else {
        runCheck(pending);
      }
    }
  }
}
