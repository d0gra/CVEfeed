/**
 * The dependency check's client half.
 *
 * It does three things: detect the format as you paste so you know it was
 * understood before you submit, post the manifest, and render the result
 * worst-first. Everything it renders is built with textContent or through an
 * escaping helper - the response carries advisory titles and summaries written
 * by third parties, which is not markup to be trusted into the page.
 */

const form = document.getElementById('dep-form');
const input = document.getElementById('dep-input');
const submit = document.getElementById('dep-submit');
const onlyExploitable = document.getElementById('dep-exploitable');
const detected = document.getElementById('dep-detected');
const results = document.getElementById('dep-results');
const exampleButton = document.getElementById('dep-example');

if (form && input && results) {
  /* ---------- building elements ---------- */

  const el = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text != null) node.textContent = text;
    return node;
  };

  const link = (href, text, className) => {
    const a = el('a', className, text);
    a.href = href;
    a.rel = 'noopener noreferrer';
    a.target = '_blank';
    return a;
  };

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

  /* ---------- rendering ---------- */

  const LINK_LABEL = {
    module: 'Metasploit module',
    exploit: 'Exploit-DB entry',
    template: 'Nuclei template',
    'poc-index': 'PoC repositories',
    report: 'VulnCheck report',
  };

  const MATURITY_LABEL = {
    observed: 'Exploited in the wild',
    weaponized: 'Metasploit module',
    'public-exploit': 'Public exploit',
    'proof-of-concept': 'Proof of concept',
  };

  function summaryBar(data) {
    const wrap = el('div', 'dep-summary');

    const stat = (value, label, tone) => {
      const box = el('div', `dep-stat${tone ? ` is-${tone}` : ''}`);
      box.append(el('span', 'dep-stat-num', String(value)), el('span', 'dep-stat-label', label));
      return box;
    };

    wrap.append(
      stat(data.checked, data.checked === 1 ? 'package checked' : 'packages checked'),
      stat(data.vulnerablePackages, 'with advisories', data.vulnerablePackages ? 'warn' : 'ok'),
      stat(data.advisories, 'advisories'),
      stat(data.withKnownExploit, 'with a known exploit', data.withKnownExploit ? 'bad' : 'ok'),
    );
    return wrap;
  }

  function patchFirst(rows) {
    const section = el('section', 'dep-patch');
    section.append(el('h2', null, 'Patch first'));
    section.append(
      el(
        'p',
        'dep-patch-why',
        'Ordered by whether someone could actually run an attack, not by severity label.',
      ),
    );

    const list = el('ol', 'dep-patch-list');
    for (const row of rows) {
      const li = el('li');
      li.append(el('code', 'dep-patch-pkg', row.package));
      if (row.upgradeTo) {
        li.append(el('span', 'dep-arrow', '→'), el('code', 'dep-patch-to', row.upgradeTo));
      } else {
        li.append(el('span', 'dep-nofix', 'no fixed version'));
      }
      li.append(el('p', 'dep-patch-reason', row.because));
      list.append(li);
    }
    section.append(list);
    return section;
  }

  function vulnRow(vuln) {
    const li = el('li', 'dep-vuln');

    const head = el('div', 'dep-vuln-head');
    // Our own page when we hold the record, OSV's when we do not.
    const idLink = /^CVE-/.test(vuln.id)
      ? Object.assign(el('a', 'dep-vuln-id', vuln.id), { href: `/cve/${encodeURIComponent(vuln.id)}` })
      : link(vuln.advisory, vuln.id, 'dep-vuln-id');
    head.append(idLink);

    const sev = el('span', `dep-sev is-${vuln.severity || 'none'}`, vuln.severity || 'unrated');
    head.append(sev);
    if (vuln.cvss != null) head.append(el('span', 'dep-cvss', `CVSS ${vuln.cvss}`));
    if (vuln.epssPercent != null) head.append(el('span', 'dep-epss', `EPSS ${vuln.epssPercent}%`));

    if (vuln.knownExploited) head.append(el('span', 'dep-tag is-bad', 'Exploited in the wild'));
    else if (vuln.exploitation) {
      head.append(
        el('span', 'dep-tag is-warn', MATURITY_LABEL[vuln.exploitation.maturity] ?? vuln.exploitation.maturity),
      );
    }
    li.append(head);

    if (vuln.summary) li.append(el('p', 'dep-vuln-summary', vuln.summary));

    const facts = el('div', 'dep-vuln-facts');
    if (vuln.fixedIn?.length) {
      facts.append(el('span', 'dep-fix', `Fixed in ${vuln.fixedIn.join(', ')}`));
    } else if (vuln.noFixedVersion) {
      facts.append(el('span', 'dep-nofix', 'No fixed version published'));
    }
    if (vuln.exploitation?.evidence?.length) {
      facts.append(el('span', 'dep-evidence', vuln.exploitation.evidence.join(' · ')));
    }
    if (facts.childElementCount) li.append(facts);

    // Where the exploit is. Third-party URLs, opened by the reader, never
    // fetched by us.
    if (vuln.exploitation?.links?.length) {
      const links = el('div', 'dep-links');
      for (const l of vuln.exploitation.links.slice(0, 4)) {
        // Labelled by what the link is rather than by its source, which the
        // evidence line beside it already names.
        links.append(link(l.url, LINK_LABEL[l.kind] ?? l.source, 'dep-link'));
      }
      li.append(links);
    }

    return li;
  }

  function packageCard(pkg) {
    const card = el('section', 'dep-pkg');
    if (pkg.worstMaturity) card.dataset.maturity = pkg.worstMaturity;

    const head = el('header', 'dep-pkg-head');
    const name = el('h3', 'dep-pkg-name');
    name.append(el('code', null, `${pkg.package}@${pkg.version}`));
    head.append(name);
    head.append(el('span', 'dep-eco', pkg.ecosystem));
    head.append(
      el('span', 'dep-count', `${pkg.vulnerabilities.length} ${pkg.vulnerabilities.length === 1 ? 'advisory' : 'advisories'}`),
    );
    card.append(head);

    if (pkg.versionApproximate) {
      card.append(el('p', 'dep-approx', pkg.versionNote ?? 'Version coerced from a range specifier.'));
    }

    const list = el('ul', 'dep-vulns');
    for (const vuln of pkg.vulnerabilities) list.append(vulnRow(vuln));
    card.append(list);

    return card;
  }

  function render(data) {
    results.replaceChildren();
    results.hidden = false;

    if (data.manifest) {
      const note = el('p', 'dep-manifest');
      note.append(
        el('strong', null, data.manifest.format ?? 'manifest'),
        document.createTextNode(` · ${data.manifest.packagesFound} packages · ${data.manifest.ecosystem}`),
      );
      results.append(note);
      if (data.manifest.note) results.append(el('p', 'dep-approx', data.manifest.note));
      if (data.manifest.notChecked) {
        results.append(el('p', 'dep-approx', `${data.manifest.notChecked} packages past the cap were not checked.`));
      }
    }

    results.append(summaryBar(data));

    // A failed upstream must never look like a clean bill of health.
    if (data.osv && data.osv.ok === false) {
      results.append(
        el(
          'p',
          'dep-error',
          `The vulnerability database could not be reached, so this answer is incomplete: ${data.osv.error ?? 'unknown error'}`,
        ),
      );
    }

    if (data.patchFirst?.length) results.append(patchFirst(data.patchFirst));

    // "Only what is exploitable" hides findings; it must not make them look
    // like a clean result.
    if (data.notExploitable?.length) {
      const n = data.notExploitable.length;
      results.append(
        el(
          'p',
          'dep-approx',
          `${n} ${n === 1 ? 'package has' : 'packages have'} advisories with no known exploit, hidden by “Only what is exploitable”: ${data.notExploitable.slice(0, 8).join(', ')}${n > 8 ? '…' : ''}`,
        ),
      );
    }

    if (!data.packages?.length && data.notExploitable?.length) return;

    if (!data.packages?.length) {
      const clean = el('div', 'dep-clean');
      clean.append(el('p', 'dep-clean-lead', 'No known advisories for these versions.'));
      clean.append(
        el(
          'p',
          null,
          'That means nothing is published against these exact versions in any of the sources we check — not that the packages are safe.',
        ),
      );
      results.append(clean);
      return;
    }

    const found = el('div', 'dep-pkgs');
    for (const pkg of data.packages) found.append(packageCard(pkg));
    results.append(found);

    if (data.cleanPackages) {
      results.append(
        el('p', 'dep-footnote', `${data.cleanPackages} other ${data.cleanPackages === 1 ? 'package has' : 'packages have'} no known advisories.`),
      );
    }
  }

  function renderError(message) {
    results.replaceChildren(el('p', 'dep-error', message));
    results.hidden = false;
  }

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
        Object.assign(el('a', null, 'your scans'), { href: '#history' }),
        document.createTextNode('.'),
      );
    } else {
      account.append(
        document.createTextNode('Free with a GitHub account, and every check is saved to your history. '),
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

  /* ---------- history ---------- */

  const historyPanel = document.getElementById('history');
  const historyRows = document.getElementById('history-rows');
  const historyEmpty = document.getElementById('history-empty');
  const historyMore = document.getElementById('history-more');
  const historyMeta = document.getElementById('history-meta');
  const historyNote = document.getElementById('history-note');
  const historyClear = document.getElementById('history-clear');
  let historyNext = null;
  let openId = null;

  const SOURCE_LABEL = { web: 'Web', cli: 'CLI', action: 'GitHub Action', api: 'API' };

  function accountApi(path, init = {}) {
    return fetch(`/account/api${path}`, {
      ...init,
      headers: { Authorization: `Bearer ${token()}`, ...(init.headers ?? {}) },
    }).then(async (response) => ({ ok: response.ok, status: response.status, payload: await response.json().catch(() => ({})) }));
  }

  function ago(iso) {
    const t = Date.parse(iso);
    if (!Number.isFinite(t)) return '';
    const s = Math.round((Date.now() - t) / 1000);
    if (s < 60) return 'Just now';
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    if (s < 86400 * 7) return `${Math.round(s / 86400)} d ago`;
    return new Date(t).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
  }

  function findings(scan) {
    const wrap = el('span', 'dep-findings');
    if (scan.osv_ok === false) wrap.append(el('span', 'dep-chip is-warn', 'Incomplete'));
    if (scan.with_exploit) wrap.append(el('span', 'dep-chip is-bad', `${scan.with_exploit} exploitable`));
    const plain = (scan.vulnerable ?? 0) - (scan.with_exploit ?? 0);
    if (plain > 0) wrap.append(el('span', 'dep-chip is-warn', `${plain} vulnerable`));
    if (!scan.vulnerable && scan.osv_ok !== false) wrap.append(el('span', 'dep-chip is-ok', 'No advisories'));
    return wrap;
  }

  function sourceCell(scan) {
    const cell = el('td', 'dep-source');
    cell.append(el('span', `dep-src is-${scan.source}`, SOURCE_LABEL[scan.source] ?? scan.source));
    if (scan.key_label) cell.append(el('span', 'dep-src-key', scan.key_label));
    return cell;
  }

  function deleteButton(scan, row) {
    const button = el('button', 'dep-del', '×');
    button.type = 'button';
    button.title = 'Delete this scan';
    button.setAttribute('aria-label', 'Delete this scan');
    let timer = null;
    button.addEventListener('click', async (event) => {
      event.stopPropagation();
      if (!button.classList.contains('is-armed')) {
        button.classList.add('is-armed');
        button.textContent = 'Delete?';
        timer = setTimeout(() => {
          button.classList.remove('is-armed');
          button.textContent = '×';
        }, 3500);
        return;
      }
      clearTimeout(timer);
      button.disabled = true;
      const r = await accountApi(`/scans/${encodeURIComponent(scan.id)}`, { method: 'DELETE' });
      if (!r.ok && r.status !== 404) {
        button.disabled = false;
        historyNote.textContent = r.payload.error || 'That scan could not be deleted.';
        return;
      }
      row.remove();
      if (openId === scan.id) closeScan();
      syncHistoryChrome();
    });
    return button;
  }

  function historyRow(scan) {
    const row = el('tr', 'dep-history-row');
    row.dataset.id = scan.id;
    row.tabIndex = 0;
    if (scan.id === openId) row.classList.add('is-open');

    const when = el('td', 'dep-when', ago(scan.created_at));
    when.title = new Date(scan.created_at).toLocaleString();
    const file = el('td', 'dep-file');
    file.append(el('code', null, scan.label || scan.manifest_format || 'packages'));
    if (scan.ecosystems?.length) file.append(el('span', 'dep-file-eco', scan.ecosystems.join(', ')));
    const actions = el('td', 'dep-row-actions');
    const view = el('button', 'copy-btn', 'View');
    view.type = 'button';
    actions.append(view, deleteButton(scan, row));

    const found = el('td');
    found.append(findings(scan));
    row.append(when, sourceCell(scan), file, el('td', 'num', String(scan.checked ?? 0)), found, actions);

    const open = () => openScan(scan.id);
    row.addEventListener('click', open);
    row.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') open();
    });
    return row;
  }

  function syncHistoryChrome() {
    const rows = historyRows.childElementCount;
    historyEmpty.hidden = rows > 0;
    historyRows.closest('table').hidden = rows === 0;
    historyClear.hidden = rows === 0;
    historyMore.hidden = !historyNext;
    historyMeta.textContent = rows ? `${rows}${historyNext ? '+' : ''} saved` : '';
    for (const row of historyRows.children) row.classList.toggle('is-open', row.dataset.id === openId);
  }

  async function loadHistory({ more = false } = {}) {
    if (!historyPanel || !token()) return;
    const query = new URLSearchParams({ limit: '10' });
    if (more && historyNext) query.set('before', historyNext);
    const r = await accountApi(`/scans?${query}`).catch(() => null);
    if (!r) return;
    if (r.status === 401) {
      session?.signOut();
      historyPanel.hidden = true;
      showAccount();
      return;
    }
    if (!r.ok) {
      // Not there yet on this host, or briefly unreadable: the check itself
      // still works, so the panel stays out of the way.
      historyPanel.hidden = r.payload.code === 'history_unavailable';
      historyNote.textContent = r.payload.code === 'history_unavailable' ? '' : r.payload.error || '';
      return;
    }
    historyPanel.hidden = false;
    historyNote.textContent = '';
    if (!more) historyRows.replaceChildren();
    for (const scan of r.payload.scans ?? []) historyRows.append(historyRow(scan));
    historyNext = r.payload.next ?? null;
    syncHistoryChrome();
  }

  function scanBanner(scan) {
    const bar = el('div', 'dep-scan-banner');
    const text = el('div', 'dep-scan-banner-text');
    text.append(el('strong', null, `Saved scan · ${new Date(scan.created_at).toLocaleString()}`));
    const bits = [SOURCE_LABEL[scan.source] ?? scan.source];
    if (scan.key_label) bits.push(`key “${scan.key_label}”`);
    if (scan.label) bits.push(scan.label);
    text.append(el('span', null, bits.join(' · ')));
    const close = el('button', 'copy-btn', 'New check');
    close.type = 'button';
    close.addEventListener('click', () => {
      closeScan();
      input.focus();
    });
    bar.append(text, close);
    return bar;
  }

  async function openScan(id) {
    if (!token()) return;
    openId = id;
    syncHistoryChrome();
    results.hidden = false;
    results.replaceChildren(el('p', 'dep-working', 'Opening the saved scan…'));
    const r = await accountApi(`/scans/${encodeURIComponent(id)}`).catch(() => null);
    if (!r || !r.ok) {
      openId = null;
      syncHistoryChrome();
      renderError(r?.payload?.error || 'That scan could not be opened.');
      return;
    }
    render(r.payload.result ?? {});
    const notes = [];
    if (r.payload.result?.onlyExploitable) notes.push('This check was run with “Only what is exploitable”, so other findings are not shown.');
    if (r.payload.truncated) notes.push('This scan was large, so only advisory ids and fixes were kept, not the full write-ups.');
    for (const note of notes.reverse()) results.prepend(el('p', 'dep-approx', note));
    results.prepend(scanBanner(r.payload));
    window.history.replaceState(null, '', `#scan=${id}`);
    results.scrollIntoView({ block: 'start', behavior: 'smooth' });
  }

  function closeScan() {
    openId = null;
    results.replaceChildren();
    results.hidden = true;
    syncHistoryChrome();
    if (location.hash.startsWith('#scan=')) window.history.replaceState(null, '', location.pathname + location.search);
  }

  if (historyMore) historyMore.addEventListener('click', () => loadHistory({ more: true }));
  if (historyClear) {
    let timer = null;
    historyClear.addEventListener('click', async () => {
      if (!historyClear.classList.contains('is-armed')) {
        historyClear.classList.add('is-armed');
        historyClear.textContent = 'Delete every saved scan?';
        timer = setTimeout(() => {
          historyClear.classList.remove('is-armed');
          historyClear.textContent = 'Clear history';
        }, 4000);
        return;
      }
      clearTimeout(timer);
      historyClear.classList.remove('is-armed');
      historyClear.textContent = 'Clear history';
      const r = await accountApi('/scans', { method: 'DELETE' });
      if (!r.ok) {
        historyNote.textContent = r.payload.error || 'Your history could not be cleared.';
        return;
      }
      historyRows.replaceChildren();
      historyNext = null;
      if (openId) closeScan();
      syncHistoryChrome();
    });
  }

  /* ---------- submitting ---------- */

  let inFlight = false;

  async function runCheck({ manifest, onlyExploitable: exploitableOnly }) {
    if (inFlight) return;
    inFlight = true;
    openId = null;
    if (historyPanel) syncHistoryChrome();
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
      if (data.scanId) {
        window.history.replaceState(null, '', `#scan=${data.scanId}`);
        openId = data.scanId;
        loadHistory();
      }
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
    loadHistory().then(() => {
      if (pending?.manifest) {
        input.value = pending.manifest;
        if (onlyExploitable) onlyExploitable.checked = Boolean(pending.onlyExploitable);
        showDetected();
        runCheck(pending);
        return;
      }
      const wanted = /^#scan=([0-9a-f-]{36})$/i.exec(location.hash)?.[1];
      if (wanted) openScan(wanted);
      else if (location.hash === '#history' && historyPanel && !historyPanel.hidden) historyPanel.scrollIntoView({ block: 'start' });
    });
  }
}
