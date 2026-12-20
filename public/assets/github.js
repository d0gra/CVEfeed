/*
 * /scans/github: connect, import, first scans, and the monitored list.
 * A classic script, deferred; reads the session from window.CvefeedSession.
 *
 * One request, /account/api/github, carries every install, repository, its
 * newest scans and any queued or running job. The page polls it while a scan
 * is under way, and stops when nothing is.
 */
(function () {
  'use strict';

  const session = window.CvefeedSession;
  const root = document.querySelector('.gh2');
  if (!root || !session) return;

  const $ = (id) => document.getElementById(id);
  const FREE = Number(root.dataset.freeLimit) || 3;
  const NO_LOCKFILE = /^(No lockfile found|The repository is empty)/;

  /* ---------- small helpers ---------- */

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text != null) node.textContent = text;
    return node;
  }
  const plural = (n, one, many) => `${Number(n).toLocaleString()} ${n === 1 ? one : many || `${one}s`}`;
  function ago(iso) {
    const t = Date.parse(iso || '');
    if (!t) return '';
    const s = Math.max(0, (Date.now() - t) / 1000);
    if (s < 45) return 'just now';
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} d ago`;
  }
  const clock = (iso) => new Date(iso).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });

  function api(path, init = {}) {
    init.headers = Object.assign({ Authorization: `Bearer ${session.getToken()}` }, init.headers || {});
    if (init.body) init.headers['Content-Type'] = 'application/json';
    return fetch(`/account/api${path}`, init).then(
      (response) => response.json().catch(() => ({})).then((payload) => ({ ok: response.ok, status: response.status, payload })),
      () => ({ ok: false, status: 0, payload: { error: 'The server could not be reached. Check your connection and try again.' } }),
    );
  }

  function signedOut() {
    session.signOut();
    const note = $('gh2-gate-note');
    if (note) {
      note.textContent = 'Your session has ended. Sign in again to see your repositories.';
      note.hidden = false;
    }
  }
  const signin = $('gh2-signin');
  if (signin) signin.addEventListener('click', () => session.signIn('/scans/github', signin));

  function say(text, bad) {
    const box = $('gh2-msg');
    box.replaceChildren();
    if (text instanceof Node) box.append(text);
    else box.textContent = text || '';
    box.classList.toggle('is-bad', Boolean(bad));
    box.hidden = !text;
  }

  /* ---------- state ---------- */

  const params = new URLSearchParams(location.search);
  const state = {
    data: null,
    watch: null,
    view: params.get('view') === 'import' ? 'import' : '',
    started: (params.get('started') || '').split(',').map(Number).filter(Boolean),
    startedAt: Number(params.get('at')) || 0,
    sel: new Set(),
    q: '',
    vis: 'all',
    mq: '',
    mstatus: 'all',
    busy: {},
    notes: {},
  };
  let timer = null;

  function setUrl() {
    const q = new URLSearchParams();
    if (state.view === 'import') q.set('view', 'import');
    if (state.view === 'progress') {
      q.set('started', state.started.join(','));
      q.set('at', String(state.startedAt));
    }
    const text = q.toString();
    history.replaceState(null, '', `${location.pathname}${text ? `?${text}` : ''}`);
  }

  const repos = () => (state.data?.installations ?? []).flatMap((i) => i.repos.map((r) => Object.assign(r, { install: i })));
  const limitOf = () => (state.data?.limit == null ? Infinity : state.data.limit);

  /** Where a monitored repository stands, from what the server knows now. */
  function standing(r) {
    if (state.busy[r.id]) return { key: 'scanning', tone: 'run', text: state.busy[r.id] };
    if (r.install.suspended) return { key: 'attention', tone: 'bad', text: 'Install suspended on GitHub' };
    const job = r.job;
    if (job?.state === 'running') {
      const p = job.progress || {};
      const text =
        p.stage === 'checking' && p.total
          ? `Scanning · ${Math.min(p.done + 1, p.total)} of ${p.total}`
          : p.stage === 'found'
            ? `Scanning · found ${plural(p.lockfiles?.length ?? 0, 'lockfile')}`
            : 'Scanning · reading the repository';
      return { key: 'scanning', tone: 'run', text };
    }
    if (job?.state === 'queued') return { key: 'scanning', tone: 'run', text: job.reason === 'push' ? 'Queued · after a push' : 'Queued' };
    if (job?.state === 'retrying') return { key: 'attention', tone: 'warn', text: `Retrying at ${clock(job.retryAt)}`, reason: r.lastError };
    if (!r.lastScanAt && !r.lastError) return { key: 'scanning', tone: 'run', text: 'Waiting for its first scan' };
    if (r.lastError && NO_LOCKFILE.test(r.lastError)) return { key: 'nolock', tone: 'quiet', text: 'No lockfile', reason: r.lastError };
    if (r.lastError) return { key: 'attention', tone: 'bad', text: 'Needs attention', reason: r.lastError };
    if (!(r.projects || []).length) return { key: 'attention', tone: 'warn', text: 'Results deleted', reason: 'The last scan was deleted from your history. Scan again to see it.' };
    return { key: 'ok', tone: 'ok', text: 'Monitored' };
  }

  /* ---------- loading ---------- */

  function load() {
    clearTimeout(timer);
    timer = null;
    if (!session.getToken()) return;
    return api('/github').then((r) => {
      if (r.status === 401) return signedOut();
      $('gh2-loading').hidden = true;
      if (!r.ok || !r.payload.configured) {
        const box = $('gh2-error');
        box.textContent = r.ok ? 'The GitHub App is not set up on this host.' : r.payload.error || 'Your GitHub installs could not be read. Reload to try again.';
        box.hidden = false;
        return;
      }
      $('gh2-error').hidden = true;
      state.data = r.payload;
      render();
      if (needsPolling() && !document.hidden) timer = setTimeout(load, state.view === 'progress' ? 2500 : 5000);
    });
  }

  function needsPolling() {
    const list = state.view === 'progress' ? repos().filter((r) => state.started.includes(r.id)) : repos().filter((r) => r.enabled);
    return list.some((r) => r.job || (!r.lastScanAt && !r.lastError) || state.busy[r.id]) || (state.view === 'progress' && list.some((r) => !finished(r)));
  }

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && !timer && state.data && needsPolling()) load();
  });

  /* ---------- views ---------- */

  function render() {
    const installs = state.data.installations;
    const enabled = repos().filter((r) => r.enabled);
    let view = state.view;
    if (!installs.length) view = 'connect';
    else if (view === 'progress' && !state.started.length) view = '';
    if (!view) view = enabled.length ? 'monitor' : 'import';
    for (const v of ['connect', 'import', 'progress', 'monitor']) $(`gh2-${v}`).hidden = v !== view;

    const titles = {
      connect: ['GitHub repositories', 'Monitor the lockfiles in your GitHub repositories, with nothing to install in them.'],
      import: ['Import repositories', 'Choose what cvefeed monitors. Each repository is scanned as soon as you import it; every lockfile in it becomes a project.'],
      progress: [state.started.length === 1 ? 'First scan' : 'First scans', 'Each repository is read at the head of its default branch, its lockfiles found and every package checked against the advisories.'],
      monitor: ['GitHub repositories', 'Repositories cvefeed monitors. Each lockfile is a project, rescanned when a push changes it on the default branch.'],
    };
    $('gh2-title').textContent = titles[view][0];
    $('gh2-sub').textContent = titles[view][1];
    renderHeadActs(view);
    if (view === 'import') renderImport();
    if (view === 'progress') renderProgress();
    if (view === 'monitor') renderMonitor();
  }

  function renderHeadActs(view) {
    const box = $('gh2-head-acts');
    box.replaceChildren();
    const installs = state.data.installations;
    box.hidden = view === 'connect';
    if (view === 'connect') return;
    if (view === 'import' || view === 'progress') {
      for (const i of installs) {
        const chip = el('div', 'gh2-account');
        const text = el('div', 'gh2-account-text');
        text.append(el('strong', null, i.account), el('span', null, i.suspended ? 'Suspended on GitHub' : `GitHub App · ${i.selection === 'all' ? 'all repositories' : plural(i.repos.length, 'repository', 'repositories')} shared`));
        const change = el('a', 'gh2-account-link', 'Change access ↗');
        change.href = i.manageUrl;
        change.target = '_blank';
        change.rel = 'noopener noreferrer';
        chip.append(text, change);
        box.append(chip);
      }
      return;
    }
    if (installs.length === 1) {
      const a = el('a', 'btn2 sm', 'Change access on GitHub ↗');
      a.href = installs[0].manageUrl;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      box.append(a);
    } else {
      for (const i of installs) {
        const a = el('a', 'btn2 sm', `${i.account} on GitHub ↗`);
        a.href = i.manageUrl;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        box.append(a);
      }
    }
    const add = el('button', 'btn sm', 'Import repositories');
    add.type = 'button';
    add.addEventListener('click', () => {
      state.view = 'import';
      setUrl();
      render();
    });
    box.append(add);
  }

  /* ---------- import ---------- */

  function renderImport() {
    const all = repos().sort((a, b) => a.name.localeCompare(b.name));
    const limit = limitOf();
    const enabled = all.filter((r) => r.enabled).length;
    for (const id of [...state.sel]) if (!all.some((r) => r.id === id && !r.enabled)) state.sel.delete(id);
    const used = enabled + state.sel.size;
    const room = limit - used;

    const plan = $('gh2-plan');
    plan.replaceChildren();
    const left = el('div', 'gh2-plan-text');
    left.append(el('span', 'lbl', limit === Infinity ? 'Enterprise' : 'Free plan'), el('strong', null, limit === Infinity ? `${plural(used, 'repository', 'repositories')} selected` : `${used} of ${plural(limit, 'repository', 'repositories')} selected`));
    plan.append(left);
    if (limit !== Infinity) {
      const meter = el('div', 'gh2-meter');
      const fill = el('i');
      fill.style.width = `${Math.min(100, (used / limit) * 100)}%`;
      meter.append(fill);
      const more = el('span', 'small');
      more.append(document.createTextNode('Monitor every repository on '));
      const a = el('a', null, 'Enterprise');
      a.href = '/pricing';
      more.append(a);
      plan.append(meter, more);
    } else plan.append(el('span', 'small faint', 'Your plan monitors every repository you share with the app.'));

    const vis = $('gh2-vis');
    const counts = { all: all.length, private: all.filter((r) => r.private).length, public: all.filter((r) => !r.private).length };
    vis.replaceChildren(
      ...['all', 'private', 'public'].map((v) => {
        const b = el('button', null, v === 'all' ? 'All' : v === 'private' ? 'Private' : 'Public');
        b.type = 'button';
        b.setAttribute('aria-pressed', String(state.vis === v));
        b.append(el('span', 'n', String(counts[v])));
        b.addEventListener('click', () => {
          state.vis = v;
          renderImport();
        });
        return b;
      }),
    );
    $('gh2-q').placeholder = `Search ${plural(all.length, 'repository', 'repositories')}`;

    const q = state.q.trim().toLowerCase();
    const shown = all.filter((r) => (state.vis === 'all' || (state.vis === 'private') === Boolean(r.private)) && (!q || r.name.toLowerCase().includes(q)));
    const rows = $('gh2-pick-rows');
    rows.replaceChildren(
      ...shown.map((r) => {
        const picked = state.sel.has(r.id);
        const blocked = !r.enabled && !picked && (room <= 0 || r.install.suspended);
        const tr = el('tr', `gh2-pick${r.enabled ? ' is-in' : ''}${picked ? ' is-picked' : ''}${blocked ? ' is-blocked' : ''}`);
        const box = Object.assign(document.createElement('input'), { type: 'checkbox', checked: r.enabled || picked, disabled: r.enabled || blocked });
        box.setAttribute('aria-label', `Select ${r.name}`);
        box.addEventListener('change', () => {
          if (box.checked) state.sel.add(r.id);
          else state.sel.delete(r.id);
          renderImport();
        });
        const c0 = el('td', 'c-pick');
        c0.append(box);
        const name = el('td', 'gh2-name');
        name.append(el('span', 'mono', r.name));
        const vis = el('td', 'c-vis');
        vis.append(el('span', `pill sm ${r.private ? 'pill-quiet' : 'pill-low'}`, r.private ? 'Private' : 'Public'));
        const br = el('td', 'c-branch mono faint', r.defaultBranch || '—');
        const st = el('td', 'gh2-pick-st');
        if (r.enabled) st.append(el('span', 'gh2-dot is-ok'), document.createTextNode('Monitored'));
        else if (r.install.suspended) st.append(el('span', 'faint', 'Install suspended'));
        else if (picked) st.append(el('span', 'gh2-dot is-run'), document.createTextNode('Will be scanned'));
        else if (blocked) st.append(el('span', 'faint', 'Over your plan'));
        else st.append(el('span', 'faint', 'Not imported'));
        tr.append(c0, name, vis, br, st);
        if (!r.enabled && !blocked) {
          tr.addEventListener('click', (event) => {
            if (event.target.closest('input, a, button')) return;
            box.checked = !box.checked;
            box.dispatchEvent(new Event('change'));
          });
        }
        return tr;
      }),
    );
    $('gh2-pick-none').hidden = shown.length > 0;

    const pickable = shown.filter((r) => !r.enabled && !r.install.suspended);
    const head = $('gh2-all');
    head.checked = pickable.length > 0 && pickable.every((r) => state.sel.has(r.id));
    head.indeterminate = !head.checked && pickable.some((r) => state.sel.has(r.id));
    head.disabled = !pickable.length || (room <= 0 && !pickable.some((r) => state.sel.has(r.id)));

    const n = state.sel.size;
    $('gh2-foot-text').textContent = n
      ? `${plural(n, 'repository', 'repositories')} selected${room <= 0 && limit !== Infinity ? ' · your plan is full' : ''}`
      : enabled
        ? `${plural(enabled, 'repository', 'repositories')} monitored already. Choose more to import.`
        : 'Choose the repositories to monitor.';
    $('gh2-clear').disabled = !n;
    $('gh2-cancel').hidden = !enabled;
    const go = $('gh2-go');
    go.disabled = !n || go.dataset.busy === '1';
    go.textContent = go.dataset.busy === '1' ? 'Importing…' : n ? `Import and scan ${plural(n, 'repository', 'repositories')}` : 'Import';
  }

  $('gh2-q').addEventListener('input', (event) => {
    state.q = event.target.value;
    renderImport();
  });
  $('gh2-all').addEventListener('change', (event) => {
    const limit = limitOf();
    const all = repos();
    const q = state.q.trim().toLowerCase();
    const pickable = all
      .filter((r) => !r.enabled && !r.install.suspended && (state.vis === 'all' || (state.vis === 'private') === Boolean(r.private)) && (!q || r.name.toLowerCase().includes(q)))
      .sort((a, b) => a.name.localeCompare(b.name));
    if (event.target.checked) {
      let room = limit - all.filter((r) => r.enabled).length - state.sel.size;
      for (const r of pickable) {
        if (room <= 0) break;
        if (!state.sel.has(r.id)) {
          state.sel.add(r.id);
          room--;
        }
      }
    } else for (const r of pickable) state.sel.delete(r.id);
    renderImport();
  });
  $('gh2-clear').addEventListener('click', () => {
    state.sel.clear();
    renderImport();
  });
  $('gh2-cancel').addEventListener('click', () => {
    state.sel.clear();
    state.view = '';
    setUrl();
    render();
  });
  $('gh2-go').addEventListener('click', () => {
    const go = $('gh2-go');
    const ids = [...state.sel];
    if (!ids.length) return;
    go.dataset.busy = '1';
    say('');
    renderImport();
    api('/github/import', { method: 'POST', body: JSON.stringify({ repoIds: ids }) }).then((r) => {
      go.dataset.busy = '';
      if (r.status === 401) return signedOut();
      if (!r.ok) {
        const msg = el('span', null, r.payload.error || 'The repositories could not be imported. Try again.');
        if (r.payload.code === 'repo_limit') {
          const a = el('a', null, ' See Enterprise');
          a.href = '/pricing';
          msg.append(a);
        }
        say(msg, true);
        renderImport();
        return;
      }
      state.sel.clear();
      state.view = 'progress';
      state.started = ids;
      state.startedAt = Date.now();
      setUrl();
      window.scrollTo({ top: 0 });
      load();
    });
  });

  /* ---------- first scans ---------- */

  /** Has this repository's scan, the one started here, finished? */
  function finished(r) {
    if (r.job || state.busy[r.id]) return false;
    if (r.lastError) return true;
    const at = Date.parse(r.lastScanAt || '') || 0;
    return at >= state.startedAt - 5000;
  }

  function step(done, active, title, detail) {
    const li = el('li', `gh2-step${done ? ' is-done' : active ? ' is-active' : ''}`);
    const mark = el('span', 'gh2-step-mark');
    mark.setAttribute('aria-hidden', 'true');
    if (done) mark.textContent = '✓';
    const body = el('div', 'gh2-step-body');
    body.append(el('strong', null, title));
    if (detail) body.append(detail instanceof Node ? detail : el('span', 'small faint', detail));
    li.append(mark, body);
    if (done || active) li.setAttribute('aria-current', active ? 'step' : 'false');
    return li;
  }

  function runCard(r) {
    const card = el('section', 'card gh2-run');
    const head = el('div', 'gh2-run-head');
    const name = el('div');
    name.append(el('strong', 'mono', r.name));
    const p = r.job?.progress || {};
    const branch = r.defaultBranch || 'default branch';
    name.append(el('span', 'small faint mono', p.commit ? `${branch} @ ${p.commit.slice(0, 7)}` : branch));
    head.append(name);
    const done = finished(r);
    const status = el('span', `pill sm ${done ? (r.lastError && !NO_LOCKFILE.test(r.lastError) ? 'pill-crit' : 'pill-low') : 'pill-quiet'}`);
    status.textContent = done ? (r.lastError ? (NO_LOCKFILE.test(r.lastError) ? 'No lockfile' : 'Failed') : 'Done') : r.job?.state === 'retrying' ? 'Retrying' : r.job?.state === 'running' ? 'Scanning' : 'Queued';
    head.append(status);
    card.append(head);

    const steps = el('ol', 'gh2-steps');
    const stage = r.job?.state === 'running' ? p.stage : null;
    const reached = done ? 4 : stage === 'checking' ? 3 : stage === 'found' ? 3 : stage === 'reading' ? 2 : 1;
    steps.append(step(true, false, 'Imported', `${clock(new Date(state.startedAt).toISOString())}`));

    let found = null;
    const lockfiles = p.lockfiles || (done ? (r.projects || []).map((x) => x.path) : null);
    if (lockfiles?.length) {
      found = el('ul', 'gh2-files');
      for (const f of lockfiles.slice(0, 6)) found.append(el('li', 'mono', f));
      if (lockfiles.length > 6) found.append(el('li', 'faint', `and ${lockfiles.length - 6} more`));
    }
    steps.append(
      step(
        reached > 2,
        reached === 2,
        reached > 2 && lockfiles ? `Found ${plural(lockfiles.length, 'lockfile')}` : 'Find lockfiles',
        found || (r.job?.state === 'queued' ? 'Waiting for a worker' : reached === 2 ? 'Reading the default branch' : null),
      ),
    );

    let checking = null;
    if (stage === 'checking' && p.total) {
      checking = el('div', 'gh2-bar-wrap');
      const bar = el('div', 'gh2-meter');
      const fill = el('i');
      fill.style.width = `${Math.round((p.done / p.total) * 100)}%`;
      bar.append(fill);
      checking.append(bar, el('span', 'small faint mono', `${p.done} / ${p.total} · ${p.file || ''}${p.packages ? ` · ${plural(p.packages, 'package')}` : ''}`));
    }
    steps.append(step(reached > 3, reached === 3, 'Check packages against advisories', checking));

    let result = null;
    if (done) {
      result = el('div', 'gh2-result');
      if (r.lastError) result.append(el('span', NO_LOCKFILE.test(r.lastError) ? 'faint' : 't-crit', r.lastError));
      for (const proj of r.projects || []) {
        const a = el('a', 'gh2-result-row');
        a.href = `/scans/${encodeURIComponent(proj.scanId)}`;
        a.append(el('span', 'mono', proj.path));
        a.append(el('span', `pill sm ${proj.withExploit ? 'pill-crit' : proj.vulnerable ? 'pill-high' : 'pill-low'}`, proj.vulnerable ? `${plural(proj.vulnerable, 'vulnerable package')}${proj.withExploit ? ` · ${proj.withExploit} exploitable` : ''}` : 'Clean'));
        result.append(a);
      }
    } else if (r.job?.state === 'retrying') {
      result = el('span', 'small t-med', `${r.lastError || 'The scan failed'}. Trying again at ${clock(r.job.retryAt)}.`);
    }
    steps.append(step(done, false, 'File findings', result));
    card.append(steps);
    return card;
  }

  function renderProgress() {
    const list = repos().filter((r) => state.started.includes(r.id));
    $('gh2-runs').replaceChildren(...list.map(runCard));
    const all = list.every(finished);
    const branches = [...new Set(list.map((r) => r.defaultBranch).filter(Boolean))];
    const watch = state.watch;
    const after = $('gh2-after');
    after.replaceChildren(
      el('li', null, 'Findings join one queue under Findings, ranked by what to upgrade first.'),
      el('li', null, `A push that changes a lockfile on ${branches.length === 1 ? branches[0] : 'the default branch'} is rescanned on its own.`),
      el(
        'li',
        null,
        watch?.hourly?.on
          ? 'Every hour, your packages are matched against newly published advisories.'
          : watch?.hourly?.enterprise
            ? 'Turn on the dependency inventory to have packages matched against new advisories every hour.'
            : 'On Enterprise, packages are also matched against new advisories every hour, with alerts.',
      ),
    );
    $('gh2-to-findings').textContent = all ? 'Open findings' : 'Findings so far';
  }

  $('gh2-to-list').addEventListener('click', () => {
    state.view = '';
    state.started = [];
    setUrl();
    render();
  });

  /* ---------- monitored ---------- */

  function stat(label, value, sub, tone) {
    const box = el('div', 'stat');
    box.append(el('div', 'stat-label', label), el('div', `stat-value${tone ? ` v-${tone}` : ''}`, String(value)), el('div', 'stat-note', sub || ''));
    return box;
  }

  function renderMonitor() {
    const all = repos();
    const on = all.filter((r) => r.enabled).sort((a, b) => a.name.localeCompare(b.name));
    const projects = on.flatMap((r) => r.projects || []);
    const vuln = projects.reduce((n, p) => n + (p.vulnerable || 0), 0);
    const xs = projects.reduce((n, p) => n + (p.withExploit || 0), 0);
    const limit = limitOf();
    $('gh2-kpis').replaceChildren(
      stat('Monitored', on.length, limit === Infinity ? `of ${plural(all.length, 'repository', 'repositories')} shared` : `of ${limit} on your plan · ${all.length} shared`),
      stat('Lockfiles', projects.length, 'each one a project'),
      stat('Vulnerable packages', vuln, vuln ? 'on the latest scans' : 'nothing known to be vulnerable', vuln ? 'high' : 'low'),
      stat('With a known exploit', xs, xs ? 'fix these first' : 'none', xs ? 'crit' : ''),
    );

    const st = new Map(on.map((r) => [r.id, standing(r)]));
    const count = (k) => on.filter((r) => k === 'all' || st.get(r.id).key === k).length;
    const chips = [
      ['all', 'All'],
      ['ok', 'Monitored'],
      ['scanning', 'Scanning'],
      ['nolock', 'No lockfile'],
      ['attention', 'Needs attention'],
    ].filter(([k]) => k === 'all' || count(k) || state.mstatus === k);
    $('gh2-status').replaceChildren(
      ...chips.map(([k, label]) => {
        const b = el('button', null, label);
        b.type = 'button';
        b.setAttribute('aria-pressed', String(state.mstatus === k));
        b.append(el('span', 'n', String(count(k))));
        b.addEventListener('click', () => {
          state.mstatus = k;
          renderMonitor();
        });
        return b;
      }),
    );

    const q = state.mq.trim().toLowerCase();
    const shown = on.filter((r) => (state.mstatus === 'all' || st.get(r.id).key === state.mstatus) && (!q || r.name.toLowerCase().includes(q)));
    $('gh2-mon-rows').replaceChildren(...shown.map((r) => monitorRow(r, st.get(r.id))));
    $('gh2-mon-none').hidden = shown.length > 0;

    const left = all.length - on.length;
    const foot = $('gh2-mon-foot');
    foot.replaceChildren();
    foot.append(
      document.createTextNode(
        `${left ? `${plural(left, 'repository', 'repositories')} shared with the app ${left === 1 ? 'is' : 'are'} not monitored. ` : ''}A push that changes a lockfile on the default branch is rescanned on its own.`,
      ),
    );
    const w = state.watch?.hourly;
    if (w) foot.append(document.createTextNode(w.on ? ' Packages are also matched against new advisories every hour.' : ' Hourly matching against new advisories comes with Enterprise.'));
  }

  function monitorRow(r, s) {
    const tr = el('tr', 'gh2-mon');
    const name = el('td', 'gh2-name');
    name.append(el('div', 'mono gh2-name-line', r.name));
    const n = (r.projects || []).length || (r.lockfiles || []).length || 0;
    const sub = el('div', 'cell-note gh2-sub');
    if (r.private) sub.append(el('span', 'pill sm pill-quiet', 'Private'));
    const lockText = el('span', null, `${r.defaultBranch ? `${r.defaultBranch} · ` : ''}${plural(n, 'lockfile')}`);
    lockText.title = (r.projects || []).map((p) => p.path).join('\n') || (r.lockfiles || []).join('\n');
    sub.append(lockText);
    name.append(sub);

    const last = el('td', 'c-last', r.lastScanAt ? ago(r.lastScanAt) : '—');
    if (r.lastScanAt) last.title = new Date(r.lastScanAt).toLocaleString();

    const finds = el('td');
    const fin = el('div', 'gh2-finds');
    finds.append(fin);
    const projects = r.projects || [];
    if (projects.length) {
      const vuln = projects.reduce((n, p) => n + (p.vulnerable || 0), 0);
      const xs = projects.reduce((n, p) => n + (p.withExploit || 0), 0);
      if (!vuln) fin.append(el('span', 'pill sm pill-low', 'Clean'));
      else {
        fin.append(el('span', 'pill sm pill-high', `${vuln} vulnerable`));
        if (xs) fin.append(el('span', 'pill sm pill-crit', `${xs} exploitable`));
      }
    } else fin.append(el('span', 'faint', '—'));

    const stc = el('td', 'gh2-st');
    const line2 = el('div', 'gh2-st-line');
    line2.append(el('span', `gh2-dot is-${s.tone}`), document.createTextNode(s.text));
    stc.append(line2);
    if (s.key === 'ok') stc.append(el('div', 'cell-note', 'Rescans on push'));
    if (s.reason) {
      const why = el('div', 'cell-note gh2-why', s.reason);
      why.title = s.reason;
      stc.append(why);
    }
    if (state.notes[r.id]) stc.append(el('div', 'cell-note t-crit', state.notes[r.id]));

    const act = el('td', 'r c-act');
    const wrap = el('div', 'gh2-acts');
    const busy = Boolean(state.busy[r.id]) || Boolean(r.job);
    const again = el('button', 'btn2 sm', s.key === 'attention' ? 'Retry' : 'Scan again');
    again.type = 'button';
    again.disabled = busy || r.install.suspended;
    again.addEventListener('click', () => act_(r, `/github/repos/${r.id}/scan`, {}, 'Queued'));
    const more = el('button', 'gh2-more', '⋯');
    more.type = 'button';
    more.setAttribute('aria-haspopup', 'menu');
    more.setAttribute('aria-label', `More for ${r.name}`);
    more.addEventListener('click', (event) => {
      event.stopPropagation();
      openMenu(more, r);
    });
    wrap.append(again, more);
    act.append(wrap);
    tr.append(name, last, finds, stc, act);
    return tr;
  }

  function act_(r, path, body, busyText) {
    state.busy[r.id] = busyText;
    delete state.notes[r.id];
    render();
    api(path, { method: 'POST', body: JSON.stringify(body) }).then((res) => {
      delete state.busy[r.id];
      if (res.status === 401) return signedOut();
      if (!res.ok) state.notes[r.id] = res.payload.error || 'That did not work. Try again.';
      load();
    });
  }

  const menu = $('gh2-menu');
  function closeMenu() {
    menu.hidden = true;
    menu.replaceChildren();
  }
  function openMenu(anchor, r) {
    const items = [];
    const link = (label, href, external) => {
      const a = el('a', 'fx-mi', label);
      a.href = href;
      a.setAttribute('role', 'menuitem');
      if (external) {
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
      }
      items.push(a);
    };
    const projects = r.projects || [];
    if (projects.length) link('View findings', `/scans?view=findings&fproj=${encodeURIComponent(projects.map((p) => `${r.name}/${p.path}`).join(','))}`);
    if (projects.length === 1) link('Latest scan', `/scans/${encodeURIComponent(projects[0].scanId)}`);
    link('Open on GitHub ↗', `https://github.com/${r.name}`, true);
    const stop = el('button', 'fx-mi is-danger', 'Stop monitoring');
    stop.type = 'button';
    stop.setAttribute('role', 'menuitem');
    stop.addEventListener('click', () => {
      closeMenu();
      act_(r, `/github/repos/${r.id}`, { enabled: false }, 'Stopping…');
    });
    items.push(stop);
    menu.replaceChildren(...items);
    menu.hidden = false;
    const box = anchor.getBoundingClientRect();
    const h = menu.offsetHeight;
    menu.style.top = `${box.bottom + 4 + h > window.innerHeight ? box.top - h - 4 : box.bottom + 4}px`;
    menu.style.left = `${Math.max(8, box.right - menu.offsetWidth)}px`;
    menu.querySelector('[role=menuitem]')?.focus();
  }
  document.addEventListener('click', (event) => {
    if (!menu.hidden && !menu.contains(event.target)) closeMenu();
  });
  window.addEventListener('scroll', () => menu.hidden || closeMenu(), { passive: true });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && !menu.hidden) closeMenu();
  });

  $('gh2-mq').addEventListener('input', (event) => {
    state.mq = event.target.value;
    renderMonitor();
  });

  /* ---------- connect ---------- */

  for (const button of document.querySelectorAll('[data-gh-connect]')) {
    button.addEventListener('click', () => {
      const installation = button.getAttribute('data-installation');
      button.disabled = true;
      say('');
      api('/github/connect', { method: 'POST', body: JSON.stringify(installation ? { installationId: installation } : {}) }).then((r) => {
        if (r.status === 401) return signedOut();
        if (!r.ok || !r.payload.url) {
          button.disabled = false;
          say(r.payload.error || 'Could not reach GitHub. Try again.', true);
          return;
        }
        location.href = r.payload.url;
      });
    });
  }

  /* ---------- start ---------- */

  if (state.started.length) state.view = 'progress';
  if (state.view === 'progress' && !state.startedAt) state.startedAt = Date.now() - 60_000;
  function start() {
    if (document.documentElement.getAttribute('data-auth') !== 'in') return;
    api('/watch').then((r) => {
      if (r.ok) {
        state.watch = r.payload;
        if (state.data) render();
      }
    });
    load();
  }
  start();
  new MutationObserver(() => {
    if (document.documentElement.getAttribute('data-auth') === 'in' && !state.data) start();
  }).observe(document.documentElement, { attributes: true, attributeFilter: ['data-auth'] });
})();
