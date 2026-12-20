/**
 * The GitHub App: webhook signatures, the app's JWT, what each delivery
 * means, which lockfiles count, the job queue, linking an install safely,
 * scanning a repository, and the routes end to end.
 *
 * Every outside call - Supabase, GitHub, OSV - goes to a fake fetch here.
 * Nothing leaves the machine and no database is touched.
 *
 *   node test/github-app.mjs
 */
import { createHmac, createPublicKey, createVerify, generateKeyPairSync } from 'node:crypto';

const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const PEM = privateKey.export({ type: 'pkcs1', format: 'pem' });

process.env.MONGODB_URI = '';
process.env.DISK_CACHE = 'false';
process.env.SUPABASE_URL = 'https://sb.test';
process.env.SUPABASE_SECRET_KEY = 'secret-key';
process.env.SITE_URL = 'https://cvefeed.test';
process.env.GITHUB_APP_ID = '4242';
process.env.GITHUB_APP_SLUG = 'cvefeed-test';
process.env.GITHUB_APP_PRIVATE_KEY = PEM.replace(/\n/g, '\\n');
process.env.GITHUB_WEBHOOK_SECRET = 'hook-secret';
process.env.GITHUB_CLIENT_ID = 'Iv1.client';
process.env.GITHUB_CLIENT_SECRET = 'client-secret';
process.env.GITHUB_API_URL = 'https://api.github.test';
process.env.GITHUB_WEB_URL = 'https://github.test';
process.env.GITHUB_FREE_REPO_LIMIT = '3';

import assert from 'node:assert/strict';

/* ---------- a fake Supabase (PostgREST + Auth) and a fake GitHub ---------- */

const OWNER = 'aaaaaaaa-0000-4000-8000-000000000001';
const OTHER = 'bbbbbbbb-0000-4000-8000-000000000002';
const BIG = 'cccccccc-0000-4000-8000-000000000003';
const IMP = 'dddddddd-0000-4000-8000-000000000004';
const USERS = { 'token-owner': OWNER, 'token-other': OTHER, 'token-imp': IMP };

const db = { installs: new Map(), repos: new Map(), plans: new Map([[BIG, 'enterprise']]), scans: [], writes: [] };
const gh = {
  // installation id -> repositories the install can read
  installRepos: new Map(),
  // user token -> installation ids they can see
  userInstalls: new Map([['user-token-owner', [101]]]),
  codes: new Map([['code-owner', 'user-token-owner']]),
  calls: [],
};

const test = (val, op, arg) => {
  if (op === 'eq') return String(val) === arg;
  if (op === 'is') return arg === 'null' ? val == null : false;
  if (op === 'in') return arg.replace(/^\(|\)$/g, '').split(',').includes(String(val));
  throw new Error(`fake postgrest: no ${op}`);
};
const matches = (row, params) => {
  for (const [k, v] of params) {
    if (['select', 'order', 'limit', 'on_conflict', 'created_at'].includes(k)) continue;
    if (k === 'or') {
      const parts = v.replace(/^\(|\)$/g, '').split(',');
      if (!parts.some((p) => { const [col, op, ...rest] = p.split('.'); return test(row[col], op, rest.join('.')); })) return false;
      continue;
    }
    const [op, ...rest] = v.split('.');
    if (!test(row[k], op, rest.join('.'))) return false;
  }
  return true;
};
const json = (status, value) => new Response(value === undefined || status === 204 ? null : JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } });

function postgrest(url, init) {
  const table = url.pathname.replace('/rest/v1/', '');
  const params = [...url.searchParams];
  const method = init.method ?? 'GET';
  const body = init.body ? JSON.parse(init.body) : null;
  const prefer = init.headers?.Prefer ?? '';

  if (table === 'account_plans') {
    const owner = url.searchParams.get('owner')?.replace(/^eq\./, '');
    return json(200, db.plans.has(owner) ? [{ plan: db.plans.get(owner) }] : []);
  }
  if (table === 'dep_scans' && method === 'GET') {
    const n = Number(url.searchParams.get('limit') ?? 100);
    return json(200, db.scans.filter((r) => matches(r, params)).slice(0, n));
  }
  if (table === 'github_repos' && method !== 'GET') db.writes.push(method);
  const store = table === 'github_installations' ? db.installs : table === 'github_repos' ? db.repos : null;
  if (!store) throw new Error(`fake postgrest: no table ${table}`);
  const key = table === 'github_installations' ? 'installation_id' : 'repo_id';

  if (method === 'GET') {
    let rows = [...store.values()].filter((r) => matches(r, params));
    if (table === 'github_repos' && /installation:github_installations/.test(url.searchParams.get('select') ?? '')) {
      rows = rows.map((r) => ({ ...r, installation: db.installs.get(r.installation_id) ?? null }));
    }
    return json(200, rows.map((r) => ({ ...r })));
  }
  if (method === 'POST') {
    for (const row of Array.isArray(body) ? body : [body]) {
      const held = store.get(row[key]);
      if (held && /ignore-duplicates/.test(prefer)) continue;
      const defaults = table === 'github_installations'
        ? { owner: null, linked_at: null, suspended_at: null }
        : { enabled: true, lockfile_paths: [], last_commit: null, last_scan_at: null, last_error: null };
      store.set(row[key], { ...defaults, ...(held ?? {}), ...row });
    }
    return json(201);
  }
  if (method === 'PATCH') {
    const hit = [...store.values()].filter((r) => matches(r, params));
    for (const r of hit) Object.assign(r, body);
    return /return=representation/.test(prefer) ? json(200, hit) : json(204);
  }
  if (method === 'DELETE') {
    for (const r of [...store.values()].filter((r) => matches(r, params))) {
      store.delete(r[key]);
      if (table === 'github_installations') for (const [id, repo] of db.repos) if (repo.installation_id === r.installation_id) db.repos.delete(id);
    }
    return json(204);
  }
  throw new Error(`fake postgrest: ${method}`);
}

const repo = (id, name, extra = {}) => ({ id, full_name: name, private: true, default_branch: 'main', ...extra });

function github(url, init) {
  const auth = String(init.headers?.Authorization ?? '').replace(/^Bearer\s+/, '');
  const path = url.pathname;
  gh.calls.push(`${init.method ?? 'GET'} ${path}`);
  if (url.origin === 'https://github.test' && path === '/login/oauth/access_token') {
    const { code } = JSON.parse(init.body);
    return gh.codes.has(code) ? json(200, { access_token: gh.codes.get(code) }) : json(200, { error: 'bad_verification_code' });
  }
  let m;
  if ((m = /^\/app\/installations\/(\d+)\/access_tokens$/.exec(path))) {
    // The app's JWT must verify against the public key.
    const [h, p, s] = auth.split('.');
    const ok = createVerify('RSA-SHA256').update(`${h}.${p}`).verify(createPublicKey(privateKey), Buffer.from(s, 'base64url'));
    if (!ok) return json(401, { message: 'bad jwt' });
    return json(201, { token: `inst-token-${m[1]}`, expires_at: new Date(Date.now() + 3600_000).toISOString() });
  }
  if (path === '/user/installations') {
    const ids = gh.userInstalls.get(auth) ?? [];
    return json(200, { installations: ids.map((id) => ({ id, app_id: 4242, account: { login: id === 101 ? 'acme' : `acct${id}`, type: 'Organization' }, repository_selection: 'selected' })) });
  }
  if (path === '/installation/repositories') {
    const id = Number(auth.replace('inst-token-', ''));
    return json(200, { repositories: gh.installRepos.get(id) ?? [] });
  }
  // Repositories themselves are not served: a scan the worker starts during
  // the route test ends as "not found", which is the failure path.
  return json(404, { message: 'Not Found' });
}

const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init = {}) => {
  const url = new URL(typeof input === 'string' ? input : input.url);
  if (url.hostname === '127.0.0.1') return realFetch(input, init);
  if (url.origin === 'https://sb.test') {
    if (url.pathname === '/auth/v1/user') {
      const token = String(init.headers?.Authorization ?? '').replace(/^Bearer\s+/, '');
      return USERS[token] ? json(200, { id: USERS[token], email: 'x@example.test', app_metadata: {} }) : json(401, { msg: 'bad' });
    }
    return postgrest(url, init);
  }
  if (url.hostname.endsWith('github.test')) return github(url, init);
  throw new Error(`unexpected fetch: ${url.origin}${url.pathname}`);
};

const { verifySignature, planEvent, autoEnable } = await import('../src/lib/github/webhook.js');
const { appJwt, readPrivateKey, githubAppConfigured } = await import('../src/lib/github/appAuth.js');
const { findLockfiles, projectLabel, scanRepository, RetryableScanError, touchesLockfile } = await import('../src/lib/github/repoScan.js');
const store = await import('../src/lib/github/store.js');
const { finishLink, startLink, readCookie, linkCookie } = await import('../src/lib/github/link.js');
const { applyPlan, importRepos, linkInstallation, setRepoScanning, rescanRepo, RESCAN_AFTER_MS } = await import('../src/lib/github/sync.js');
const { runJob, outcomeNote } = await import('../src/lib/github/worker.js');
const { githubResultNote, newProjectPage } = await import('../src/pages/onboard.js');
const { githubPage } = await import('../src/pages/github.js');
const { findingsIndex } = await import('../src/lib/scanHistory.js');

let pass = 0;
let fail = 0;
const check = async (name, fn) => {
  try {
    await fn();
    pass++;
    console.log(`PASS  ${name}`);
  } catch (error) {
    fail++;
    console.log(`FAIL  ${name}  ${error.message}`);
  }
};
const sign = (body, secret = 'hook-secret') => `sha256=${createHmac('sha256', secret).update(body).digest('hex')}`;

/* ---------- signatures and the JWT ---------- */

await check('a correct signature verifies; a changed body, a wrong secret or no header does not', () => {
  const body = Buffer.from('{"a":1}');
  assert.equal(verifySignature(body, sign(body), 'hook-secret'), true);
  assert.equal(verifySignature(Buffer.from('{"a":2}'), sign(body), 'hook-secret'), false);
  assert.equal(verifySignature(body, sign(body, 'other'), 'hook-secret'), false);
  assert.equal(verifySignature(body, undefined, 'hook-secret'), false);
  assert.equal(verifySignature(body, 'sha1=abc', 'hook-secret'), false);
  assert.equal(verifySignature(body, sign(body), ''), false, 'no secret configured never verifies');
});

await check('the private key reads as PEM, with literal \\n, or base64', () => {
  assert.ok(readPrivateKey(PEM));
  assert.ok(readPrivateKey(PEM.replace(/\n/g, '\\n')));
  assert.ok(readPrivateKey(Buffer.from(PEM).toString('base64')));
  assert.equal(readPrivateKey('not a key'), null);
  assert.equal(githubAppConfigured(), true);
});

await check('the app JWT is RS256, issued a minute back, nine minutes long, and verifies', () => {
  const now = Date.parse('2026-12-21T10:00:00Z');
  const [h, p, s] = appJwt({ now }).split('.');
  assert.deepEqual(JSON.parse(Buffer.from(h, 'base64url')), { alg: 'RS256', typ: 'JWT' });
  const claims = JSON.parse(Buffer.from(p, 'base64url'));
  assert.equal(claims.iss, '4242');
  assert.equal(claims.iat, now / 1000 - 60);
  assert.equal(claims.exp - claims.iat, 540);
  assert.ok(createVerify('RSA-SHA256').update(`${h}.${p}`).verify(createPublicKey(privateKey), Buffer.from(s, 'base64url')));
});

/* ---------- what a delivery means ---------- */

const inst = (over = {}) => ({ id: 101, account: { login: 'acme', type: 'Organization' }, repository_selection: 'selected', ...over });

await check('installation.created records the install and its repositories', () => {
  const steps = planEvent('installation', { action: 'created', installation: inst(), repositories: [repo(1, 'acme/a'), { id: 'x' }] });
  assert.equal(steps[0].do, 'upsert_install');
  assert.equal(steps[0].install.login, 'acme');
  assert.deepEqual(steps[1], { do: 'add_repos', installationId: 101, repos: [{ id: 1, full_name: 'acme/a', private: true, default_branch: 'main' }] });
});
await check('deleted, suspend and unsuspend each become one step', () => {
  assert.deepEqual(planEvent('installation', { action: 'deleted', installation: inst() }), [{ do: 'delete_install', installationId: 101 }]);
  assert.equal(planEvent('installation', { action: 'suspend', installation: inst({ suspended_at: '2026-12-21T00:00:00Z' }) })[0].at, '2026-12-21T00:00:00Z');
  assert.deepEqual(planEvent('installation', { action: 'unsuspend', installation: inst() }), [{ do: 'suspend', installationId: 101, at: null }]);
});
await check('installation_repositories adds and removes', () => {
  const steps = planEvent('installation_repositories', {
    action: 'added',
    installation: inst(),
    repositories_added: [repo(2, 'acme/b')],
    repositories_removed: [{ id: 3 }],
  });
  assert.deepEqual(steps.map((s) => s.do), ['upsert_install', 'add_repos', 'remove_repos']);
  assert.deepEqual(steps[2].repoIds, [3]);
});
await check('events we do not act on, and deliveries with no installation, plan nothing', () => {
  assert.deepEqual(planEvent('push', { installation: inst() }), []);
  assert.deepEqual(planEvent('installation', { action: 'created' }), []);
  assert.deepEqual(planEvent('installation', { action: 'renamed', installation: inst() }), []);
});
await check('autoEnable takes every repository when all fit, and none when they do not', () => {
  const repos = [repo(3, 'acme/c'), repo(1, 'acme/a'), repo(2, 'acme/b')];
  assert.deepEqual([...autoEnable(repos, { limit: 3 })].sort(), [1, 2, 3]);
  assert.equal(autoEnable(repos, { limit: 2 }).size, 0, 'the person chooses, not the alphabet');
  assert.equal(autoEnable(repos, { enabledCount: 1, limit: 3 }).size, 0);
  assert.equal(autoEnable(repos, { limit: Infinity }).size, 3);
  assert.equal(autoEnable([], { limit: 0 }).size, 0);
});

/* ---------- which lockfiles count ---------- */

const blob = (path, size = 100) => ({ path, type: 'blob', size, sha: `sha-${path}` });

await check('lockfiles are found; installed copies, vendored code, fixtures and hidden dirs are not', () => {
  const { files } = findLockfiles([
    blob('package-lock.json'),
    blob('README.md'),
    blob('node_modules/x/package-lock.json'),
    blob('vendor/y/composer.lock'),
    blob('test/fixtures/yarn.lock'),
    blob('.github/thing/package.json'),
    blob('services/api/poetry.lock'),
    { path: 'go.mod', type: 'tree' },
  ]);
  assert.deepEqual(files.map((f) => f.path), ['package-lock.json', 'services/api/poetry.lock']);
});
await check('a package.json beside or below an npm lockfile is dropped; one on its own is kept', () => {
  const { files } = findLockfiles([
    blob('package.json'),
    blob('package-lock.json'),
    blob('packages/web/package.json'),
    blob('tools/package.json'),
    blob('tools/x/package.json'),
  ].concat([blob('other/package.json')]));
  assert.deepEqual(files.map((f) => f.path), ['package-lock.json']);
  const alone = findLockfiles([blob('package.json')]).files;
  assert.deepEqual(alone.map((f) => f.path), ['package.json']);
});
await check('too large or too many is reported as skipped, nearest the root kept first', () => {
  const { files, skipped } = findLockfiles([blob('a/b/c/Cargo.lock'), blob('Cargo.lock'), blob('a/Cargo.lock'), blob('big/go.mod', 10_000_000)], { max: 2, maxBytes: 1_000_000 });
  assert.deepEqual(files.map((f) => f.path), ['Cargo.lock', 'a/Cargo.lock']);
  assert.deepEqual(skipped.map((s) => s.path).sort(), ['a/b/c/Cargo.lock', 'big/go.mod']);
});
await check('project labels match the Action\'s and stay within 120 characters', () => {
  assert.equal(projectLabel('acme/web', 'package-lock.json'), 'acme/web/package-lock.json');
  const long = projectLabel('acme/web', `${'deep/'.repeat(40)}yarn.lock`);
  assert.equal(long.length, 120);
  assert.ok(long.endsWith('/yarn.lock'));
});

/* ---------- the queue ---------- */

await check('one job per repository; claimed with a lease; gone when complete', async () => {
  store.resetMemory();
  const t = Date.now();
  await store.enqueueScan({ repoId: 1, installationId: 101 }, { now: t });
  await store.enqueueScan({ repoId: 1, installationId: 101 }, { now: t });
  assert.equal(await store.pendingJobs(), 1);
  const job = await store.claimJob({ now: t });
  assert.equal(job.attempts, 1);
  assert.equal(await store.claimJob({ now: t + 1000 }), null, 'a leased job is not claimed twice');
  await store.completeJob(job, { now: t });
  assert.equal(await store.pendingJobs(), 0);
});
await check('asking while a job runs runs it once more afterwards', async () => {
  store.resetMemory();
  const t = Date.now();
  await store.enqueueScan({ repoId: 2, installationId: 101 }, { now: t });
  const job = await store.claimJob({ now: t });
  await store.enqueueScan({ repoId: 2, installationId: 101 }, { now: t + 10 });
  await store.completeJob(job, { now: t + 20 });
  const again = await store.claimJob({ now: t + 30 });
  assert.ok(again, 'it was put back');
  assert.equal(again.attempts, 1);
  await store.completeJob(again, { now: t + 40 });
  assert.equal(await store.pendingJobs(), 0);
});
await check('failures back off, then drop after three tries; a hopeless one drops at once', async () => {
  store.resetMemory();
  let t = Date.now();
  await store.enqueueScan({ repoId: 3, installationId: 101 }, { now: t });
  for (let i = 1; i <= 3; i++) {
    const job = await store.claimJob({ now: t });
    assert.ok(job, `try ${i} is claimable`);
    const outcome = await store.failJob(job, { now: t });
    assert.equal(outcome, i < 3 ? 'retry' : 'dropped');
    assert.equal(await store.claimJob({ now: t + 1000 }), null, 'not due straight away');
    t += 60 * 60_000;
  }
  assert.equal(await store.pendingJobs(), 0);
  await store.enqueueScan({ repoId: 4, installationId: 101 });
  assert.equal(await store.failJob(await store.claimJob(), { retry: false }), 'dropped');
});
await check('uninstalling drops that install\'s jobs only', async () => {
  store.resetMemory();
  await store.enqueueScan({ repoId: 5, installationId: 101 });
  await store.enqueueScan({ repoId: 6, installationId: 202 });
  await store.dropJobsFor(101);
  assert.equal(await store.pendingJobs(), 1);
});
await check('link states are single-use and last ten minutes; deliveries are remembered', async () => {
  const t = Date.now();
  await store.putLinkState('k1', { owner: OWNER }, { now: t });
  assert.equal((await store.takeLinkState('k1', { now: t + 1000 })).owner, OWNER);
  assert.equal(await store.takeLinkState('k1', { now: t + 2000 }), null);
  await store.putLinkState('k2', { owner: OWNER }, { now: t });
  assert.equal(await store.takeLinkState('k2', { now: t + 11 * 60_000 }), null);
  assert.equal(await store.deliverySeen('d1'), false);
  await store.markDelivery('d1');
  assert.equal(await store.deliverySeen('d1'), true);
});

/* ---------- linking ---------- */

const start = async (owner = OWNER, installationId = null) => {
  const { url, nonce } = await startLink({ owner, installationId });
  return { state: new URL(url).searchParams.get('state'), nonce, url };
};

await check('start sends to the install page, or to authorise when the install exists', async () => {
  const fresh = await start();
  assert.ok(fresh.url.startsWith('https://github.test/apps/cvefeed-test/installations/new?state='));
  const known = await start(OWNER, 101);
  assert.ok(known.url.startsWith('https://github.test/login/oauth/authorize?client_id=Iv1.client&state='));
  const cookie = linkCookie(fresh.nonce);
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /SameSite=Lax/);
  assert.match(cookie, /Path=\/github/);
  assert.match(cookie, /Secure/);
  assert.equal(readCookie(`a=1; cvefeed_gh=${fresh.nonce}; b=2`, 'cvefeed_gh'), fresh.nonce);
});

const neverLink = async () => assert.fail('must not link');
const neverCall = async () => assert.fail('must not call GitHub');

await check('a request for approval, or an install with no flow behind it, links nothing', async () => {
  assert.deepEqual(await finishLink({ setupAction: 'request', state: 'x' }, { link: neverLink }), { status: 'requested' });
  assert.deepEqual(await finishLink({ installationId: '101', setupAction: 'install' }, { link: neverLink }), { status: 'finish', installationId: 101 });
});
await check('an unknown or reused state is refused', async () => {
  assert.equal((await finishLink({ state: 'made-up', code: 'c', installationId: '101', cookieNonce: 'n' }, { exchange: neverCall, link: neverLink })).status, 'expired');
  const { state, nonce } = await start();
  await finishLink({ state, code: 'c', installationId: '101', cookieNonce: 'wrong' }, { exchange: neverCall, link: neverLink });
  assert.equal((await finishLink({ state, code: 'c', installationId: '101', cookieNonce: nonce }, { exchange: neverCall, link: neverLink })).status, 'expired');
});
await check('a link finished in another browser (no or wrong cookie) is refused', async () => {
  const { state } = await start();
  assert.equal((await finishLink({ state, code: 'c', installationId: '101', cookieNonce: null }, { exchange: neverCall, link: neverLink })).status, 'mismatch');
});
await check('a cancelled authorisation links nothing', async () => {
  const { state, nonce } = await start();
  assert.equal((await finishLink({ state, installationId: '101', cookieNonce: nonce }, { exchange: neverCall, link: neverLink })).status, 'denied');
});
await check('a forged installation_id the GitHub user cannot see is refused', async () => {
  const { state, nonce } = await start();
  const out = await finishLink(
    { state, code: 'c', installationId: '999', cookieNonce: nonce },
    { exchange: async () => 'tok', list: async () => [{ id: 101, app_id: 4242 }], link: neverLink },
  );
  assert.equal(out.status, 'not_yours');
});
await check('an install of a different app with the same id is refused', async () => {
  const { state, nonce } = await start();
  const out = await finishLink(
    { state, code: 'c', installationId: '101', cookieNonce: nonce },
    { exchange: async () => 'tok', list: async () => [{ id: 101, app_id: 1 }], link: neverLink },
  );
  assert.equal(out.status, 'not_yours');
});
await check('the owner comes from the state, never from the redirect', async () => {
  const { state, nonce } = await start(OTHER, 101);
  let linkedFor = null;
  const out = await finishLink(
    { state, code: 'c', cookieNonce: nonce },
    { exchange: async () => 'tok', list: async () => [{ id: 101, app_id: 4242 }], link: async ({ owner }) => { linkedFor = owner; return { status: 'linked' }; } },
  );
  assert.equal(out.status, 'linked');
  assert.equal(linkedFor, OTHER);
});

/* ---------- carrying it out: installs, plans and the Free limit ---------- */

const ghDeps = {
  token: async (id) => `inst-token-${id}`,
  gh: async (path, { token }) => (await github(new URL(`https://api.github.test${path}`), { headers: { Authorization: `Bearer ${token}` } })).json(),
};

await check('an install nobody has linked records its repositories, switched off, and scans nothing', async () => {
  store.resetMemory();
  const repos = ['e', 'd', 'c', 'b', 'a'].map((n, i) => repo(i + 1, `acme/${n}`));
  gh.installRepos.set(101, repos);
  const { queued } = await applyPlan(planEvent('installation', { action: 'created', installation: inst(), repositories: repos }));
  assert.equal(queued, 0);
  assert.equal(db.installs.get(101).owner, null);
  assert.equal([...db.repos.values()].filter((r) => r.enabled).length, 0);
});
await check('linking more repositories than the plan scans switches none on and asks the owner to choose', async () => {
  db.writes.length = 0;
  const out = await linkInstallation({ owner: OWNER, installation: inst() }, ghDeps);
  assert.equal(out.status, 'linked');
  assert.equal(out.repos, 5);
  assert.equal(out.enabled, 0);
  assert.equal(out.queued, 0);
  assert.equal(out.choose, true);
  assert.equal([...db.repos.values()].filter((r) => r.enabled).length, 0);
  assert.equal(await store.pendingJobs(), 0);
  assert.ok(db.writes.length <= 3, `five known repositories refreshed in ${db.writes.length} writes, not one each`);
});
await check('the owner switches repositories on up to the limit; each is queued once, and off frees room', async () => {
  for (const id of [1, 2, 3]) {
    const done = await setRepoScanning(OWNER, id, true);
    assert.deepEqual(done, { ok: true, queued: true });
  }
  const over = await setRepoScanning(OWNER, 4, true);
  assert.equal(over.ok, false);
  assert.equal(over.status, 402);
  assert.equal(over.code, 'repo_limit');
  assert.equal(db.repos.get(4).enabled, false);
  assert.equal(await store.pendingJobs(), 3);
  assert.deepEqual(await setRepoScanning(OWNER, 1, true), { ok: true }, 'already on: nothing queued again');
  assert.deepEqual(await setRepoScanning(OWNER, 3, false), { ok: true });
  assert.equal((await setRepoScanning(OWNER, 4, true)).ok, true, 'room again after one went off');
  assert.equal((await setRepoScanning(OTHER, 2, false)).status, 404, "someone else's repository is not found");
  assert.equal((await setRepoScanning(OWNER, 999, true)).status, 404);
});
await check('a rescan needs the repository on, and waits a couple of minutes after the last scan', async () => {
  store.resetMemory();
  assert.equal((await rescanRepo(OWNER, 5)).code, 'repo_off');
  db.repos.get(2).last_scan_at = new Date().toISOString();
  assert.equal((await rescanRepo(OWNER, 2)).code, 'too_soon');
  assert.deepEqual(await rescanRepo(OWNER, 2, { now: Date.now() + RESCAN_AFTER_MS + 1000 }), { ok: true, queued: true });
  assert.equal((await rescanRepo(OTHER, 2)).status, 404);
  assert.equal(await store.pendingJobs(), 1);
});
await check('re-linking keeps the owner\'s choices', async () => {
  const before = [...db.repos.values()].filter((r) => r.enabled).map((r) => r.repo_id).sort();
  const out = await linkInstallation({ owner: OWNER, installation: inst() }, ghDeps);
  assert.equal(out.status, 'linked');
  assert.deepEqual([...db.repos.values()].filter((r) => r.enabled).map((r) => r.repo_id).sort(), before);
  assert.ok(!out.choose);
});
await check('another account cannot take a linked install', async () => {
  const out = await linkInstallation({ owner: OTHER, installation: inst() }, ghDeps);
  assert.equal(out.status, 'claimed');
  assert.equal(db.installs.get(101).owner, OWNER);
});
await check('repositories added past the limit arrive switched off', async () => {
  store.resetMemory();
  assert.equal([...db.repos.values()].filter((r) => r.enabled).length, 3, 'the plan is full');
  const { queued } = await applyPlan(planEvent('installation_repositories', { action: 'added', installation: inst(), repositories_added: [repo(9, 'acme/0-first')] }));
  assert.equal(queued, 0);
  assert.equal(db.repos.get(9).enabled, false);
});
await check('removed repositories go; an uninstall takes the install, its repos and its jobs', async () => {
  await applyPlan(planEvent('installation_repositories', { action: 'removed', installation: inst(), repositories_removed: [{ id: 9 }] }));
  assert.equal(db.repos.has(9), false);
  await store.enqueueScan({ repoId: 1, installationId: 101 });
  await applyPlan(planEvent('installation', { action: 'deleted', installation: inst() }));
  assert.equal(db.installs.has(101), false);
  assert.equal([...db.repos.values()].filter((r) => r.installation_id === 101).length, 0);
  assert.equal(await store.pendingJobs(), 0);
});
await check('Enterprise scans every repository', async () => {
  store.resetMemory();
  gh.installRepos.set(303, [repo(31, 'big/a'), repo(32, 'big/b'), repo(33, 'big/c'), repo(34, 'big/d')]);
  const out = await linkInstallation({ owner: BIG, installation: inst({ id: 303 }) }, ghDeps);
  assert.equal(out.enabled, 4);
  assert.equal(out.limit, Infinity);
});
await check('on Free, an install whose repositories all fit is scanned straight away, no choice asked', async () => {
  store.resetMemory();
  gh.installRepos.set(404, [repo(41, 'solo/a'), repo(42, 'solo/b')]);
  const out = await linkInstallation({ owner: OTHER, installation: inst({ id: 404 }) }, ghDeps);
  assert.equal(out.enabled, 2);
  assert.equal(out.queued, 2);
  assert.ok(!out.choose);
});
await check('a scan that filed nothing is never shown as scanned', () => {
  assert.equal(outcomeNote({ lockfiles: ['package-lock.json'], scans: ['id-1'], skipped: [] }), null);
  assert.equal(outcomeNote({ empty: true, lockfiles: [], scans: [] }), 'The repository is empty.');
  assert.match(outcomeNote({ lockfiles: [], scans: [] }), /No lockfile found/);
  assert.match(
    outcomeNote({ lockfiles: ['web/package.json'], scans: [], skipped: [{ path: 'web/package.json', reason: 'no packages with versions' }] }),
    /^The lockfile could be checked|^The lockfile could not/,
  );
});

/* ---------- scanning a repository ---------- */

const LOCK = JSON.stringify({
  name: 'web', lockfileVersion: 3,
  packages: { '': { dependencies: { lodash: '4.17.15' } }, 'node_modules/lodash': { version: '4.17.15' } },
});
function fakeRepoGh({ tree, blobs = {}, truncated = false, status = {} } = {}) {
  const seen = [];
  const fn = async (path, opts = {}) => {
    seen.push(path);
    for (const [prefix, code] of Object.entries(status)) {
      if (path.startsWith(prefix)) { const e = new Error(`GitHub returned ${code}.`); e.status = code; throw e; }
    }
    if (path.startsWith('/repositories/')) return { full_name: 'acme/web', default_branch: 'main' };
    if (path.includes('/commits/')) return 'abc1234def5678abc1234def5678abc1234def56\n';
    if (path.includes('/git/trees/')) return path.includes('recursive') ? { tree, truncated } : { tree: tree.filter((e) => !e.path.includes('/')), truncated: false };
    if (path.includes('/git/blobs/')) return blobs[path.slice(path.indexOf('/git/blobs/') + 11)] ?? '';
    throw new Error(`unexpected ${path}`);
  };
  fn.seen = seen;
  return fn;
}
const okSweep = async ({ packages }) => ({ checked: packages.length, packages: [], vulnerablePackages: 0, advisories: 0, withKnownExploit: 0, cleanPackages: packages.length, ecosystems: ['npm'] });

await check('each lockfile is checked and filed as owner/repo/path, with the commit', async () => {
  const records = [];
  const gh1 = fakeRepoGh({ tree: [blob('package-lock.json'), blob('svc/requirements.txt'), blob('README.md')], blobs: { 'sha-package-lock.json': LOCK, 'sha-svc/requirements.txt': 'requests==2.0.0\n' } });
  const out = await scanRepository({ repoId: 7, installationId: 101, owner: OWNER }, {
    gh: gh1, token: async () => 't', sweep: okSweep,
    record: async (owner, r) => { records.push({ owner, ...r }); return `scan-${records.length}`; },
  });
  assert.deepEqual(out.lockfiles, ['package-lock.json', 'svc/requirements.txt']);
  assert.deepEqual(out.scans, ['scan-1', 'scan-2']);
  assert.equal(records[0].owner, OWNER);
  assert.equal(records[0].label, 'acme/web/package-lock.json');
  assert.deepEqual(records[0].ci, { provider: 'github', repo: 'acme/web', ref: 'main', commit: 'abc1234def5678abc1234def5678abc1234def56', runUrl: 'https://github.test/acme/web/blob/abc1234def5678abc1234def5678abc1234def56/package-lock.json' });
  assert.ok(records[0].coordinates.some((c) => c.name === 'lodash'));
});
await check('an unreadable lockfile is skipped with its reason, not filed as clean', async () => {
  const out = await scanRepository({ repoId: 7, installationId: 101, owner: OWNER }, {
    gh: fakeRepoGh({ tree: [blob('package-lock.json')], blobs: { 'sha-package-lock.json': '{not json' } }),
    token: async () => 't', sweep: okSweep, record: async () => assert.fail('nothing to file'),
  });
  assert.equal(out.scans.length, 0);
  assert.equal(out.skipped[0].path, 'package-lock.json');
});
await check('an empty repository is reported as empty', async () => {
  const out = await scanRepository({ repoId: 7, installationId: 101, owner: OWNER }, { gh: fakeRepoGh({ tree: [], status: { '/repos/acme/web/commits/': 409 } }), token: async () => 't' });
  assert.equal(out.empty, true);
});
await check('a tree GitHub cut short falls back to the root', async () => {
  const gh2 = fakeRepoGh({ tree: [blob('Cargo.lock'), blob('deep/Cargo.lock')], truncated: true, blobs: { 'sha-Cargo.lock': '[[package]]\nname = "serde"\nversion = "1.0.0"\n' } });
  const out = await scanRepository({ repoId: 7, installationId: 101, owner: OWNER }, { gh: gh2, token: async () => 't', sweep: okSweep, record: async () => 'id' });
  assert.deepEqual(out.lockfiles, ['Cargo.lock']);
  assert.ok(gh2.seen.some((p) => p.endsWith('/git/trees/abc1234def5678abc1234def5678abc1234def56')));
});
await check('GitHub 5xx or an unreachable advisory source is retryable; 404 is not', async () => {
  await assert.rejects(
    scanRepository({ repoId: 7, installationId: 101, owner: OWNER }, { gh: fakeRepoGh({ tree: [], status: { '/repositories/': 502 } }), token: async () => 't' }),
    RetryableScanError,
  );
  await assert.rejects(
    scanRepository({ repoId: 7, installationId: 101, owner: OWNER }, {
      gh: fakeRepoGh({ tree: [blob('package-lock.json')], blobs: { 'sha-package-lock.json': LOCK } }),
      token: async () => 't', sweep: async () => ({ error: 'OSV down' }), record: async () => 'id',
    }),
    RetryableScanError,
  );
  await assert.rejects(
    scanRepository({ repoId: 7, installationId: 101, owner: OWNER }, { gh: fakeRepoGh({ tree: [], status: { '/repositories/': 404 } }), token: async () => 't' }),
    (e) => !(e instanceof RetryableScanError) && e.status === 404,
  );
});

/* ---------- the worker ---------- */

const repoRow = (over = {}) => ({ repo_id: 7, installation_id: 101, enabled: true, installation: { owner: OWNER, suspended_at: null }, ...over });

await check('a job for a repository switched off, unlinked or suspended is skipped', async () => {
  for (const row of [null, repoRow({ enabled: false }), repoRow({ installation: { owner: null } }), repoRow({ installation: { owner: OWNER, suspended_at: 'x' } })]) {
    store.resetMemory();
    await store.enqueueScan({ repoId: 7, installationId: 101 });
    const out = await runJob(await store.claimJob(), { load: async () => row, scan: neverCall, update: neverCall });
    assert.equal(out, 'skipped');
    assert.equal(await store.pendingJobs(), 0);
  }
});
await check('a scanned repository records its lockfiles and commit', async () => {
  store.resetMemory();
  await store.enqueueScan({ repoId: 7, installationId: 101 });
  let patch = null;
  const out = await runJob(await store.claimJob(), {
    load: async () => repoRow(),
    scan: async () => ({ fullName: 'acme/web', branch: 'main', commit: 'abc1234', lockfiles: ['package-lock.json'], scans: ['s'], skipped: [] }),
    update: async (_id, p) => { patch = p; },
  });
  assert.equal(out, 'scanned');
  assert.deepEqual(patch.lockfile_paths, ['package-lock.json']);
  assert.equal(patch.last_error, null);
});
await check('a repository with no lockfile says so', async () => {
  store.resetMemory();
  await store.enqueueScan({ repoId: 7, installationId: 101 });
  let patch = null;
  await runJob(await store.claimJob(), {
    load: async () => repoRow(),
    scan: async () => ({ fullName: 'acme/web', branch: 'main', commit: 'abc1234', lockfiles: [], scans: [], skipped: [] }),
    update: async (_id, p) => { patch = p; },
  });
  assert.match(patch.last_error, /No lockfile/);
});
await check('a retryable failure waits; a hopeless one records why', async () => {
  store.resetMemory();
  await store.enqueueScan({ repoId: 7, installationId: 101 });
  assert.equal(await runJob(await store.claimJob(), { load: async () => repoRow(), scan: async () => { throw new RetryableScanError('busy'); }, update: neverCall }), 'retry');
  store.resetMemory();
  await store.enqueueScan({ repoId: 7, installationId: 101 });
  let patch = null;
  const gone = Object.assign(new Error('GitHub returned 404: Not Found'), { status: 404 });
  assert.equal(await runJob(await store.claimJob(), { load: async () => repoRow(), scan: async () => { throw gone; }, update: async (_id, p) => { patch = p; } }), 'dropped');
  assert.match(patch.last_error, /404/);
});

/* ---------- the page ---------- */

await check('the callback note says only fixed text and numbers', () => {
  const note = githubResultNote({ github: 'linked', repos: '5', enabled: '3', limit: '3' });
  assert.match(note.text, /3 repositories are being scanned/);
  const choose = githubResultNote({ github: 'linked', repos: '37', enabled: '0', limit: '1', choose: '1' });
  assert.match(choose.text, /37 repositories\. Your plan scans one, so choose it below/);
  assert.equal(choose.tone, 'info');
  const hostile = githubResultNote({ github: 'linked', repos: '<script>', enabled: '1' });
  assert.ok(!hostile.text.includes('<script>'));
  assert.equal(githubResultNote({ github: 'whatever' }), null);
  assert.equal(githubResultNote({ github: 'finish', installation: '12"x' }).installation, null);
});
await check('/scans/new leads with the app when it is configured, and is unchanged when not', () => {
  const on = newProjectPage({ origin: 'https://cvefeed.test', assetVersion: 'v', supabaseUrl: 'https://sb.test', githubApp: true, githubResult: { github: 'claimed' } });
  assert.match(on, /id="tab-app"[^>]*aria-selected="true"/);
  assert.match(on, /id="ob-github"[^>]*hidden/);
  assert.match(on, /already linked to another cvefeed account/);
  const off = newProjectPage({ origin: 'https://cvefeed.test', assetVersion: 'v', supabaseUrl: 'https://sb.test' });
  assert.ok(!off.includes('tab-app'));
  assert.match(off, /id="tab-github"[^>]*aria-selected="true"/);
});

/* ---------- pushes, imports and scan progress ---------- */

const pushOf = (over = {}) => ({
  installation: { id: 303 },
  repository: { id: 31, full_name: 'imp/r31', private: true, default_branch: 'main' },
  ref: 'refs/heads/main',
  after: 'c0ffee0000000000000000000000000000000000',
  commits: [{ added: [], modified: ['web/package-lock.json'], removed: [] }],
  ...over,
});

await check('a push to the default branch plans a rescan; other branches, tags and deletions do not', () => {
  const [step] = planEvent('push', pushOf());
  assert.deepEqual(
    { do: step.do, installationId: step.installationId, repoId: step.repoId, complete: step.complete, paths: step.paths },
    { do: 'push', installationId: 303, repoId: 31, complete: true, paths: ['web/package-lock.json'] },
  );
  assert.deepEqual(planEvent('push', pushOf({ ref: 'refs/heads/feature' })), []);
  assert.deepEqual(planEvent('push', pushOf({ ref: 'refs/tags/v1' })), []);
  assert.deepEqual(planEvent('push', pushOf({ deleted: true })), []);
  const many = planEvent('push', pushOf({ commits: Array.from({ length: 20 }, () => ({ modified: ['a.js'] })) }))[0];
  assert.equal(many.complete, false, 'GitHub lists at most 20 commits: past that the paths are partial');
});

await check('only a change to a lockfile or manifest needs a rescan', () => {
  assert.equal(touchesLockfile(['src/app.js', 'README.md']), false);
  assert.equal(touchesLockfile(['services/api/poetry.lock']), true);
  assert.equal(touchesLockfile(['package.json']), true);
  assert.equal(touchesLockfile([]), false);
});

await check('import is all or nothing against the plan, and queues each new repository once', async () => {
  store.resetMemory();
  db.installs.set(303, { installation_id: 303, owner: IMP, account_login: 'imp', account_type: 'User', repo_selection: 'all', suspended_at: null, linked_at: '2026-12-20T00:00:00Z' });
  for (const id of [31, 32, 33, 34, 35]) db.repos.set(id, { repo_id: id, installation_id: 303, full_name: `imp/r${id}`, private: true, enabled: false, default_branch: 'main', lockfile_paths: [], last_commit: null, last_scan_at: null, last_error: null });
  const over = await importRepos(IMP, [31, 32, 33, 34]);
  assert.equal(over.status, 402);
  assert.equal(over.code, 'repo_limit');
  assert.equal([31, 32, 33, 34].filter((id) => db.repos.get(id).enabled).length, 0, 'nothing half-imported');
  assert.deepEqual(await importRepos(IMP, [31, 32]), { ok: true, queued: [31, 32] });
  assert.deepEqual(await importRepos(IMP, [31, 33]), { ok: true, queued: [33] }, 'one already monitored is not queued again');
  assert.equal(await store.pendingJobs(), 3);
  assert.equal((await importRepos(IMP, [34])).status, 402, 'the plan is full');
  assert.equal((await importRepos(OWNER, [35])).status, 404, "someone else's repository");
  assert.equal((await importRepos(IMP, [])).status, 400);
});

await check('a push rescans a monitored repository only when it changed a lockfile, through its own install', async () => {
  store.resetMemory();
  assert.equal((await applyPlan(planEvent('push', pushOf({ commits: [{ modified: ['src/index.js'] }] })))).queued, 0, 'code only');
  assert.equal((await applyPlan(planEvent('push', pushOf()))).queued, 1);
  const off = pushOf({ repository: { id: 35, full_name: 'imp/r35', default_branch: 'main' } });
  assert.equal((await applyPlan(planEvent('push', off))).queued, 0, 'not monitored');
  assert.equal((await applyPlan(planEvent('push', pushOf({ installation: { id: 101 } })))).queued, 0, 'another install');
  assert.equal((await applyPlan(planEvent('push', pushOf({ commits: Array.from({ length: 25 }, () => ({ modified: ['a.js'] })) })))).queued, 1, 'a long push is rescanned to be safe');
  assert.equal(await store.pendingJobs(), 1, 'one job per repository however many pushes');
});

await check('a job reports its stage while it runs, and the page sees queued, running and retrying', async () => {
  store.resetMemory();
  await store.enqueueScan({ repoId: 31, installationId: 303, reason: 'chosen' });
  let states = await store.jobStates([31, 32]);
  assert.equal(states.get(31).state, 'queued');
  assert.ok(!states.has(32));
  const job = await store.claimJob();
  await store.setJobProgress(31, { stage: 'checking', file: 'package-lock.json', done: 1, total: 3 });
  states = await store.jobStates([31]);
  assert.equal(states.get(31).state, 'running');
  assert.equal(states.get(31).progress.stage, 'checking');
  assert.equal(states.get(31).progress.total, 3);
  await store.failJob(job);
  states = await store.jobStates([31]);
  assert.equal(states.get(31).state, 'retrying');
  assert.ok(states.get(31).retryAt);
  assert.ok(!states.get(31).progress, 'a retried job starts its progress again');
  store.resetMemory();
});

await check('the scanner reports each stage', async () => {
  const seen = [];
  const deps = {
    gh: fakeRepoGh({ tree: [blob('package-lock.json'), blob('api/package-lock.json')], blobs: { 'sha-package-lock.json': LOCK, 'sha-api/package-lock.json': LOCK } }),
    token: async () => 't',
    sweep: okSweep,
    record: async () => 'scan-id',
    progress: (p) => seen.push(p.stage),
  };
  await scanRepository({ repoId: 7, installationId: 101, owner: OWNER }, deps);
  assert.deepEqual([...new Set(seen)], ['reading', 'found', 'checking']);
});

await check('stored findings carry EPSS and whether the package is direct, and say what pulls it in', () => {
  const v = (id, extra = {}) => ({ id, severity: 'high', ...extra });
  const { findings } = findingsIndex([
    { id: 'n', result: { packages: [{ package: 'qs', ecosystem: 'npm', version: '6.0.0', direct: false, via: 'express', vulnerabilities: [v('CVE-1', { epssPercent: 42.5 })] }] } },
    { id: 'o', result: { packages: [{ package: 'qs', ecosystem: 'npm', version: '6.0.0', direct: true, vulnerabilities: [v('CVE-1', { epssPercent: 1 })] }] } },
    { id: 'p', result: { packages: [{ package: 'ms', ecosystem: 'npm', version: '1.0.0', direct: false, via: 'debug', vulnerabilities: [v('CVE-2')] }] } },
  ]);
  const qs = findings.find((f) => f.package === 'qs');
  assert.equal(qs.epss, 42.5, 'the newest scan wins');
  assert.equal(qs.direct, true, 'direct anywhere is direct');
  assert.equal(qs.via, undefined);
  const ms = findings.find((f) => f.package === 'ms');
  assert.equal(ms.direct, false);
  assert.equal(ms.via, 'debug');
  assert.equal(ms.epss, undefined);
});

await check('the GitHub page renders its frame and the callback note, from fixed text only', () => {
  const page = githubPage({ origin: 'https://cvefeed.test', assetVersion: 'v', supabaseUrl: 'https://sb.test', githubResult: { github: 'linked', repos: '37', enabled: '0', limit: '1', choose: '1' }, freeLimit: 1 });
  for (const id of ['gh2-connect', 'gh2-import', 'gh2-progress', 'gh2-monitor', 'gh2-pick-rows', 'gh2-mon-rows']) assert.ok(page.includes(`id="${id}"`), id);
  assert.match(page, /Connected, with 37 repositories/);
  assert.match(page, /\/assets\/github\.js\?v=v/);
  const evil = githubPage({ origin: 'https://cvefeed.test', assetVersion: 'v', supabaseUrl: 'https://sb.test', githubResult: { github: '<script>', repos: '<b>' } });
  assert.ok(!evil.includes('<script>alert') && !evil.includes('<b>'));
});

/* ---------- the routes, end to end ---------- */

const { createApp } = await import('../src/server.js');
const server = createApp().listen(0, '127.0.0.1');
await new Promise((resolve) => server.once('listening', resolve));
const base = `http://127.0.0.1:${server.address().port}`;
const hook = (event, payload, { signature, delivery = `d-${Math.random()}` } = {}) => {
  const body = JSON.stringify(payload);
  return realFetch(`${base}/github/webhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-GitHub-Event': event, 'X-GitHub-Delivery': delivery, 'X-Hub-Signature-256': signature ?? sign(Buffer.from(body)) },
    body,
  });
};

await check('the webhook refuses a bad signature and answers a ping', async () => {
  assert.equal((await hook('ping', { zen: 'x' }, { signature: 'sha256=' + '0'.repeat(64) })).status, 401);
  assert.equal((await hook('ping', { zen: 'x' })).status, 200);
});
await check('the webhook records an install, and a redelivery changes nothing', async () => {
  gh.installRepos.set(101, [repo(1, 'acme/a'), repo(2, 'acme/b')]);
  const payload = { action: 'created', installation: inst(), repositories: gh.installRepos.get(101) };
  const first = await hook('installation', payload, { delivery: 'same-1' });
  assert.equal(first.status, 202);
  assert.equal(db.installs.get(101).account_login, 'acme');
  assert.equal(db.repos.get(1).enabled, false, 'unlinked: nothing scanned yet');
  const again = await hook('installation', payload, { delivery: 'same-1' });
  assert.equal((await again.json()).duplicate, true);
  assert.equal((await hook('push', { installation: inst() })).status, 202);
});
await check('connect needs a session, sets the nonce cookie and returns the install URL', async () => {
  assert.equal((await realFetch(`${base}/account/api/github/connect`, { method: 'POST' })).status, 401);
  const res = await realFetch(`${base}/account/api/github/connect`, { method: 'POST', headers: { Authorization: 'Bearer token-owner', 'Content-Type': 'application/json' }, body: '{}' });
  assert.equal(res.status, 200);
  const { url } = await res.json();
  assert.ok(url.startsWith('https://github.test/apps/cvefeed-test/installations/new?state='));
  assert.match(res.headers.get('set-cookie'), /^cvefeed_gh=[\w-]+; Path=\/github; HttpOnly; SameSite=Lax; Secure; Max-Age=600$/);
});
await check('the full flow: install, come back with the cookie, and the install is linked and scanning', async () => {
  store.resetMemory();
  const res = await realFetch(`${base}/account/api/github/connect`, { method: 'POST', headers: { Authorization: 'Bearer token-owner', 'Content-Type': 'application/json' }, body: '{}' });
  const state = new URL((await res.json()).url).searchParams.get('state');
  const cookie = res.headers.get('set-cookie').split(';')[0];

  // Without the cookie: refused, and the state is spent.
  const noCookie = await realFetch(`${base}/github/callback?code=code-owner&installation_id=101&setup_action=install&state=${state}`, { redirect: 'manual' });
  assert.equal(noCookie.status, 303);
  assert.match(noCookie.headers.get('location'), /github=mismatch/);

  const res2 = await realFetch(`${base}/account/api/github/connect`, { method: 'POST', headers: { Authorization: 'Bearer token-owner', 'Content-Type': 'application/json' }, body: '{}' });
  const state2 = new URL((await res2.json()).url).searchParams.get('state');
  const cookie2 = res2.headers.get('set-cookie').split(';')[0];
  const back = await realFetch(`${base}/github/callback?code=code-owner&installation_id=101&setup_action=install&state=${state2}`, { redirect: 'manual', headers: { Cookie: cookie2 } });
  assert.equal(back.status, 303);
  const where = new URL(back.headers.get('location'), base);
  assert.equal(where.pathname, '/scans/github');
  assert.equal(where.searchParams.get('github'), 'linked');
  assert.equal(where.searchParams.get('enabled'), '2');
  assert.match(back.headers.get('set-cookie'), /Max-Age=0/);
  assert.equal(db.installs.get(101).owner, OWNER);
  assert.ok(cookie, 'first cookie was set');
});
await check('the account API lists the linked install and its repositories, to its owner only', async () => {
  db.scans.push(
    { id: 's2', owner: OWNER, source: 'app', label: 'acme/a/web/package-lock.json', created_at: '2026-12-20T10:00:00Z', vulnerable: 2, advisories: 3, with_exploit: 1 },
    { id: 's1', owner: OWNER, source: 'app', label: 'acme/a/web/package-lock.json', created_at: '2026-12-20T09:00:00Z', vulnerable: 5, advisories: 5, with_exploit: 0 },
    { id: 's3', owner: OWNER, source: 'app', label: 'acme/ab/package-lock.json', created_at: '2026-12-20T09:30:00Z', vulnerable: 0, advisories: 0, with_exploit: 0 },
    { id: 's9', owner: OTHER, source: 'app', label: 'acme/a/x.lock', created_at: '2026-12-20T09:30:00Z', vulnerable: 9, advisories: 9, with_exploit: 0 },
  );
  const mine = await (await realFetch(`${base}/account/api/github`, { headers: { Authorization: 'Bearer token-owner' } })).json();
  assert.equal(mine.installations.length, 1);
  assert.deepEqual(mine.installations[0].repos.map((r) => r.name), ['acme/a', 'acme/b']);
  assert.equal(mine.limit, 3);
  const a = mine.installations[0].repos.find((r) => r.name === 'acme/a');
  assert.deepEqual(a.projects.map((p) => [p.scanId, p.path, p.vulnerable]), [['s2', 'web/package-lock.json', 2]], 'newest scan per lockfile, this repository only');
  assert.match(mine.installations[0].manageUrl, /organizations\/acme\/settings\/installations\/101$/);
  const theirs = await (await realFetch(`${base}/account/api/github`, { headers: { Authorization: 'Bearer token-other' } })).json();
  assert.ok(!theirs.installations.some((i) => i.id === 101), 'not shown to another account');
  assert.ok(!theirs.installations.flatMap((i) => i.repos).some((r) => r.projects.some((p) => p.scanId === 's2')));
});
await check('the switch and rescan endpoints need a session and act only on your repositories', async () => {
  const post = (path, body, token = 'token-owner') => realFetch(`${base}/account/api/github/repos/${path}`, {
    method: 'POST', headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}),
  });
  assert.equal((await post('2', { enabled: false }, null)).status, 401);
  assert.equal((await post('2', { enabled: 'yes' })).status, 400);
  assert.equal((await post('abc', { enabled: true })).status, 400);
  assert.equal((await post('2', { enabled: true }, 'token-other')).status, 404);
  const on = await post('2', { enabled: true });
  assert.equal(on.status, 200);
  assert.equal(db.repos.get(2).enabled, true);
  const again = await post('2/scan');
  assert.ok([202, 429].includes(again.status));
  assert.equal((await post('2/scan', {}, 'token-other')).status, 404);
});
await check('an org approval request and an install made on GitHub land on the right note', async () => {
  const req = await realFetch(`${base}/github/callback?setup_action=request&installation_id=5`, { redirect: 'manual' });
  assert.match(req.headers.get('location'), /github=requested/);
  const direct = await realFetch(`${base}/github/callback?setup_action=install&installation_id=101`, { redirect: 'manual' });
  assert.match(direct.headers.get('location'), /github=finish&installation=101/);
});

await check('the import endpoint needs a session, takes ids only, and answers 202 with what it queued', async () => {
  const post = (body, token = 'token-imp') => realFetch(`${base}/account/api/github/import`, {
    method: 'POST', headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  assert.equal((await post({ repoIds: [34] }, null)).status, 401);
  assert.equal((await post({ repoIds: 'all' })).status, 400);
  assert.equal((await post({ repoIds: ['1;drop'] })).status, 400);
  assert.equal((await post({ repoIds: [35] }, 'token-other')).status, 404);
  const full = await post({ repoIds: [34] });
  assert.equal(full.status, 402);
  assert.equal((await full.json()).code, 'repo_limit');
  db.repos.get(33).enabled = false;
  const ok = await post({ repoIds: [34] });
  assert.equal(ok.status, 202);
  assert.deepEqual((await ok.json()).queued, [34]);
});

await check('the account API shows each monitored repository\'s job, and the watch API says what is watching', async () => {
  const mine = await (await realFetch(`${base}/account/api/github`, { headers: { Authorization: 'Bearer token-imp' } })).json();
  const r34 = mine.installations[0].repos.find((r) => r.id === 34);
  assert.equal(r34.defaultBranch, 'main');
  assert.ok(r34.job ? ['queued', 'running', 'retrying'].includes(r34.job.state) : r34.lastScanAt || r34.lastError, 'queued, running, or already done');
  const watch = await realFetch(`${base}/account/api/watch`, { headers: { Authorization: 'Bearer token-imp' } });
  assert.equal(watch.status, 200);
  const w = await watch.json();
  assert.equal(w.plan, 'free');
  assert.equal(w.hourly.on, false, 'no hourly match off Enterprise');
  assert.deepEqual(w.push.repos.sort(), ['imp/r31', 'imp/r32', 'imp/r34']);
  assert.equal((await realFetch(`${base}/account/api/watch`)).status, 401);
});

await check('/scans/github is served, and the callback lands there', async () => {
  const page = await realFetch(`${base}/scans/github`);
  assert.equal(page.status, 200);
  assert.match(await page.text(), /id="gh2-import"/);
});

// The worker the callback kicked: GitHub's fake answers 404 for repositories,
// so each scan ends as a recorded failure. Wait for it to settle.
for (let i = 0; i < 50 && (await store.pendingJobs()) > 0; i++) await new Promise((r) => setTimeout(r, 50));
await check('the kicked worker ran the queued scans and recorded why they failed', async () => {
  assert.equal(await store.pendingJobs(), 0);
  assert.match(db.repos.get(1).last_error ?? '', /404/);
});

server.close();
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
