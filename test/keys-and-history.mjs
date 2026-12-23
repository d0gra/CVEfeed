/**
 * API keys on the HTTP dependency check, key naming, and scan history.
 *
 * What has to hold:
 *   - the dependency check refuses a caller with no key, a made-up key, or a
 *     revoked one, and says where to get a key
 *   - a valid key or a website session runs the check, charges the same
 *     ':deps' budget the MCP gateway charges, and files the scan under the
 *     key's owner - never anyone else
 *   - history keeps findings only: never the lockfile, never the clean list
 *   - one person cannot read, open or delete another's scans
 *   - keys need a name, names are unique among active keys, and minting is
 *     capped both by count and by churn
 *
 * Runs against a small fake Supabase and a stubbed OSV on local ports.
 * Nothing leaves the machine.
 *
 *   node test/keys-and-history.mjs
 */
import http from 'node:http';
import { createHash } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const sha256 = (text) => createHash('sha256').update(text).digest('hex');

/* ---------- a fake Supabase ---------- */

const USERS = {
  'token-alice': { id: 'aaaaaaaa-0000-4000-8000-000000000001', email: 'alice@example.test', app_metadata: {} },
  'token-bob': { id: 'bbbbbbbb-0000-4000-8000-000000000002', email: 'bob@example.test', app_metadata: {} },
};
const keys = []; // { id, owner, label, key_prefix, key_hash, disabled_at, created_at, last_used_at }
const scans = []; // dep_scans rows
const depSettings = new Map(); // owner -> keep_inventory
const recordBodies = []; // what dep_scan_record was sent
const buckets = new Map(); // principal -> calls
const limitsSeen = []; // [principal, limit]
let nextId = 1;
let authorizeDown = false;
const calls = { authUser: 0, touches: 0 };

const uuid = () => `00000000-0000-4000-8000-${String(nextId++).padStart(12, '0')}`;

const fake = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://fake');
  let raw = '';
  for await (const chunk of req) raw += chunk;
  const body = raw ? JSON.parse(raw) : null;
  const json = (status, value) => {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(value === undefined ? '' : JSON.stringify(value));
  };
  const eq = (name) => url.searchParams.get(name)?.replace(/^eq\./, '');
  const path = url.pathname;

  if (path === '/auth/v1/user') {
    calls.authUser += 1;
    const token = (req.headers.authorization ?? '').replace(/^Bearer\s+/i, '');
    return USERS[token] ? json(200, USERS[token]) : json(401, { msg: 'invalid JWT' });
  }
  if (path === '/rest/v1/rpc/mcp_user_quota') {
    return json(200, [{ tier: 'new', rate_per_hour: 60, deps_per_hour: 3, web_per_hour: 5 }]);
  }
  if (path === '/rest/v1/rpc/mcp_quota_status') return json(200, []);
  if (path === '/rest/v1/rpc/mcp_authorize_key') {
    if (authorizeDown) return json(500, { message: 'database is down' });
    const k = keys.find((x) => x.key_hash === body.p_key_hash && !x.disabled_at);
    return json(200, k ? [{ key_id: k.id, principal: `key:${k.id}`, rate_per_hour: 600, scopes: ['tools:*'], owner: k.owner }] : []);
  }
  if (path === '/rest/v1/rpc/mcp_consume_quota') {
    const used = (buckets.get(body.p_principal) ?? 0) + 1;
    buckets.set(body.p_principal, used);
    limitsSeen.push([body.p_principal, body.p_limit]);
    return json(200, [{ allowed: used <= body.p_limit, remaining: Math.max(body.p_limit - used, 0), reset_at: new Date(Date.now() + 1800_000).toISOString() }]);
  }
  if (path === '/rest/v1/dep_account_settings') {
    if (req.method === 'POST') {
      for (const r of body) depSettings.set(r.owner, r.keep_inventory);
      res.writeHead(201);
      return res.end();
    }
    const o = eq('owner');
    return json(200, depSettings.has(o) ? [{ keep_inventory: depSettings.get(o) }] : []);
  }
  if (path === '/rest/v1/rpc/dep_scan_record') {
    recordBodies.push(body);
    const row = {
      id: uuid(),
      owner: body.p_owner,
      key_id: body.p_key_id,
      source: body.p_source,
      label: body.p_label,
      manifest_format: body.p_manifest_format,
      ecosystems: body.p_ecosystems,
      checked: body.p_checked,
      vulnerable: body.p_vulnerable,
      advisories: body.p_advisories,
      with_exploit: body.p_with_exploit,
      osv_ok: body.p_osv_ok,
      truncated: body.p_truncated,
      result: body.p_result,
      // As the database: a list only for an owner whose inventory is on.
      packages: depSettings.get(body.p_owner) ? (body.p_packages ?? null) : null,
      created_at: new Date(Date.now() + scans.length).toISOString(),
    };
    scans.push(row);
    return json(200, row.id);
  }
  if (path === '/rest/v1/dep_scans') {
    const owner = eq('owner');
    const idq = url.searchParams.get('id') ?? '';
    const ids = idq.startsWith('in.(') ? idq.slice(4, -1).split(',') : idq ? [idq.replace(/^eq\./, '')] : null;
    let rows = scans.filter((s) => s.owner === owner && (!ids || ids.includes(s.id)));
    if (url.searchParams.get('packages') === 'not.is.null') rows = rows.filter((s) => Array.isArray(s.packages));
    if (req.method === 'DELETE') {
      for (const r of rows) scans.splice(scans.indexOf(r), 1);
      return json(200, rows);
    }
    if (req.method === 'PATCH') {
      for (const r of rows) Object.assign(r, body);
      return json(200, rows.map((r) => ({ id: r.id })));
    }
    const before = url.searchParams.get('created_at')?.replace(/^lt\./, '');
    if (before) rows = rows.filter((s) => s.created_at < before);
    rows = [...rows].sort((a, b) => b.created_at.localeCompare(a.created_at));
    const select = (url.searchParams.get('select') ?? '').split(',');
    rows = rows
      .slice(0, Number(url.searchParams.get('limit') ?? 100))
      .map(({ result, packages, owner: _o, ...r }) => ({
        ...r,
        ...(select.includes('result') ? { result } : {}),
        ...(select.includes('packages') ? { packages: packages ?? null } : {}),
      }));
    return json(200, rows);
  }
  if (path === '/rest/v1/mcp_keys_public') {
    const owner = eq('owner');
    const activeOnly = url.searchParams.get('active') === 'is.true';
    const since = url.searchParams.get('created_at')?.replace(/^gte\./, '');
    const rows = keys
      .filter((k) => k.owner === owner && (!activeOnly || !k.disabled_at) && (!since || k.created_at >= since))
      .map(({ key_hash, ...k }) => ({ ...k, active: !k.disabled_at }));
    return json(200, rows);
  }
  if (path === '/rest/v1/mcp_keys' && req.method === 'POST') {
    const [row] = body;
    // The unique index on (owner, lower(label)) among active keys.
    if (keys.some((k) => k.owner === row.owner && !k.disabled_at && k.label.toLowerCase() === row.label.toLowerCase())) {
      return json(409, { code: '23505', message: 'duplicate key value violates unique constraint "mcp_keys_owner_active_label_idx" (label)' });
    }
    const stored = { id: uuid(), disabled_at: null, created_at: new Date().toISOString(), last_used_at: null, ...row };
    keys.push(stored);
    return json(201, [stored]);
  }
  if (path === '/rest/v1/mcp_keys' && req.method === 'PATCH') {
    const id = eq('id');
    const owner = eq('owner');
    const hit = keys.filter((k) => k.id === id && (owner === undefined || k.owner === owner));
    for (const k of hit) Object.assign(k, body);
    if (body.last_used_at) calls.touches += 1;
    return json(200, hit);
  }
  json(404, { message: `fake supabase has no ${req.method} ${path}` });
});
await new Promise((resolve) => fake.listen(0, '127.0.0.1', resolve));

/* ---------- OSV, stubbed: lodash 4.17.15 and qs 6.10.0 have one advisory each, the rest are clean ---------- */

const OSV_HITS = { 'lodash@4.17.15': 'GHSA-test-0000-0001', 'qs@6.10.0': 'GHSA-test-0000-0002' };
const OSV_DETAIL = {
  'GHSA-test-0000-0001': { name: 'lodash', summary: 'Prototype pollution in lodash', fixed: '4.17.21' },
  'GHSA-test-0000-0002': { name: 'qs', summary: 'Prototype pollution in qs', fixed: '6.10.3' },
};
const osv = { down: false, batches: 0 };
const realFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const url = String(input instanceof Request ? input.url : input);
  if (url === 'https://api.osv.dev/v1/querybatch') {
    osv.batches++;
    if (osv.down) return new Response('{}', { status: 503 });
    const { queries } = JSON.parse(init.body);
    const results = queries.map((q) => {
      const id = OSV_HITS[`${q.package.name}@${q.version}`];
      return id ? { vulns: [{ id }] } : {};
    });
    return new Response(JSON.stringify({ results }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  }
  if (url.startsWith('https://api.osv.dev/v1/vulns/')) {
    const id = decodeURIComponent(url.split('/').pop());
    const d = OSV_DETAIL[id];
    if (!d) return new Response('{}', { status: 404 });
    return new Response(
      JSON.stringify({
        id,
        summary: d.summary,
        affected: [{ package: { name: d.name, ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: d.fixed }] }] }],
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } },
    );
  }
  if (/^https?:\/\/(127\.0\.0\.1|localhost)/.test(url)) return realFetch(input, init);
  // Anything else would be the network; answer it as unreachable.
  return new Response('{}', { status: 503 });
};

process.env.MONGODB_URI = '';
process.env.DISK_CACHE = 'false';
process.env.DISK_CACHE_DIR = mkdtempSync(join(tmpdir(), 'cvefeed-keys-'));
process.env.SUPABASE_URL = `http://127.0.0.1:${fake.address().port}`;
process.env.SUPABASE_SECRET_KEY = 'sb_secret_for_the_suite_only';
process.env.MCP_GATEWAY_URL = 'https://example-project.supabase.co/functions/v1/mcp';
process.env.SITE_URL = 'https://cve.example.test';

const config = (await import('../src/config.js')).default;
const { createApp } = await import('../src/server.js');
const { resetDepsAuthState } = await import('../src/lib/depsAuth.js');
const { normalizeKeyLabel } = await import('../src/lib/keyLabel.js');
const { scanRecord, scanSource } = await import('../src/lib/scanHistory.js');

let pass = 0;
let fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`);
};

const server = createApp().listen(0);
await new Promise((resolve) => server.once('listening', resolve));
const base = `http://127.0.0.1:${server.address().port}`;
const call = (token, path, { method = 'GET', body, headers = {} } = {}) =>
  realFetch(`${base}${path}`, {
    method,
    body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
    headers: {
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...headers,
    },
  });

const LOCK = JSON.stringify({
  name: 'app',
  lockfileVersion: 3,
  packages: { '': { name: 'app' }, 'node_modules/lodash': { version: '4.17.15' }, 'node_modules/secret-internal-pkg': { version: '1.0.0' } },
});
const deps = (token, extra = {}, headers = {}) =>
  call(token, '/api/dependencies/check', { method: 'POST', body: { manifest: LOCK, manifestType: 'package-lock.json', ...extra }, headers });

/* ---------- key names, as a pure function ---------- */

check('a blank name is refused', !normalizeKeyLabel('   ').ok);
check('a missing name is refused', !normalizeKeyLabel(undefined).ok);
check('whitespace is collapsed', normalizeKeyLabel('  ci   runner ').label === 'ci runner');
check('control and bidi characters are removed', normalizeKeyLabel('ci‮runner\n').label === 'ci runner');
check('an over-long name is refused', !normalizeKeyLabel('x'.repeat(61)).ok);

/* ---------- minting keys ---------- */

{
  const res = await call('token-alice', '/account/api/keys', { method: 'POST', body: {} });
  const out = await res.json();
  check('a key with no name is refused', res.status === 400 && out.code === 'label_invalid', `got ${res.status}`);
}
let aliceKey;
let aliceKeyId;
{
  const res = await call('token-alice', '/account/api/keys', { method: 'POST', body: { label: 'ci runner' } });
  const out = await res.json();
  aliceKey = out.key;
  aliceKeyId = out.id;
  check('a named key is created', res.status === 201 && /^cvf_live_[0-9a-f]{48}$/.test(out.key ?? ''), `got ${res.status}`);
  check('the response carries its name', out.label === 'ci runner');
}
{
  const res = await call('token-alice', '/account/api/keys', { method: 'POST', body: { label: 'CI Runner' } });
  const out = await res.json();
  check('a second active key with the same name is refused', res.status === 409 && out.code === 'duplicate_label', `got ${res.status}`);
}
{
  const res = await call('token-bob', '/account/api/keys', { method: 'POST', body: { label: 'ci runner' } });
  check('another person may use the same name', res.status === 201, `got ${res.status}`);
}

/* ---------- the dependency check needs a key ---------- */

{
  const res = await deps(null);
  const out = await res.json();
  check('no key: 401', res.status === 401, `got ${res.status}`);
  check('...that says where to get one', out.code === 'key_required' && out.error.includes('/account/keys'), out.error);
  check('...with a WWW-Authenticate challenge', /^Bearer /.test(res.headers.get('www-authenticate') ?? ''));
}
{
  const res = await deps('cvf_live_' + '0'.repeat(48));
  const out = await res.json();
  check('a made-up key: 401', res.status === 401 && out.code === 'key_invalid', `got ${res.status}`);
}

let firstScanId;
{
  const before = calls.authUser;
  const res = await deps(aliceKey, { label: 'apps/web/package-lock.json' }, { 'X-Cvefeed-Source': 'cli' });
  const out = await res.json();
  firstScanId = out.scanId;
  check('a valid key runs the check', res.status === 200 && out.vulnerablePackages === 1, `got ${res.status} ${JSON.stringify(out).slice(0, 160)}`);
  check('the answer links to the saved scan', typeof out.scanId === 'string');
  check('the key is never sent to Supabase Auth as if it were a session', calls.authUser === before);
  check('it charges the owner\'s :deps budget, as the gateway does',
    limitsSeen.some(([p, l]) => p === `user:${USERS['token-alice'].id}:deps` && l === 3), JSON.stringify(limitsSeen));
  check('the rate-limit headers are set', res.headers.get('x-ratelimit-limit') === '3');
}
{
  const row = scans.find((s) => s.id === firstScanId);
  check('the scan is filed under the key\'s owner', row?.owner === USERS['token-alice'].id);
  check('...with the key that ran it', row?.key_id === aliceKeyId);
  check('...as a CLI run', row?.source === 'cli');
  check('...under the label the client sent', row?.label === 'apps/web/package-lock.json');
  const stored = JSON.stringify(row?.result ?? {});
  check('history never keeps the lockfile', !stored.includes('lockfileVersion') && !stored.includes(LOCK));
  check('history never names the clean packages', !stored.includes('secret-internal-pkg'));
  check('history keeps the findings', stored.includes('GHSA-test-0000-0001') && stored.includes('4.17.21'));
}
await new Promise((r) => setTimeout(r, 50));
check('using a key stamps when it was last used', calls.touches >= 1 && Boolean(keys.find((k) => k.id === aliceKeyId)?.last_used_at));

{
  const res = await deps('token-alice');
  const out = await res.json();
  check('a website session runs the check too', res.status === 200 && Boolean(out.scanId), `got ${res.status}`);
  check('...and is recorded as a web scan', scans.find((s) => s.id === out.scanId)?.source === 'web');
}
{
  const res = await deps(aliceKey, {}, { 'X-Cvefeed-Source': 'admin-panel' });
  const out = await res.json();
  check('an unknown source claim is recorded as plain API use', scans.find((s) => s.id === out.scanId)?.source === 'api');
}
{
  const res = await deps(aliceKey);
  const out = await res.json();
  check('a spent budget is a 429', res.status === 429 && out.code === 'deps_budget_spent', `got ${res.status}`);
  check('...with Retry-After', Number(res.headers.get('retry-after')) > 0);
}
{
  const used = buckets.get(`user:${USERS['token-alice'].id}:deps`);
  await call(aliceKey, '/api/dependencies/check', { method: 'POST', body: { manifest: '' } });
  check('a malformed request costs nothing', buckets.get(`user:${USERS['token-alice'].id}:deps`) === used);
}

/* ---------- history ---------- */

{
  const res = await call('token-alice', '/account/api/scans');
  const out = await res.json();
  check('the owner lists their scans', res.status === 200 && out.scans.length === 3, `got ${out.scans?.length}`);
  check('the list is summaries, not results', out.scans.every((s) => s.result === undefined));
  check('rows name the key that ran them', out.scans.some((s) => s.key_label === 'ci runner'));
  check('newest first', out.scans[0].created_at >= out.scans[out.scans.length - 1].created_at);
}
{
  const res = await call('token-alice', '/account/api/scans?limit=1');
  const out = await res.json();
  check('history pages', out.scans.length === 1 && Boolean(out.next));
}
{
  const res = await call('token-alice', '/account/api/scans/findings');
  const out = await res.json();
  check('the findings index answers the owner', res.status === 200 && Array.isArray(out.scans) && Array.isArray(out.findings), `got ${res.status}`);
  check('it covers every kept scan', out.scans.length === scans.filter((s) => s.owner === USERS['token-alice'].id).length);
  check('it names each advisory once', out.findings.some((f) => f.id === 'GHSA-test-0000-0001') && new Set(out.findings.map((f) => f.key)).size === out.findings.length);
  check('scans point at findings by index', out.scans.every((s) => s.seen.every(([i]) => out.findings[i])));
  check('the index never names the clean packages', !JSON.stringify(out).includes('secret-internal-pkg'));
  const bob = await (await call('token-bob', '/account/api/scans/findings')).json();
  check("another person's findings index is empty", bob.scans.length === 0 && bob.findings.length === 0);
  const viaKey = await call(aliceKey, '/account/api/scans/findings');
  check('the findings index needs a website session', viaKey.status === 401);
}
{
  const { scanCi, scanLabel, scanRecord: record } = await import('../src/lib/scanHistory.js');
  const ok = scanCi({ ci: { provider: 'github', repo: 'acme/web', ref: 'refs/heads/main', commit: 'ABCDEF1234567', runUrl: 'https://github.com/acme/web/actions/runs/9' } });
  check('a CI run keeps its repository, branch, commit and link', ok?.repo === 'acme/web' && ok.ref === 'main' && ok.commit === 'abcdef1234567' && ok.runUrl.endsWith('/runs/9'), JSON.stringify(ok));
  check('an unknown CI system is dropped', scanCi({ ci: { provider: 'evil', repo: 'a/b' } }) === null);
  const bad = scanCi({ ci: { provider: 'gitlab', repo: '../../etc', ref: 'main; rm -rf', commit: 'zz', runUrl: 'javascript:alert(1)' } });
  check('fields that do not fit are dropped one by one, not trusted', bad && !bad.repo && !bad.ref && !bad.commit && !bad.runUrl, JSON.stringify(bad));
  check('a link carrying credentials is dropped', !scanCi({ ci: { provider: 'github', runUrl: 'https://u:p@github.com/x' } }).runUrl);
  check('a run with no label is named after its repository', scanLabel({ ci: { provider: 'github', repo: 'acme/web' } }, { format: 'package-lock.json' }) === 'acme/web');
  check('a label sent wins over the repository', scanLabel({ label: 'acme/web/package-lock.json', ci: { provider: 'github', repo: 'acme/web' } }) === 'acme/web/package-lock.json');
  const kept = record({ checked: 1, packages: [] }, { ci: ok }).row;
  check('the CI context is kept with the scan', kept.result?.ci?.repo === 'acme/web' || kept.ci?.repo === 'acme/web', JSON.stringify(Object.keys(kept)));
}

{
  const { findingsIndex } = await import('../src/lib/scanHistory.js');
  const out = findingsIndex([
    { id: 'new', result: { packages: [{ ecosystem: 'npm', package: 'a', version: '2', vulnerabilities: [{ id: 'X', severity: 'HIGH', summary: 'y'.repeat(500) }] }] } },
    { id: 'old', result: { onlyExploitable: true, packages: [{ ecosystem: 'npm', package: 'a', version: '1', vulnerabilities: [{ id: 'X', knownExploited: true }, { id: 'X' }] }] } },
    { id: 'trim', vulnerable: 2, result: { truncated: true, packages: [] } },
    { id: 'junk', result: { packages: [null, { package: 'b', vulnerabilities: [null, { id: 3 }] }] } },
  ]);
  check('one finding across versions of a package', out.findings.length === 1 && out.scans[0].seen[0][1] === '2' && out.scans[1].seen[0][1] === '1');
  check('severity is normalised and prose capped', out.findings[0].severity === 'high' && out.findings[0].summary.length === 240);
  check('exploit evidence from any scan is kept', out.findings[0].knownExploited === true);
  check('a filtered scan says so', out.scans[1].onlyExploitable === true && !out.scans[0].onlyExploitable);
  check('a scan trimmed to nothing is marked blind', out.scans[2].blind === true);
  check('malformed rows are skipped, not thrown', out.scans[3].seen.length === 0);
}
{
  // The same finding fixed two ways: listed by one project, pinned by a parent in another.
  const { findingsIndex } = await import('../src/lib/scanHistory.js');
  const pkg = (extra) => ({ ecosystem: 'npm', package: 'qs', version: '6.10.0', upgradeTo: '6.10.3', tool: 'npm', vulnerabilities: [{ id: 'X' }, { id: 'Y' }], ...extra });
  const direct = pkg({ direct: true, route: 'direct', fix: { command: 'npm install qs@6.10.3' } });
  const pinned = pkg({
    direct: false, via: 'body-parser', route: 'parent', dev: true, chain: ['express', 'body-parser'],
    roots: [{ name: 'express', version: '4.18.2' }], blockedBy: [{ name: 'body-parser', version: '1.20.1', range: '6.10.0' }],
    fix: { command: null, hint: 'Upgrade express', override: { file: 'package.json', text: '"overrides": {}' } },
  });
  const out = findingsIndex([
    { id: 'admin', result: { packages: [direct] } },
    { id: 'web', result: { packages: [pinned] } },
    { id: 'web-before', result: { packages: [pinned] } },
    { id: 'legacy', result: { packages: [{ ecosystem: 'npm', package: 'qs', version: '6.10.0', direct: false, via: 'express', vulnerabilities: [{ id: 'X' }] }] } },
    { id: 'oldest', result: { packages: [{ ecosystem: 'npm', package: 'qs', version: '6.10.0', vulnerabilities: [{ id: 'X' }] }] } },
    { id: 'copies', result: { packages: [direct, { ...pinned, version: '6.5.0' }] } },
  ]);
  const relOf = (scan) => out.rels[out.scans.find((x) => x.id === scan).seen[0][2]];
  check('each project keeps its own fix for the same finding', relOf('admin').command === 'npm install qs@6.10.3' && relOf('web').route === 'parent' && relOf('web').override.file === 'package.json', JSON.stringify(out.rels));
  check('a relation says what to change: the root, what blocks it, the version, dev', relOf('web').roots[0].name === 'express' && relOf('web').blockedBy[0].range === '6.10.0' && relOf('web').to === '6.10.3' && relOf('web').dev === true);
  check('the same relation is listed once, across findings and scans', out.rels.length === 3 && out.scans[1].seen[0][2] === out.scans[2].seen[1][2], String(out.rels.length));
  check('a scan from before routes keeps direct and via, and claims no route', relOf('legacy').via === 'express' && relOf('legacy').direct === false && !('route' in relOf('legacy')));
  check('a scan from before relations has none', out.scans[4].seen[0].length === 2);
  const [, version, rel, copies] = out.scans[5].seen[0];
  check('two vulnerable copies in one project are both kept, each with its fix', version === '6.10.0' && out.rels[rel].route === 'direct' && copies.length === 1 && copies[0][0] === '6.5.0' && out.rels[copies[0][1]].route === 'parent', JSON.stringify(out.scans[5].seen[0]));
  check('a dashboard loaded before this still reads finding -> version', new Map(out.scans[5].seen).get(0) === '6.10.0');
  const junk = findingsIndex([{ id: 'j', result: { packages: [pkg({ route: '<img>', roots: 'x', blockedBy: [null, { name: 7 }], chain: [null, 3], fix: { command: 9, override: 'no' } })] } }]);
  check('a malformed relation is dropped field by field', !junk.rels.some((r) => r.route || r.roots || r.blockedBy || r.chain || r.command || r.override), JSON.stringify(junk.rels));
}
{
  // Big enough that dropping the prose is not enough on its own.
  const { scanRecord: record, MAX_RESULT_BYTES } = await import('../src/lib/scanHistory.js');
  const packages = Array.from({ length: 700 }, (_, i) => ({
    package: `pkg-${i}`, ecosystem: 'npm', version: '1.0.0', direct: false, route: 'parent', upgradeTo: '2.0.0',
    chain: Array(6).fill('some-long-package-name'), roots: [{ name: 'root', version: '1.0.0' }],
    parents: Array(5).fill({ name: 'some-long-parent-name', version: '10.0.0', range: '^1.0.0' }),
    blockedBy: Array(5).fill({ name: 'some-long-parent-name', version: '10.0.0', range: '^1.0.0' }),
    fix: { command: null, hint: 'h'.repeat(250), override: { file: 'package.json', text: 'o'.repeat(80) } },
    vulnerabilities: [{ id: `CVE-2024-${10000 + i}`, severity: 'high', summary: 's'.repeat(400), fixedIn: ['2.0.0'] }],
  }));
  const { row } = record({ checked: 700, vulnerablePackages: 700, packages }, {});
  check('an oversized result drops how packages get in before it drops the packages',
    row.truncated && row.result.packages.length === 700 && row.result.packages[0].route === 'parent' && row.result.packages[0].roots.length === 1 && !row.result.packages[0].parents,
    `${row.result.packages.length} kept`);
  check('and stays under the cap', Buffer.byteLength(JSON.stringify(row.result)) <= MAX_RESULT_BYTES);
}
{
  const res = await call('token-alice', `/account/api/scans/${firstScanId}`);
  const out = await res.json();
  check('the owner opens a scan in full', res.status === 200 && out.result?.packages?.length === 1);
}
{
  const list = await (await call('token-bob', '/account/api/scans')).json();
  check("another person's history is empty", list.scans.length === 0);
  const open = await call('token-bob', `/account/api/scans/${firstScanId}`);
  check("another person cannot open someone's scan", open.status === 404, `got ${open.status}`);
  const del = await call('token-bob', `/account/api/scans/${firstScanId}`, { method: 'DELETE' });
  check("another person cannot delete someone's scan", del.status === 404 && scans.some((s) => s.id === firstScanId));
  const all = await call('token-bob', '/account/api/scans', { method: 'DELETE' });
  check("clearing your history leaves everyone else's", all.status === 200 && scans.some((s) => s.id === firstScanId));
}
{
  const res = await call(aliceKey, '/account/api/scans');
  check('history is read with a website session, not an API key', res.status === 401, `got ${res.status}`);
}
{
  const res = await call('token-alice', `/account/api/scans/${firstScanId}`, { method: 'DELETE' });
  check('the owner deletes one scan', res.status === 200 && !scans.some((s) => s.id === firstScanId));
  const bad = await call('token-alice', '/account/api/scans/not-a-uuid');
  check('a malformed id is simply not found', bad.status === 404);
}
{
  const mine = scans.filter((s) => s.owner === USERS['token-alice'].id).map((s) => s.id);
  check('two scans are left to bulk-delete', mine.length === 2, `got ${mine.length}`);
  const theirs = await call('token-bob', '/account/api/scans/delete', { method: 'POST', body: { ids: mine } });
  check("bulk delete skips someone else's scans", theirs.status === 200 && (await theirs.json()).deleted === 0 && mine.every((id) => scans.some((s) => s.id === id)));
  const empty = await call('token-alice', '/account/api/scans/delete', { method: 'POST', body: { ids: [] } });
  const junk = await call('token-alice', '/account/api/scans/delete', { method: 'POST', body: { ids: ['x'] } });
  const many = await call('token-alice', '/account/api/scans/delete', { method: 'POST', body: { ids: Array.from({ length: 101 }, () => mine[0]) } });
  check('bulk delete refuses no ids, bad ids and more than 100', empty.status === 400 && junk.status === 400 && many.status === 400);
  check('a refused bulk delete deleted nothing', mine.every((id) => scans.some((s) => s.id === id)));
  const ok = await call('token-alice', '/account/api/scans/delete', { method: 'POST', body: { ids: [...mine, mine[0]] } });
  check('the owner bulk-deletes their scans', ok.status === 200 && (await ok.json()).deleted === 2 && !scans.some((s) => mine.includes(s.id)));
  const viaKey = await call(aliceKey, '/account/api/scans/delete', { method: 'POST', body: { ids: mine } });
  check('bulk delete needs a website session', viaKey.status === 401);
}
{
  const list = await realFetch(`${base}/scans`);
  const page = await list.text();
  check('/scans is served', list.status === 200 && page.includes('id="scans-app"'));
  check('/scans is never cached or indexed', list.headers.get('cache-control') === 'no-store' && page.includes('noindex'));
  check('/scans carries no one\'s data in its markup', !page.includes('GHSA-test-0000-0001') && !page.includes('ci runner'));
  const one = await realFetch(`${base}/scans/${firstScanId}`);
  check('/scans/:id is served for any well-formed id', one.status === 200 && (await one.text()).includes(`data-scan-id="${firstScanId}"`));
  const bad = await realFetch(`${base}/scans/not-a-scan`);
  check('/scans/:id 404s a malformed id', bad.status === 404);
  const depsPage = await (await realFetch(`${base}/dependencies`)).text();
  check('/dependencies points at /scans rather than embedding history', !depsPage.includes('id="history"') && depsPage.includes('href="/scans"'));
}

/* ---------- revoked keys, outages, churn ---------- */

{
  await call('token-alice', `/account/api/keys/${aliceKeyId}`, { method: 'PATCH', body: { disabled: true } });
  resetDepsAuthState(); // skip the minute a revoked key may linger in the cache
  buckets.clear();
  const res = await deps(aliceKey);
  check('a revoked key is refused', res.status === 401, `got ${res.status}`);
}
{
  const res = await call('token-alice', '/account/api/keys', { method: 'POST', body: { label: 'ci runner' } });
  check("a revoked key's name is free again", res.status === 201, `got ${res.status}`);
}
{
  const fresh = await (await call('token-bob', '/account/api/keys', { method: 'POST', body: { label: 'outage probe' } })).json();
  resetDepsAuthState();
  authorizeDown = true;
  const res = await deps(fresh.key);
  authorizeDown = false;
  check('a key that cannot be checked is a 503, never let through', res.status === 503, `got ${res.status}`);
}
{
  // Bob has minted 2; mint-and-revoke until the 24-hour churn cap.
  let last;
  for (let i = 0; i < 12; i++) {
    last = await call('token-bob', '/account/api/keys', { method: 'POST', body: { label: `churn ${i}` } });
    const out = await last.clone().json();
    if (last.status === 201) await call('token-bob', `/account/api/keys/${out.id}`, { method: 'PATCH', body: { disabled: true } });
    else break;
  }
  const out = await last.json();
  check('minting is capped per 24 hours, revoked keys included', last.status === 429 && out.code === 'key_rate', `got ${last.status}`);
}

/* ---------- self-hosted: no accounts, no gate ---------- */

{
  config.depsRequireAuth = false;
  const res = await deps(null);
  config.depsRequireAuth = true;
  check('with the gate off the check stays open', res.status === 200, `got ${res.status}`);
}

/* ---------- the stored shape, directly ---------- */

{
  const big = {
    checked: 1,
    vulnerablePackages: 1,
    advisories: 1,
    withKnownExploit: 0,
    clean: ['private-a@1.0.0'],
    packages: [{ package: 'x', vulnerabilities: [{ id: 'GHSA-1', summary: 'y'.repeat(500_000) }] }],
    upgrades: [{ package: 'x@1', upgradeTo: '2' }],
    osv: { ok: true, coordinatesFromCache: 1 },
  };
  const { row, truncated } = scanRecord(big, {});
  check('an oversized result is truncated, not refused', truncated && row.truncated);
  check('...keeping the worklist', row.result.upgrades?.length === 1);
  check('...and the advisory ids', row.result.packages[0].vulnerabilities[0].id === 'GHSA-1');
  check('the clean list is never stored', !JSON.stringify(row.result).includes('private-a'));
  check('a session is always the website', scanSource({ get: () => 'cli' }, { kind: 'user' }) === 'web');
  const filtered = scanRecord(
    { checked: 2, vulnerablePackages: 0, withKnownExploit: 0, notExploitable: ['lodash@4.17.15'], packages: [], osv: { ok: true } },
    { onlyExploitable: true },
  ).row;
  check('a filtered scan never reads as clean in history', filtered.vulnerable === 1 && filtered.result.onlyExploitable === true);
}


/* ---------- the dependency inventory ---------- */

{
  const { inventoryPackages, inventoryIndex } = await import('../src/lib/scanHistory.js');
  const list = inventoryPackages([
    { ecosystem: 'npm', name: 'lodash', version: '4.17.15' },
    { ecosystem: 'npm', name: 'lodash', version: '4.17.15' },
    { ecosystem: 'npm', name: 'react', version: '^18.0.0', approximate: true },
    { ecosystem: 'npm', name: '', version: '1' },
    { ecosystem: 'PyPI', name: 'requests', version: '2.19.0', purl: 'pkg:pypi/requests@2.19.0', extra: 'x' },
  ]);
  check('a kept list has each package once, and nothing but its coordinates',
    JSON.stringify(list) === JSON.stringify([['npm', 'lodash', '4.17.15'], ['npm', 'react', '^18.0.0', 1], ['PyPI', 'requests', '2.19.0']]), JSON.stringify(list));

  const index = inventoryIndex([
    { id: 'a2', label: 'web', created_at: '2026-12-18T10:00:00Z', packages: [['npm', 'lodash', '4.17.15'], ['npm', 'minimist', '1.2.0'], ['npm', 'react', '18.2.0']],
      result: {
        packages: [
          { package: 'lodash', ecosystem: 'npm', version: '4.17.15', upgradeTo: '4.17.21', vulnerabilities: [{ id: 'G1', severity: 'medium' }, { id: 'G2', severity: 'high', exploitation: { maturity: 'proof-of-concept' } }] },
        ],
        notExploitable: ['minimist@1.2.0'],
      } },
    { id: 'b1', label: 'admin', created_at: '2026-12-17T10:00:00Z', packages: [['npm', 'lodash', '4.17.21'], ['npm', 'react', '18.2.0']], result: {} },
    { id: 'a1', label: 'web', created_at: '2026-12-01T10:00:00Z', packages: [['npm', 'left-pad', '1.0.0']], result: {} },
  ]);
  const byName = Object.fromEntries(index.packages.map((p) => [p.name, p]));
  check('only the newest list of each project counts', index.projects.length === 2 && !byName['left-pad']);
  check('exploit code at a known maturity reads as exploitable, worst severity kept',
    byName.lodash.status === 'exploitable' && byName.lodash.versions[0].severity === 'high' && byName.lodash.versions[0].upgradeTo === '4.17.21');
  check('a version hidden by "only exploitable" still reads as vulnerable', byName.minimist.status === 'vulnerable');
  check('two versions of one package are drift; one version in two projects is not',
    index.totals.drift === 1 && byName.react.versions.length === 1 && byName.react.versions[0].projects.length === 2);
  check('the worst first', index.packages[0].name === 'lodash' && index.packages.at(-1).status === 'clean');
  check('totals count packages, not versions', index.totals.packages === 3 && index.totals.vulnerable === 2 && index.totals.exploitable === 1);
}

{
  const inv = async (token) => (await call(token, '/account/api/inventory')).json();
  // The key from the top of this file was revoked on the way: a fresh one.
  const minted = await (await call('token-alice', '/account/api/keys', { method: 'POST', body: { label: 'inventory ci' } })).json();
  const keyCheck = () => deps(minted.key, {}, { 'X-Cvefeed-Client': 'cli/0.3.0' });

  const off = await inv('token-alice');
  check('the inventory is off until asked for', off.keepInventory === false && off.packages.length === 0);

  recordBodies.length = 0;
  await keyCheck();
  check('a check with the inventory off sends no package list', recordBodies.length === 1 && !('p_packages' in recordBodies[0]));

  const bad = await call('token-alice', '/account/api/inventory/settings', { method: 'PUT', body: { keepInventory: 'yes' } });
  check('the setting must be true or false', bad.status === 400);
  const signedOut = await call(null, '/account/api/inventory');
  check('the inventory needs a sign-in', signedOut.status === 401);

  const on = await call('token-alice', '/account/api/inventory/settings', { method: 'PUT', body: { keepInventory: true } });
  check('it can be turned on', on.status === 200 && (await on.json()).keepInventory === true);

  recordBodies.length = 0;
  const res = await keyCheck();
  const scanId = (await res.json()).scanId;
  const kept = scans.find((s) => s.id === scanId);
  check('a check with the inventory on keeps every package by name and version',
    Array.isArray(kept?.packages) && kept.packages.some((t) => t[1] === 'secret-internal-pkg') && kept.packages.some((t) => t[1] === 'lodash'),
    JSON.stringify(kept?.packages));
  check('...and the lockfile itself is still never kept', !JSON.stringify(kept).includes('lockfileVersion'));
  check('...nor the clean packages in the findings', !JSON.stringify(kept.result).includes('secret-internal-pkg'));

  const filled = await inv('token-alice');
  const lodash = filled.packages.find((p) => p.name === 'lodash');
  check('the inventory lists what the check covered', filled.keepInventory && filled.packages.length === 2 && lodash?.status === 'vulnerable', JSON.stringify(filled.totals));
  check('...under the project it was saved as', filled.projects.length === 1 && filled.projects[0].scanId === scanId);

  const bob = await inv('token-bob');
  check("someone else's inventory is empty, not yours", bob.keepInventory === false && bob.packages.length === 0);

  const offAgain = await call('token-alice', '/account/api/inventory/settings', { method: 'PUT', body: { keepInventory: false } });
  const offBody = await offAgain.json();
  check('turning it off deletes every list kept', offBody.forgotten >= 1 && scans.every((s) => !s.packages));
  const after = await inv('token-alice');
  check('...and the inventory is empty again', after.keepInventory === false && after.packages.length === 0);

  recordBodies.length = 0;
  await keyCheck();
  check('a check after turning it off keeps no list again', !('p_packages' in recordBodies[0]));
}

/* ---------- the feed, narrowed to my dependencies ---------- */

{
  const { resetMyFeedCache } = await import('../src/lib/myFeed.js');
  resetMyFeedCache();
  const mine = async (token, qs = '') => {
    const res = await call(token, `/account/api/feed/mine${qs}`);
    return { status: res.status, body: await res.json().catch(() => ({})), cache: res.headers.get('cache-control') };
  };
  const minted = await (await call('token-alice', '/account/api/keys', { method: 'POST', body: { label: 'my feed ci' } })).json();
  // The hourly check budget is small in this suite, and spent by now.
  const check2 = (manifest, label) => {
    buckets.clear();
    return call(minted.key, '/api/dependencies/check', { method: 'POST', body: { manifest, label } });
  };

  check('my feed needs a sign-in', (await mine(null)).status === 401);
  const off = await mine('token-alice');
  check('with the inventory off, my feed asks for it rather than guessing', off.status === 200 && off.body.keepInventory === false && !off.body.items);

  await call('token-alice', '/account/api/inventory/settings', { method: 'PUT', body: { keepInventory: true } });
  const none = await mine('token-alice');
  check('on, but nothing checked yet: an empty feed with no projects', none.body.keepInventory === true && none.body.projects.length === 0 && none.body.items.length === 0);

  const web = JSON.stringify({ lockfileVersion: 3, packages: {
    '': { name: 'web', dependencies: { express: '^4', lodash: '^4' } },
    'node_modules/express': { version: '4.18.2', dependencies: { 'body-parser': '1' } },
    'node_modules/body-parser': { version: '1.20.1', dependencies: { qs: '6' } },
    'node_modules/qs': { version: '6.10.0' },
    'node_modules/lodash': { version: '4.17.15' },
  } });
  const admin = JSON.stringify({ lockfileVersion: 3, packages: { '': { name: 'admin', dependencies: { qs: '6' } }, 'node_modules/qs': { version: '6.10.0' } } });
  const webScan = (await (await check2(web, 'acme/web/package-lock.json')).json()).scanId;
  const adminScan = (await (await check2(admin, 'acme/admin/package-lock.json')).json()).scanId;

  const all = await mine('token-alice', '?days=0');
  const byId = Object.fromEntries((all.body.items ?? []).map((i) => [i.id ?? i.key, i]));
  const qsItem = Object.values(byId).find((i) => i.affects?.some((a) => a.package === 'qs'));
  const lodashItem = Object.values(byId).find((i) => i.affects?.some((a) => a.package === 'lodash'));
  check('my feed holds the advisories that hit my exact versions, and only those',
    all.status === 200 && all.body.items.length === 2 && qsItem && lodashItem && all.body.meta.mine === true, JSON.stringify(all.body.meta));
  check('...is never cached by the browser', /no-store/.test(all.cache ?? ''));
  check('...names both projects for the filter', all.body.projects.map((p) => p.name).sort().join() === 'acme/admin/package-lock.json,acme/web/package-lock.json');
  const qsWeb = qsItem.affects.find((a) => a.project === 'acme/web/package-lock.json');
  const qsAdmin = qsItem.affects.find((a) => a.project === 'acme/admin/package-lock.json');
  check('a transitive hit says which project, and the chain that pulls it in',
    qsWeb?.rel === 'transitive' && JSON.stringify(qsWeb.via) === '["express","body-parser"]' && qsWeb.scanId === webScan && qsWeb.version === '6.10.0', JSON.stringify(qsWeb));
  check('the same package listed directly elsewhere says so, and comes first',
    qsAdmin?.rel === 'direct' && qsAdmin.scanId === adminScan && qsItem.affects[0] === qsAdmin);
  check('each hit carries the version that fixes it', qsWeb.fixedBy === '6.10.3' && lodashItem.affects[0].fixedBy === '4.17.21', JSON.stringify(lodashItem.affects));

  const transitive = await mine('token-alice', '?days=0&rel=transitive');
  check('only transitive: the qs advisory, through web only',
    transitive.body.items.length === 1 && transitive.body.items[0].affects.length === 1 && transitive.body.items[0].affects[0].project === 'acme/web/package-lock.json');
  const direct = await mine('token-alice', '?days=0&rel=direct');
  check('only direct: both advisories, each where it is listed', direct.body.items.length === 2 && direct.body.items.every((i) => i.affects.every((a) => a.rel === 'direct')));
  const adminOnly = await mine('token-alice', `?days=0&project=${encodeURIComponent('acme/admin/package-lock.json')}`);
  check('one project: only what lands in it', adminOnly.body.items.length === 1 && adminOnly.body.meta.totalUnfiltered === 2);
  const paged = await mine('token-alice', '?days=0&limit=1&page=2');
  check('pages like the feed', paged.body.items.length === 1 && paged.body.meta.pages === 2 && paged.body.meta.page === 2);

  const bob = await mine('token-bob', '?days=0');
  check("someone else's feed shows none of mine", bob.body.keepInventory === false && !JSON.stringify(bob.body).includes('acme/'));

  const batches = osv.batches;
  await mine('token-alice', '?days=0&sort=newest');
  check('a second look is served from the match already made', osv.batches === batches);

  // A new check lands with a package OSV.dev was never asked about, and then
  // OSV.dev goes down: the last full match stays, marked stale.
  const owner = scans.find((r) => r.id === webScan).owner;
  scans.push({ ...scans.find((r) => r.id === webScan), id: uuid(), created_at: new Date(Date.now() + 60_000).toISOString(),
    packages: [['npm', 'lodash', '4.17.15', 2], ['npm', 'brand-new-pkg', '1.0.0', 2]], owner });
  osv.down = true;
  const stale = await mine('token-alice', '?days=0');
  check('with OSV.dev down, the last full match is served and says it is stale',
    stale.status === 200 && stale.body.meta.stale === true && stale.body.items.length === 2, JSON.stringify(stale.body.meta));

  resetMyFeedCache();
  const nothing = await mine('token-alice', '?days=0');
  check('with OSV.dev down and nothing matched before, it says what could not be checked rather than "clean"',
    nothing.status === 503 ? nothing.body.code === 'osv_unavailable' : Boolean(nothing.body.meta?.osvError) && !nothing.body.meta.stale,
    `${nothing.status} ${JSON.stringify(nothing.body.meta ?? nothing.body)}`);
  osv.down = false;
}

/* ---------- the homepage's try-it check: no account ---------- */
{
  const empty = await call(null, '/api/dependencies/try', { method: 'POST', body: { manifest: '  ' } });
  check('try: an empty paste is a 400 that lists the lockfiles it reads', empty.status === 400 && (await empty.json()).manifestTypes?.includes('Cargo.lock'));
  const junk = await call(null, '/api/dependencies/try', { method: 'POST', body: { manifest: 'hello there' } });
  check('try: text that is not a lockfile is a 400, not a clean result', junk.status === 400, `got ${junk.status}`);
  const bot = await call(null, '/api/dependencies/try', { method: 'POST', body: { manifest: LOCK }, headers: { 'User-Agent': 'curl/8.4.0' } });
  check('try: scripts are sent to sign in instead', bot.status === 403, `got ${bot.status}`);
  const before = calls.authUser;
  const anon = await call(null, '/api/dependencies/try', { method: 'POST', body: { manifest: LOCK }, headers: { 'User-Agent': 'Mozilla/5.0' } });
  check('try: a real lockfile needs no key or session', anon.status !== 401 && anon.status !== 403 && calls.authUser === before, `got ${anon.status}`);
  const signedPath = await call(null, '/api/dependencies/check', { method: 'POST', body: { manifest: LOCK } });
  check('the full check still needs a key or session', signedPath.status === 401, `got ${signedPath.status}`);
}

server.close();
fake.close();
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exitCode = 1;
