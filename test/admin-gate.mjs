/**
 * The admin dashboard's gate.
 *
 * The admin area lives only at the secret ADMIN_PATH. Its pages ship no data
 * and are not themselves gated; everything under <ADMIN_PATH>/api is, and the
 * properties worth holding to are:
 *
 *   - there is no /admin, /moderate or /api/pocs any more, and with
 *     ADMIN_PATH unset there is no admin area at all;
 *   - nothing public names the path: not robots.txt, not a signed-out page;
 *   - no token, no data, on every route including the mutating ones;
 *   - a verification that CANNOT BE COMPLETED denies rather than admits. The
 *     gate asks Supabase whether a session is still an admin's, and an
 *     unreachable Supabase must fail closed;
 *   - the secret key, which bypasses RLS, never reaches the page.
 *
 * Hermetic: Supabase is pointed at a dead port, so nothing here leaves the
 * machine.
 *
 *   node test/admin-gate.mjs
 */
process.env.MONGODB_URI = '';
process.env.SUPABASE_URL = 'http://127.0.0.1:1';
process.env.SUPABASE_PUBLISHABLE_KEY = 'sb_publishable_for_the_suite_only';
process.env.SUPABASE_SECRET_KEY = 'sb_secret_for_the_suite_only';
process.env.ADMIN_PATH = 'suite-only-admin-path-0123456789abcdef';
process.env.POC_MODERATION_TOKEN = 'suite-only-moderation-token';
const A = '/suite-only-admin-path-0123456789abcdef';

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';

const config = (await import('../src/config.js')).default;
const { createApp } = await import('../src/server.js');

let pass = 0;
let fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`);
};

const server = createApp().listen(0);
await new Promise((resolve) => server.once('listening', resolve));
const base = `http://127.0.0.1:${server.address().port}`;

const call = (path, init = {}) => fetch(`${base}${path}`, init);

/* ---------- the page ---------- */

{
  const res = await call(A);
  const html = await res.text();
  check('the dashboard renders', res.status === 200, `got ${res.status}`);
  check('it is not cached', res.headers.get('cache-control') === 'no-store');
  check('it is not indexed', /noindex/.test(res.headers.get('x-robots-tag') ?? ''));
  check('it cannot be framed', res.headers.get('x-frame-options') === 'DENY');
  check('its API calls use the secret path', html.includes(`var BASE = "${A}"`));
  check('it links to moderation under the same path', html.includes(`${A}/moderate`));
  check('it offers a sign-in', html.includes('id="ad-signin"'));
  // The one value that must never be in a page: it bypasses RLS entirely.
  check('the secret key is not in the page', !html.includes(config.supabaseSecretKey));
  // GitHub sign-in needs only the Auth URL; the email form that needed the
  // publishable key is gone, so the page carries one value fewer.
  check('it carries the Auth URL for GitHub sign-in', html.includes('name="cvefeed-auth"'));
  check('it has no email sign-in left', !/type="email"|\/otp/.test(html));
}

/* ---------- the gate ---------- */

const guarded = [
  ['GET', A + '/api/gateway', undefined],
  ['GET', A + '/api/host', undefined],
  ['GET', A + '/api/users', undefined],
  ['PATCH', A + '/api/users/00000000-0000-4000-8000-000000000000', JSON.stringify({ tier: 'admin' })],
  ['POST', A + '/api/keys', JSON.stringify({ label: 'x', ratePerHour: 10 })],
  ['PATCH', A + '/api/keys/00000000-0000-4000-8000-000000000000', JSON.stringify({ disabled: true })],
  ['PUT', A + '/api/users/00000000-0000-4000-8000-000000000000/plan', JSON.stringify({ plan: 'enterprise' })],
];

for (const [method, path, body] of guarded) {
  const res = await call(path, {
    method,
    body,
    headers: body ? { 'Content-Type': 'application/json' } : undefined,
  });
  check(`${method} ${path.replace(A, '<ADMIN_PATH>')} refuses an unauthenticated caller`, res.status === 401, `got ${res.status}`);
}

{
  // A token shaped like a real one, but Supabase is unreachable. The gate must
  // not fall open because it could not ask.
  const res = await call(A + '/api/gateway', { headers: { Authorization: 'Bearer eyJhbGciOiJFUzI1NiJ9.x.y' } });
  const body = await res.json();
  check('an unverifiable token is refused, not admitted', res.status === 401, `got ${res.status}`);
  check('and it says why', /could not reach|not valid|not an administrator/i.test(body.error ?? ''), body.error);
}

{
  const res = await call(A + '/api/keys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer eyJhbGciOiJFUzI1NiJ9.x.y' },
    body: JSON.stringify({ label: 'should not exist', ratePerHour: 600 }),
  });
  check('an unverifiable token cannot mint a key', res.status === 401, `got ${res.status}`);
}

/* ---------- moderation ---------- */

{
  const page = await call(A + '/moderate');
  check('the moderation page is under the admin path', page.status === 200, `got ${page.status}`);
  check('...and calls its API there', (await page.text()).includes(`var BASE = "${A}"`));
  const none = await call(A + '/api/pocs/pending');
  check('moderation refuses a missing token', none.status === 401, `got ${none.status}`);
  const wrong = await call(A + '/api/pocs/pending', { headers: { 'x-moderation-token': 'nope' } });
  check('moderation refuses a wrong token', wrong.status === 401, `got ${wrong.status}`);
  const approve = await call(A + '/api/pocs/abc/approve', { method: 'POST', headers: { 'x-moderation-token': 'nope' } });
  check('approve refuses a wrong token', approve.status === 401, `got ${approve.status}`);
  const query = await call(A + '/api/pocs/pending?token=suite-only-moderation-token');
  check('the token is not taken from the URL', query.status === 401, `got ${query.status}`);
}

/* ---------- the old addresses are gone ---------- */

for (const path of ['/admin/mcp', '/admin/api/users', '/admin', '/moderate', '/api/pocs/pending', A + 'x', A.slice(0, -1)]) {
  const res = await call(path, { headers: { 'x-moderation-token': 'suite-only-moderation-token' } });
  check(`${path.replace(A.slice(1), '<ADMIN_PATH>')} is not found`, res.status === 404, `got ${res.status}`);
}

/* ---------- unconfigured ---------- */

{
  const real = config.supabaseSecretKey;
  config.supabaseSecretKey = '';
  const res = await call(A + '/api/gateway', { headers: { Authorization: 'Bearer anything' } });
  config.supabaseSecretKey = real;
  check('unconfigured reports disabled rather than open', res.status === 404, `got ${res.status}`);
}

/* ---------- not crawled ---------- */

{
  const robots = await (await call('/robots.txt')).text();
  check('robots.txt does not name the admin path', !robots.includes(A.slice(1)));
  check('robots.txt keeps crawlers out of /oauth/', robots.includes('Disallow: /oauth/'));
}

/* ---------- no ADMIN_PATH, no admin area ---------- */

{
  const real = config.adminPath;
  config.adminPath = '';
  const bare = createApp().listen(0);
  await new Promise((resolve) => bare.once('listening', resolve));
  const at = (path) => fetch(`http://127.0.0.1:${bare.address().port}${path}`);
  const page = await at(A);
  const api = await at(A + '/api/users');
  check('with ADMIN_PATH unset the dashboard does not exist', page.status === 404, `got ${page.status}`);
  check('...nor does its API', api.status === 404, `got ${api.status}`);
  bare.close();
  config.adminPath = real;
}

/* ---------- a weak ADMIN_PATH is refused ---------- */

{
  // Read in a fresh process, since config is read once at import.
  const pathFor = (value) =>
    execFileSync(process.execPath, ['--input-type=module', '-e', "const c = (await import('./src/config.js')).default; process.stdout.write(JSON.stringify(c.adminPath))"], {
      env: { ...process.env, MONGODB_URI: '', ADMIN_PATH: value },
      stdio: ['ignore', 'pipe', 'ignore'],
    }).toString();
  check('a short ADMIN_PATH turns the area off', pathFor('admin') === '""');
  check('a path with slashes or dots inside is refused', pathFor('../abcdefghijklmnopqrstuvwxyz') === '""');
  check('slashes around a good path are trimmed', pathFor('/abcdefghijklmnopqrstuvwxyz012/') === '"abcdefghijklmnopqrstuvwxyz012"');
}

server.close();
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exitCode = 1;
