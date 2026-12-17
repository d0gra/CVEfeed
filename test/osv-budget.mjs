/**
 * What the dependency check may cost OSV.dev, whoever is asking.
 *
 * The per-IP and per-account limits cap one caller; these checks cover the
 * service-wide budget and the circuit breaker, which cap all of them together.
 * OSV is stubbed: nothing here touches the network.
 *
 *   node test/osv-budget.mjs
 */
import assert from 'node:assert/strict';

// Small budgets, set before config is read.
process.env.OSV_BATCH_BURST = '2';
process.env.OSV_BATCH_REFILL_PER_SEC = '0.0001';
process.env.OSV_DETAIL_BURST = '3';
process.env.OSV_DETAIL_REFILL_PER_SEC = '0.0001';
// Empty, not absent: dotenv fills in whatever is absent from .env, and this
// test's fake OSV answers must never reach a real database or the disk cache.
process.env.MONGODB_URI = '';
process.env.DISK_CACHE = 'false';

const calls = { batch: 0, detail: 0 };
let refuse = false;
const advisories = (n) => Array.from({ length: n }, (_, i) => ({ id: `GHSA-test-${i}` }));

globalThis.fetch = async (url) => {
  const href = String(url);
  if (refuse) {
    return new Response(JSON.stringify({ message: 'slow down' }), { status: 429, headers: { 'retry-after': '0' } });
  }
  if (href.endsWith('/querybatch')) {
    calls.batch += 1;
    return Response.json({ results: [{ vulns: advisories(6) }] });
  }
  if (href.includes('/v1/vulns/')) {
    calls.detail += 1;
    const id = decodeURIComponent(href.split('/v1/vulns/')[1]);
    return Response.json({ id, summary: 'test', affected: [] });
  }
  return new Response('not stubbed', { status: 404 });
};

const { sweepDependencies } = await import('../src/deps.js');
const { resetBreakers } = await import('../src/lib/breaker.js');

let passed = 0;
let failed = 0;
async function check(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`PASS  ${name}`);
  } catch (error) {
    failed += 1;
    console.log(`FAIL  ${name}\n      ${error.message}`);
  }
}

const sweep = (name) => sweepDependencies({ packages: [{ name, ecosystem: 'npm', version: '1.0.0' }] });

await check('advisory detail stops at the service budget and says what it skipped', async () => {
  const result = await sweep('budget-a');
  assert.equal(calls.detail, 3, 'only the budgeted lookups went upstream');
  assert.equal(result.osv.ok, true);
  assert.equal(result.osv.advisoriesNotDetailed, 3);
  assert.match(result.osv.note, /share of OSV\.dev lookups/);
});

await check('a spent detail budget sends nothing more upstream', async () => {
  const before = calls.detail;
  const result = await sweep('budget-b');
  assert.equal(calls.detail, before);
  assert.equal(result.osv.advisoriesNotDetailed, 6);
});

await check('a spent batch budget answers "try again", never "clean"', async () => {
  const result = await sweep('budget-c');
  assert.equal(calls.batch, 2, 'the third batch was never sent');
  assert.ok(result.error, 'an error, not an empty result');
  assert.match(result.error, /^Nothing could be checked: cvefeed has used its share/);
});

await check('repeated refusals open the breaker, and an open breaker sends nothing', async () => {
  resetBreakers();
  refuse = true;
  const { config } = await import('../src/config.js').then((m) => ({ config: m.default }));
  // Fresh budget, so only the breaker can stop the calls.
  config.osvBatchBurst = 0;
  // The buckets were built at import; reload the module to pick that up.
  const { sweepDependencies: fresh } = await import(`../src/deps.js?fresh=${Date.now()}`);
  for (let i = 0; i < 3; i += 1) await fresh({ packages: [{ name: `refused-${i}`, ecosystem: 'npm', version: '1.0.0' }] });
  let sent = 0;
  globalThis.fetch = async () => {
    sent += 1;
    return new Response('{}', { status: 429 });
  };
  const result = await fresh({ packages: [{ name: 'after-open', ecosystem: 'npm', version: '1.0.0' }] });
  assert.equal(sent, 0, 'nothing sent while the breaker is open');
  assert.match(result.error, /leaving it alone for \d+ min/);
});

console.log(`\n${passed}/${passed + failed} passed`);
if (failed) process.exitCode = 1;
