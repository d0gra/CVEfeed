/**
 * The hourly dependency refresher and alert run, for Enterprise accounts.
 *
 * For each Enterprise account that keeps a dependency inventory:
 *   1. rebuild its matches - the sweep re-asks OSV.dev for every coordinate
 *      whose shared cache entry has aged out, inside the service-wide budget
 *      and breaker - so My dependencies is warm when someone opens it;
 *   2. work out which findings are new or have changed (KEV, exploit, EPSS,
 *      SSVC, an accepted risk ending) and send them to the account's
 *      channels.
 *
 * Free accounts are never touched: their matches still refresh when they
 * open the page, as before.
 *
 * Run from cron, hourly. A Mongo lock keeps two copies from running at once.
 *
 *   node scripts/refresh-deps.js
 *   node scripts/refresh-deps.js --owner <uuid>    one account (must be Enterprise)
 */
import { acquireLock, putMeta } from '../src/store/metaStore.js';
import { closeMongo } from '../src/lib/mongo.js';
import { enterpriseOwners, supabaseConfigured } from '../src/lib/supabaseAdmin.js';
import { runForOwner } from '../src/lib/alerts/run.js';
import { alertsConfigured } from '../src/lib/alerts/send.js';

const started = Date.now();
const finish = async (code) => {
  await closeMongo().catch(() => {});
  process.exit(code);
};

if (!supabaseConfigured()) {
  console.log('refresh-deps skipped: accounts are not configured on this host');
  process.exit(2);
}
if (!alertsConfigured()) console.warn('refresh-deps: ALERT_SECRET_KEY is not set; matches refresh, but no channel can be sent to');

const release = await acquireLock('refresh-deps', 55 * 60_000);
if (!release) {
  console.log('refresh-deps skipped: another run holds the lock');
  await finish(0);
}

let code = 0;
try {
  const at = process.argv.indexOf('--owner');
  const all = await enterpriseOwners();
  const owners = at > -1 ? all.filter((o) => o === process.argv[at + 1]) : all;
  if (at > -1 && !owners.length) console.log('refresh-deps: that account is not on Enterprise');

  let events = 0;
  let sent = 0;
  for (const owner of owners) {
    try {
      const r = await runForOwner(owner);
      // When each account was last checked, for the "watching" line on its pages.
      await putMeta(`refresh-deps:${owner}`, { at: new Date().toISOString(), ...(r.skipped ? { skipped: r.skipped } : { events: r.events }) });
      if (r.skipped) {
        console.log(`  skip  ${owner}: ${r.skipped}`);
        continue;
      }
      events += r.events;
      sent += r.sent;
      console.log(`  ok    ${owner}: ${r.events} new, ${r.seeded} seeded, sent to ${r.sent}/${r.channels} channels`);
    } catch (error) {
      code = 1;
      console.error(`  FAIL  ${owner}: ${error.message}`);
    }
  }
  await putMeta('refresh-deps', { at: new Date().toISOString(), accounts: owners.length });
  console.log(`refresh-deps: ${owners.length} accounts, ${events} findings to report, ${sent} deliveries, in ${Date.now() - started}ms`);
} catch (error) {
  code = 1;
  console.error('refresh-deps failed:', error.message);
} finally {
  await release?.();
}
await finish(code);
