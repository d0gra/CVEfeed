/**
 * One-off: give the CVEs this feed already holds their CVE.org record (the
 * CNA's text and affected products, and CISA's SSVC decision points).
 *
 * The hourly `refresh.js --cveorg` only sees what changed on the List in its
 * last 30 days. Run this by hand once after deploying, and again until it
 * reports nothing remaining; each run takes the newest records still
 * missing `cna`, so it resumes on its own.
 *
 *   node scripts/backfill-cveorg.js              up to 5,000 records
 *   node scripts/backfill-cveorg.js --limit 500
 */
import { backfillCveOrg } from '../src/enrich.js';
import { cveIdsWithout } from '../src/store/cveStore.js';
import { closeMongo, mongoConfigured } from '../src/lib/mongo.js';

if (!mongoConfigured()) {
  console.log('backfill skipped: no MONGODB_URI');
  process.exit(2);
}

const at = process.argv.indexOf('--limit');
const limit = at > -1 ? Math.max(1, Number.parseInt(process.argv[at + 1], 10) || 5000) : 5000;
const started = Date.now();

try {
  const ids = await cveIdsWithout('cna', { limit: limit + 1 });
  const result = await backfillCveOrg({ ids, limit });
  console.log(
    `backfill: ${result.fetched} applied (${result.withSsvc} with SSVC), ${result.failed} failed, ` +
      `${result.remaining ? 'more remaining - run again' : 'none remaining'} in ${Date.now() - started}ms`,
  );
  await closeMongo();
  process.exit(0);
} catch (error) {
  console.error('backfill failed:', error.message);
  await closeMongo().catch(() => {});
  process.exit(1);
}
