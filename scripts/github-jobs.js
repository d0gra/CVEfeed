/**
 * Drain the GitHub App's scan queue from cron, for hosts where the web
 * process may be asleep (Passenger stops idle apps). The web process drains
 * the same queue when it is up; jobs are claimed atomically, so both can run.
 *
 *   node scripts/github-jobs.js
 *
 * Every five minutes is plenty: new installs kick the web process directly.
 */
import { closeMongo } from '../src/lib/mongo.js';
import { supabaseConfigured } from '../src/lib/supabaseAdmin.js';
import { githubAppConfigured } from '../src/lib/github/appAuth.js';
import { drain } from '../src/lib/github/worker.js';

const finish = async (code) => {
  await closeMongo().catch(() => {});
  process.exit(code);
};

if (!githubAppConfigured() || !supabaseConfigured()) {
  console.log('github-jobs skipped: the GitHub App or accounts are not configured on this host');
  process.exit(2);
}

try {
  const counts = await drain({ maxJobs: 50, budgetMs: 4 * 60_000 });
  console.log(`github-jobs: ${JSON.stringify(counts)}`);
  await finish(0);
} catch (error) {
  console.error(`github-jobs failed: ${error.message}`);
  await finish(1);
}
