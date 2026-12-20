/**
 * Running queued repository scans, inside the web process.
 *
 * Not a separate pm2 app: the Hostinger host counts threads against a
 * process cap (see ecosystem.config.cjs), and this work is mostly waiting on
 * GitHub and OSV.dev. One scan at a time, in short bursts: a webhook kicks a
 * burst, a one-minute timer catches anything left over, and
 * scripts/github-jobs.js drains the queue from cron if no web process is up.
 * Jobs are claimed atomically, so several processes can share the queue.
 */
import { getRepo, updateRepo } from '../supabaseAdmin.js';
import { scanRepository, RetryableScanError } from './repoScan.js';
import { claimJob, completeJob, failJob, setJobProgress } from './store.js';
import { githubAppConfigured } from './appAuth.js';

const short = (message) => String(message ?? 'unknown error').replace(/\s+/g, ' ').slice(0, 300);

/**
 * What the repository row should say when a scan ran but filed nothing, so
 * it is never shown as scanned with no scan behind it. Null when it filed one.
 */
export function outcomeNote(done) {
  if (done.empty) return 'The repository is empty.';
  if (!done.lockfiles.length) return 'No lockfile found on the default branch.';
  if (done.scans.length) return null;
  const why = done.skipped?.find((s) => done.lockfiles.includes(s.path));
  const n = done.lockfiles.length;
  return short(
    `${n === 1 ? 'The lockfile' : `None of the ${n} lockfiles`} could be checked` +
      (why ? `: ${why.path}: ${why.reason}.` : '.'),
  );
}

/**
 * One job. Returns what happened: 'scanned', 'skipped', 'retry' or 'dropped'.
 * `scan` is injectable for tests.
 */
export async function runJob(job, { scan = scanRepository, load = getRepo, update = updateRepo, progress = setJobProgress } = {}) {
  let repo;
  try {
    repo = await load(job.repoId);
  } catch (error) {
    await failJob(job, { retry: true });
    console.error(`[cvefeed] github job ${job._id}: repository not readable: ${short(error.message)}`);
    return 'retry';
  }
  const owner = repo?.installation?.owner;
  // Removed, switched off, unlinked or suspended since it was queued.
  if (!repo || !repo.enabled || !owner || repo.installation?.suspended_at) {
    await completeJob(job);
    return 'skipped';
  }

  try {
    const done = await scan({ repoId: repo.repo_id, installationId: repo.installation_id, owner }, { progress: (p) => progress(repo.repo_id, p) });
    await update(repo.repo_id, {
      full_name: done.fullName,
      default_branch: done.branch,
      lockfile_paths: done.lockfiles,
      last_commit: done.commit,
      last_scan_at: new Date().toISOString(),
      last_error: outcomeNote(done),
    });
    await completeJob(job);
    return 'scanned';
  } catch (error) {
    const outcome = await failJob(job, { retry: error instanceof RetryableScanError });
    console.error(`[cvefeed] github scan of repo ${job.repoId} failed (${outcome}): ${short(error.message)}`);
    if (outcome === 'dropped') await update(repo.repo_id, { last_error: short(error.message) }).catch(() => {});
    return outcome;
  }
}

/**
 * Run due jobs until none are left, the count is reached or the time is up.
 * @returns {Promise<Record<string, number>>} outcomes counted
 */
export async function drain({ maxJobs = 20, budgetMs = 50_000, ...deps } = {}) {
  const started = Date.now();
  const counts = {};
  for (let n = 0; n < maxJobs && Date.now() - started < budgetMs; n++) {
    const job = await claimJob();
    if (!job) break;
    const outcome = await runJob(job, deps);
    counts[outcome] = (counts[outcome] ?? 0) + 1;
  }
  return counts;
}

/* ---------- in the web process ---------- */

let running = null;
let again = false;

/** Start a burst soon, or another right after the one under way. */
export function kick() {
  if (running) {
    again = true;
    return;
  }
  running = new Promise((resolve) => setImmediate(resolve))
    .then(() => drain())
    .catch((error) => console.error(`[cvefeed] github worker: ${short(error.message)}`))
    .finally(() => {
      running = null;
      if (again) {
        again = false;
        kick();
      }
    });
}

let timer = null;
/** The one-minute sweep, for jobs waiting on a retry or left by a restart. */
export function startGithubWorker({ everyMs = 60_000 } = {}) {
  if (timer || !githubAppConfigured()) return;
  timer = setInterval(kick, everyMs);
  timer.unref();
  kick();
}

export default { runJob, drain, kick, startGithubWorker, outcomeNote };
