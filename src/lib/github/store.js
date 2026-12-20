/**
 * The GitHub App's short-lived records, in Mongo when there is one and in
 * memory when there is not (a single-process development host):
 *
 *   github_jobs         scans waiting to run, one per repository at most
 *   github_deliveries   webhook deliveries already handled, kept three days
 *   github_link_states  one-time states for linking an install, ten minutes
 *
 * Nothing here holds a token or a file from a repository.
 */
import { getDb } from '../mongo.js';

const LEASE_MS = 10 * 60_000;
export const MAX_ATTEMPTS = 3;
// After the first, second and third failure.
const BACKOFF_MS = [60_000, 5 * 60_000, 30 * 60_000];
const STATE_TTL_MS = 10 * 60_000;
const DELIVERY_TTL_MS = 3 * 24 * 3600_000;

/* ---------- where it lives ---------- */

let indexed = null;
async function collections() {
  const db = await getDb();
  if (!db) return null;
  const cols = {
    jobs: db.collection('github_jobs'),
    deliveries: db.collection('github_deliveries'),
    states: db.collection('github_link_states'),
  };
  indexed ??= Promise.all([
    cols.jobs.createIndex({ runAfter: 1 }),
    cols.deliveries.createIndex({ createdAt: 1 }, { expireAfterSeconds: DELIVERY_TTL_MS / 1000 }),
    cols.states.createIndex({ createdAt: 1 }, { expireAfterSeconds: STATE_TTL_MS / 1000 }),
  ]).catch((error) => {
    indexed = null;
    console.error(`[cvefeed] github indexes not created: ${error.message}`);
  });
  await indexed;
  return cols;
}

// The in-memory stand-ins, for a host with no database.
const memory = { jobs: new Map(), deliveries: new Map(), states: new Map() };
const unwrap = (result) => (result && 'value' in result && 'ok' in result ? result.value : result);

/** For tests: start from nothing. */
export function resetMemory() {
  memory.jobs.clear();
  memory.deliveries.clear();
  memory.states.clear();
}

/* ---------- jobs ---------- */

/**
 * Ask for a repository to be scanned. One job per repository: asking again
 * while one waits changes nothing, and asking while one runs marks it to run
 * once more when it ends, so a change that lands mid-scan is not missed.
 */
export async function enqueueScan({ repoId, installationId, reason = 'install', delayMs = 0 }, { now = Date.now() } = {}) {
  const job = {
    _id: `scan:${repoId}`,
    repoId: Number(repoId),
    installationId: Number(installationId),
    reason,
    attempts: 0,
    runAfter: new Date(now + delayMs),
    lockedUntil: null,
    dirty: false,
    createdAt: new Date(now),
  };
  const cols = await collections();
  if (!cols) {
    const held = memory.jobs.get(job._id);
    if (!held) memory.jobs.set(job._id, job);
    else if (held.lockedUntil && held.lockedUntil.getTime() > now) held.dirty = true;
    return;
  }
  try {
    await cols.jobs.insertOne(job);
  } catch (error) {
    if (error?.code !== 11000) throw error;
    await cols.jobs.updateOne({ _id: job._id, lockedUntil: { $gt: new Date(now) } }, { $set: { dirty: true } });
  }
}

/** Take the next job that is due and not running, leasing it for ten minutes. */
export async function claimJob({ now = Date.now() } = {}) {
  const at = new Date(now);
  const cols = await collections();
  if (!cols) {
    const due = [...memory.jobs.values()]
      .filter((j) => j.runAfter <= at && (!j.lockedUntil || j.lockedUntil < at))
      .sort((a, b) => a.runAfter - b.runAfter)[0];
    if (!due) return null;
    due.lockedUntil = new Date(now + LEASE_MS);
    due.attempts += 1;
    return { ...due };
  }
  const result = await cols.jobs.findOneAndUpdate(
    { runAfter: { $lte: at }, $or: [{ lockedUntil: null }, { lockedUntil: { $lt: at } }] },
    { $set: { lockedUntil: new Date(now + LEASE_MS) }, $inc: { attempts: 1 } },
    { sort: { runAfter: 1 }, returnDocument: 'after' },
  );
  return unwrap(result) ?? null;
}

/** A job finished: gone, unless more was asked of it while it ran. */
export async function completeJob(job, { now = Date.now() } = {}) {
  const rerun = { dirty: false, lockedUntil: null, attempts: 0, runAfter: new Date(now), progress: null };
  const cols = await collections();
  if (!cols) {
    const held = memory.jobs.get(job._id);
    if (held?.dirty) Object.assign(held, rerun);
    else memory.jobs.delete(job._id);
    return;
  }
  const gone = await cols.jobs.deleteOne({ _id: job._id, dirty: { $ne: true } });
  if (!gone.deletedCount) await cols.jobs.updateOne({ _id: job._id }, { $set: rerun });
}

/**
 * A job failed. Tried again later when the failure might pass and tries are
 * left; dropped otherwise. Returns 'retry' or 'dropped'.
 */
export async function failJob(job, { retry = true, now = Date.now() } = {}) {
  const again = retry && job.attempts < MAX_ATTEMPTS;
  const later = { lockedUntil: null, progress: null, runAfter: new Date(now + BACKOFF_MS[Math.min(job.attempts, BACKOFF_MS.length) - 1]) };
  const cols = await collections();
  if (!cols) {
    if (again) Object.assign(memory.jobs.get(job._id) ?? {}, later);
    else memory.jobs.delete(job._id);
    return again ? 'retry' : 'dropped';
  }
  if (again) await cols.jobs.updateOne({ _id: job._id }, { $set: later });
  else await cols.jobs.deleteOne({ _id: job._id });
  return again ? 'retry' : 'dropped';
}

/**
 * Where a running scan has got to, for the page that watches it: a stage
 * (reading, checking, filing), and for checking, how far through. Kept on the
 * job, so it goes when the job does.
 */
export async function setJobProgress(repoId, progress) {
  const id = `scan:${Number(repoId)}`;
  const value = { ...progress, at: new Date() };
  const cols = await collections();
  if (!cols) {
    const held = memory.jobs.get(id);
    if (held) held.progress = value;
    return;
  }
  await cols.jobs.updateOne({ _id: id }, { $set: { progress: value } });
}

/**
 * The jobs of these repositories, as the page shows them: queued or running,
 * with the stage reached, tries used and when a retry is due.
 * @returns {Promise<Map<number, object>>}
 */
export async function jobStates(repoIds, { now = Date.now() } = {}) {
  const ids = repoIds.map((r) => `scan:${Number(r)}`);
  const cols = await collections();
  const jobs = cols ? await cols.jobs.find({ _id: { $in: ids } }).toArray() : ids.map((i) => memory.jobs.get(i)).filter(Boolean);
  const out = new Map();
  for (const j of jobs) {
    const running = Boolean(j.lockedUntil && new Date(j.lockedUntil).getTime() > now);
    out.set(Number(j.repoId), {
      state: running ? 'running' : j.attempts > 0 ? 'retrying' : 'queued',
      reason: j.reason,
      attempts: j.attempts,
      queuedAt: new Date(j.createdAt).toISOString(),
      ...(running && j.progress ? { progress: { ...j.progress, at: new Date(j.progress.at).toISOString() } } : {}),
      ...(!running && j.attempts > 0 ? { retryAt: new Date(j.runAfter).toISOString() } : {}),
    });
  }
  return out;
}

/** Drop every waiting job of an install: it was uninstalled. */
export async function dropJobsFor(installationId) {
  const id = Number(installationId);
  const cols = await collections();
  if (!cols) {
    for (const [k, j] of memory.jobs) if (j.installationId === id) memory.jobs.delete(k);
    return;
  }
  await cols.jobs.deleteMany({ installationId: id });
}

/** How many jobs are waiting, for tests and the health of the queue. */
export async function pendingJobs() {
  const cols = await collections();
  if (!cols) return memory.jobs.size;
  return cols.jobs.countDocuments({});
}

/* ---------- deliveries ---------- */

/** Has this webhook delivery been handled? GitHub redelivers on request. */
export async function deliverySeen(id) {
  if (!id) return false;
  const cols = await collections();
  if (!cols) return memory.deliveries.has(id);
  return Boolean(await cols.deliveries.findOne({ _id: id }, { projection: { _id: 1 } }));
}

/** Mark a delivery handled, after it was. */
export async function markDelivery(id, { now = Date.now() } = {}) {
  if (!id) return;
  const cols = await collections();
  if (!cols) {
    if (memory.deliveries.size > 10_000) memory.deliveries.clear();
    memory.deliveries.set(id, now);
    return;
  }
  await cols.deliveries.updateOne({ _id: id }, { $setOnInsert: { createdAt: new Date(now) } }, { upsert: true });
}

/* ---------- link states ---------- */

/** Keep a state for ten minutes. `key` is a digest, never the state itself. */
export async function putLinkState(key, value, { now = Date.now() } = {}) {
  const doc = { _id: key, ...value, createdAt: new Date(now) };
  const cols = await collections();
  if (!cols) {
    if (memory.states.size > 5000) memory.states.clear();
    memory.states.set(key, doc);
    return;
  }
  await cols.states.insertOne(doc);
}

/** Take a state, once. Null when unknown, used or older than ten minutes. */
export async function takeLinkState(key, { now = Date.now() } = {}) {
  let doc;
  const cols = await collections();
  if (!cols) {
    doc = memory.states.get(key) ?? null;
    memory.states.delete(key);
  } else {
    doc = unwrap(await cols.states.findOneAndDelete({ _id: key })) ?? null;
  }
  if (!doc || now - new Date(doc.createdAt).getTime() > STATE_TTL_MS) return null;
  return doc;
}

export default {
  setJobProgress,
  jobStates,
  enqueueScan,
  claimJob,
  completeJob,
  failJob,
  dropJobsFor,
  pendingJobs,
  deliverySeen,
  markDelivery,
  putLinkState,
  takeLinkState,
  resetMemory,
  MAX_ATTEMPTS,
};
