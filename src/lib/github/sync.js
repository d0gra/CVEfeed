/**
 * Carrying out what GitHub told us, and linking an install to an account.
 *
 * The plan's limit decides which repositories are scanned: a Free account's
 * installs scan the first few, alphabetically, and the rest are kept switched
 * off; an Enterprise account's scan every one. An install nobody has linked
 * yet scans nothing - its repositories are recorded, switched off, until
 * someone proves they can see it.
 */
import config from '../../config.js';
import {
  claimInstallation,
  deleteInstallation,
  deleteRepos,
  getInstallation,
  installationsFor,
  isEnterprise,
  reposOfInstallations,
  setInstallationSuspended,
  updateRepo,
  upsertInstallation,
  upsertRepos,
} from '../supabaseAdmin.js';
import { forgetInstallationToken, githubRequest, installationToken } from './appAuth.js';
import { pickEnabled } from './webhook.js';
import { dropJobsFor, enqueueScan } from './store.js';

/** How many repositories this owner's installs may scan. */
export async function repoLimit(owner) {
  return (await isEnterprise(owner)) ? Infinity : config.githubFreeRepoLimit;
}

async function enabledCount(owner, { except } = {}) {
  const installs = (await installationsFor(owner)).filter((i) => Number(i.installation_id) !== Number(except));
  const repos = await reposOfInstallations(installs.map((i) => i.installation_id));
  return repos.filter((r) => r.enabled).length;
}

/**
 * Apply the steps planEvent worked out for one delivery.
 * @returns {Promise<{ queued: number }>} scans asked for
 */
export async function applyPlan(steps) {
  let queued = 0;
  for (const step of steps) {
    if (step.do === 'upsert_install') {
      await upsertInstallation(step.install);
    } else if (step.do === 'add_repos') {
      const install = await getInstallation(step.installationId);
      const owner = install?.owner ?? null;
      let picked = new Set();
      if (owner && !install.suspended_at) {
        picked = pickEnabled(step.repos, { enabledCount: await enabledCount(owner), limit: await repoLimit(owner) });
      }
      const { added } = await upsertRepos(step.installationId, step.repos, { enabledFor: (r) => picked.has(r.id) });
      for (const row of added.filter((r) => r.enabled)) {
        await enqueueScan({ repoId: row.repo_id, installationId: step.installationId, reason: 'added' });
        queued++;
      }
    } else if (step.do === 'remove_repos') {
      await deleteRepos(step.installationId, step.repoIds);
    } else if (step.do === 'delete_install') {
      // The scans it made stay in the owner's history, as a revoked key's do.
      await deleteInstallation(step.installationId);
      await dropJobsFor(step.installationId);
      forgetInstallationToken(step.installationId);
    } else if (step.do === 'suspend') {
      await setInstallationSuspended(step.installationId, step.at);
      if (step.at) forgetInstallationToken(step.installationId);
    }
  }
  return { queued };
}

/** Every repository an install can read, as GitHub lists it now. */
export async function listInstallRepos(installationId, { gh = githubRequest, token = installationToken } = {}) {
  const auth = await token(installationId);
  const out = [];
  for (let page = 1; page <= 20; page++) {
    const answer = await gh(`/installation/repositories?per_page=100&page=${page}`, { token: auth });
    const list = answer?.repositories ?? [];
    out.push(
      ...list.map((r) => ({ id: Number(r.id), full_name: r.full_name, private: r.private !== false, default_branch: r.default_branch ?? null })),
    );
    if (list.length < 100) break;
  }
  return out;
}

/**
 * Link an install the user has been verified to see, bring its repository
 * list up to date, choose which to scan, and queue their first scans.
 *
 * @param installation the install as GitHub's /user/installations returned it
 * @returns {Promise<{ status: 'linked' | 'claimed', repos?: number, enabled?: number, limit?: number, queued?: number }>}
 */
export async function linkInstallation({ owner, installation }, deps = {}) {
  const installationId = Number(installation.id);
  const before = await getInstallation(installationId);
  await upsertInstallation({
    installationId,
    login: installation.account?.login ?? 'unknown',
    type: installation.account?.type ?? installation.target_type ?? 'User',
    selection: installation.repository_selection,
    suspendedAt: installation.suspended_at ?? null,
  });
  if (!(await claimInstallation(installationId, owner))) return { status: 'claimed' };
  const firstLink = !before?.owner;

  // GitHub's list is the truth; the webhook may not have arrived yet, or at all.
  const live = await listInstallRepos(installationId, deps);
  const known = await reposOfInstallations([installationId]);
  const liveIds = new Set(live.map((r) => r.id));
  const gone = known.filter((r) => !liveIds.has(Number(r.repo_id))).map((r) => Number(r.repo_id));
  if (gone.length) await deleteRepos(installationId, gone);

  const limit = await repoLimit(owner);
  const suspended = Boolean(installation.suspended_at);
  let enabledIds;
  if (firstLink) {
    // Chosen afresh: nothing was switched on while nobody owned it.
    enabledIds = suspended ? new Set() : pickEnabled(live, { enabledCount: await enabledCount(owner, { except: installationId }), limit });
  } else {
    const wasOn = new Set(known.filter((r) => r.enabled).map((r) => Number(r.repo_id)));
    const newOnes = live.filter((r) => !known.some((k) => Number(k.repo_id) === r.id));
    const room = pickEnabled(newOnes, { enabledCount: await enabledCount(owner), limit });
    enabledIds = new Set([...[...wasOn].filter((id) => liveIds.has(id)), ...room]);
  }

  await upsertRepos(installationId, live, { enabledFor: (r) => enabledIds.has(r.id) });
  // Rows that were already there keep their switch through the upsert, so a
  // first link sets them here.
  if (firstLink) {
    for (const r of known) {
      if (!liveIds.has(Number(r.repo_id))) continue;
      const on = enabledIds.has(Number(r.repo_id));
      if (Boolean(r.enabled) !== on) await updateRepo(r.repo_id, { enabled: on });
    }
  }

  const scannedBefore = new Set(known.filter((r) => r.last_scan_at).map((r) => Number(r.repo_id)));
  let queued = 0;
  for (const id of enabledIds) {
    if (scannedBefore.has(id)) continue;
    await enqueueScan({ repoId: id, installationId, reason: 'install' });
    queued++;
  }
  return { status: 'linked', repos: live.length, enabled: enabledIds.size, limit, queued };
}

export default { applyPlan, linkInstallation, listInstallRepos, repoLimit };
