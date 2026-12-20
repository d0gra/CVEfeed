/**
 * Carrying out what GitHub told us, linking an install to an account, and
 * the choices the owner makes on our page.
 *
 * Which repositories are scanned is the owner's choice. The app starts on its
 * own only when every repository they gave it fits under the plan's limit
 * (they already chose them on GitHub); when they do not all fit, none start,
 * and the page asks which to scan. An install nobody has linked yet scans
 * nothing.
 */
import config from '../../config.js';
import {
  claimInstallation,
  deleteInstallation,
  deleteRepos,
  getInstallation,
  getRepo,
  installationsFor,
  isEnterprise,
  reposOfInstallations,
  setInstallationSuspended,
  setReposEnabled,
  upsertInstallation,
  upsertRepos,
} from '../supabaseAdmin.js';
import { forgetInstallationToken, githubRequest, installationToken } from './appAuth.js';
import { autoEnable } from './webhook.js';
import { dropJobsFor, enqueueScan } from './store.js';
import { touchesLockfile } from './repoScan.js';

/** How many repositories this owner's installs may scan. */
export async function repoLimit(owner) {
  return (await isEnterprise(owner)) ? Infinity : config.githubFreeRepoLimit;
}

/** The owner's repositories across every linked install. */
async function ownerRepos(owner) {
  const installs = await installationsFor(owner);
  return { installs, repos: await reposOfInstallations(installs.map((i) => i.installation_id)) };
}

async function enabledCount(owner, { except } = {}) {
  const { repos } = await ownerRepos(owner);
  return repos.filter((r) => r.enabled && Number(r.installation_id) !== Number(except)).length;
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
      let on = new Set();
      if (owner && !install.suspended_at) {
        on = autoEnable(step.repos, { enabledCount: await enabledCount(owner), limit: await repoLimit(owner) });
      }
      const { added } = await upsertRepos(step.installationId, step.repos, { enabledFor: (r) => on.has(r.id) });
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
    } else if (step.do === 'push') {
      // Only a repository being scanned, under the install the push came
      // through, and only when the push could have changed a lockfile.
      if (step.complete && !touchesLockfile(step.paths)) continue;
      const repo = await getRepo(step.repoId);
      if (!repo?.enabled || Number(repo.installation_id) !== Number(step.installationId) || repo.installation?.suspended_at) continue;
      await enqueueScan({ repoId: repo.repo_id, installationId: repo.installation_id, reason: 'push' });
      queued++;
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
 * list up to date, and start the scans that need no choice.
 *
 * @param installation the install as GitHub's /user/installations returned it
 * @returns {Promise<{ status: 'linked' | 'claimed', repos?: number, enabled?: number, limit?: number, queued?: number, choose?: boolean }>}
 *   choose: the repositories did not all fit, so the owner picks on the page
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
  const knownIds = new Set(known.map((r) => Number(r.repo_id)));
  let enabledIds;
  let candidates;
  if (firstLink) {
    // Nothing was switched on while nobody owned it: every repository is new to this owner.
    candidates = live;
    enabledIds = suspended ? new Set() : autoEnable(live, { enabledCount: await enabledCount(owner, { except: installationId }), limit });
  } else {
    const wasOn = known.filter((r) => r.enabled && liveIds.has(Number(r.repo_id))).map((r) => Number(r.repo_id));
    candidates = live.filter((r) => !knownIds.has(r.id));
    const fresh = suspended ? new Set() : autoEnable(candidates, { enabledCount: await enabledCount(owner), limit });
    enabledIds = new Set([...wasOn, ...fresh]);
  }

  await upsertRepos(installationId, live, { enabledFor: (r) => enabledIds.has(r.id) });
  // Rows the webhook already wrote keep their switch through the upsert, so a
  // first link sets them here, in one write each way.
  if (firstLink) {
    const turnOn = known.filter((r) => liveIds.has(Number(r.repo_id)) && !r.enabled && enabledIds.has(Number(r.repo_id))).map((r) => r.repo_id);
    const turnOff = known.filter((r) => liveIds.has(Number(r.repo_id)) && r.enabled && !enabledIds.has(Number(r.repo_id))).map((r) => r.repo_id);
    if (turnOn.length) await setReposEnabled(turnOn, true);
    if (turnOff.length) await setReposEnabled(turnOff, false);
  }

  const scannedBefore = new Set(known.filter((r) => r.last_scan_at).map((r) => Number(r.repo_id)));
  let queued = 0;
  for (const id of enabledIds) {
    if (scannedBefore.has(id)) continue;
    await enqueueScan({ repoId: id, installationId, reason: 'install' });
    queued++;
  }
  const choose = !suspended && candidates.length > 0 && candidates.some((r) => !enabledIds.has(r.id)) && enabledIds.size === 0;
  return { status: 'linked', repos: live.length, enabled: enabledIds.size, limit, queued, ...(choose ? { choose: true } : {}) };
}

/** A repository, if it belongs to one of this owner's linked installs. */
async function ownedRepo(owner, repoId) {
  const repo = await getRepo(repoId);
  return repo && repo.installation?.owner === owner ? repo : null;
}

/**
 * The owner switches scanning on or off for one repository. On is refused
 * past the plan's limit; switching on queues a first scan.
 *
 * @returns {Promise<{ ok: true, queued?: boolean } | { ok: false, status: number, code: string, error: string }>}
 */
export async function setRepoScanning(owner, repoId, enabled) {
  const repo = await ownedRepo(owner, repoId);
  if (!repo) return { ok: false, status: 404, code: 'repo_unknown', error: 'That repository is not in your installs.' };
  if (Boolean(repo.enabled) === Boolean(enabled)) return { ok: true };
  if (enabled) {
    if (repo.installation?.suspended_at) return { ok: false, status: 409, code: 'install_suspended', error: 'This install is suspended on GitHub.' };
    const limit = await repoLimit(owner);
    if ((await enabledCount(owner)) >= limit) {
      return {
        ok: false,
        status: 402,
        code: 'repo_limit',
        error: `Your plan scans up to ${limit} ${limit === 1 ? 'repository' : 'repositories'}. Switch one off first, or move to Enterprise.`,
      };
    }
  }
  await setReposEnabled([repo.repo_id], Boolean(enabled));
  if (!enabled) return { ok: true };
  await enqueueScan({ repoId: repo.repo_id, installationId: repo.installation_id, reason: 'chosen' });
  return { ok: true, queued: true };
}

/**
 * The import screen: switch scanning on for several repositories at once,
 * and queue a first scan of each. All of them or none: a selection past the
 * plan's limit is refused whole, so nothing is half-imported.
 *
 * @returns {Promise<{ ok: true, queued: number[] } | { ok: false, status: number, code: string, error: string }>}
 */
export async function importRepos(owner, repoIds) {
  const ids = [...new Set((repoIds ?? []).map(Number).filter(Number.isSafeInteger))];
  if (!ids.length) return { ok: false, status: 400, code: 'no_repos', error: 'Choose at least one repository.' };
  if (ids.length > 500) return { ok: false, status: 400, code: 'too_many', error: 'Choose at most 500 repositories at a time.' };
  const repos = await Promise.all(ids.map((id) => ownedRepo(owner, id)));
  if (repos.some((r) => !r)) return { ok: false, status: 404, code: 'repo_unknown', error: 'One of those repositories is not in your installs. Reload and try again.' };
  if (repos.some((r) => r.installation?.suspended_at)) return { ok: false, status: 409, code: 'install_suspended', error: 'One of those installs is suspended on GitHub.' };
  const fresh = repos.filter((r) => !r.enabled);
  const limit = await repoLimit(owner);
  const room = limit - (await enabledCount(owner));
  if (fresh.length > room) {
    return {
      ok: false,
      status: 402,
      code: 'repo_limit',
      error: `Your plan scans up to ${limit} ${limit === 1 ? 'repository' : 'repositories'}${room > 0 ? `; ${room} more fit` : ', and none are left'}. Choose fewer, or move to Enterprise.`,
    };
  }
  if (fresh.length) await setReposEnabled(fresh.map((r) => r.repo_id), true);
  for (const r of fresh) await enqueueScan({ repoId: r.repo_id, installationId: r.installation_id, reason: 'chosen' });
  return { ok: true, queued: fresh.map((r) => r.repo_id) };
}

// A repository is not rescanned on request more often than this.
export const RESCAN_AFTER_MS = 2 * 60_000;

/** The owner asks for a fresh scan of one repository they scan. */
export async function rescanRepo(owner, repoId, { now = Date.now() } = {}) {
  const repo = await ownedRepo(owner, repoId);
  if (!repo) return { ok: false, status: 404, code: 'repo_unknown', error: 'That repository is not in your installs.' };
  if (!repo.enabled) return { ok: false, status: 409, code: 'repo_off', error: 'Switch scanning on for this repository first.' };
  const last = Date.parse(repo.last_scan_at ?? '') || 0;
  if (now - last < RESCAN_AFTER_MS) return { ok: false, status: 429, code: 'too_soon', error: 'It was scanned moments ago. Try again in a couple of minutes.' };
  await enqueueScan({ repoId: repo.repo_id, installationId: repo.installation_id, reason: 'rescan' });
  return { ok: true, queued: true };
}

export default { importRepos, applyPlan, linkInstallation, listInstallRepos, repoLimit, setRepoScanning, rescanRepo, RESCAN_AFTER_MS };
