/**
 * What a GitHub webhook delivery means for us, decided without touching
 * anything: the signature check, and a plan of what to change. The route
 * carries the plan out. Kept pure so every event is tested rather than
 * trusted.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';

/**
 * Is X-Hub-Signature-256 the HMAC of exactly these bytes? Compared in constant
 * time, on the raw body: a body parsed and re-serialised would not match.
 */
export function verifySignature(rawBody, header, secret) {
  if (!secret || !Buffer.isBuffer(rawBody)) return false;
  const match = /^sha256=([0-9a-f]{64})$/i.exec(String(header ?? '').trim());
  if (!match) return false;
  const expected = createHmac('sha256', secret).update(rawBody).digest();
  const given = Buffer.from(match[1], 'hex');
  return given.length === expected.length && timingSafeEqual(given, expected);
}

const repoOf = (r) =>
  r && Number.isSafeInteger(Number(r.id)) && typeof r.full_name === 'string'
    ? { id: Number(r.id), full_name: r.full_name, private: r.private !== false, ...(r.default_branch ? { default_branch: r.default_branch } : {}) }
    : null;

const installOf = (inst) =>
  inst && Number.isSafeInteger(Number(inst.id))
    ? {
        installationId: Number(inst.id),
        login: inst.account?.login ?? 'unknown',
        type: inst.account?.type ?? inst.target_type ?? 'User',
        selection: inst.repository_selection === 'all' ? 'all' : 'selected',
        suspendedAt: inst.suspended_at ?? null,
      }
    : null;

/**
 * One delivery, as a list of steps:
 *   { do: 'upsert_install', install }
 *   { do: 'add_repos', installationId, repos }
 *   { do: 'remove_repos', installationId, repoIds }
 *   { do: 'delete_install', installationId }
 *   { do: 'suspend', installationId, at }   (at null: unsuspended)
 *   { do: 'push', installationId, repoId, commit, paths, complete }
 * An event we do not act on returns [].
 */
export function planEvent(event, payload) {
  const install = installOf(payload?.installation);
  if (!install) return [];
  const id = install.installationId;
  const action = payload?.action;

  if (event === 'installation') {
    if (action === 'deleted') return [{ do: 'delete_install', installationId: id }];
    if (action === 'suspend') return [{ do: 'suspend', installationId: id, at: install.suspendedAt ?? new Date().toISOString() }];
    if (action === 'unsuspend') return [{ do: 'suspend', installationId: id, at: null }];
    if (action === 'created' || action === 'new_permissions_accepted') {
      const repos = (payload.repositories ?? []).map(repoOf).filter(Boolean);
      return [{ do: 'upsert_install', install }, ...(repos.length ? [{ do: 'add_repos', installationId: id, repos }] : [])];
    }
    return [];
  }

  if (event === 'installation_repositories') {
    const added = (payload.repositories_added ?? []).map(repoOf).filter(Boolean);
    const removed = (payload.repositories_removed ?? []).map((r) => Number(r?.id)).filter(Number.isSafeInteger);
    return [
      { do: 'upsert_install', install },
      ...(added.length ? [{ do: 'add_repos', installationId: id, repos: added }] : []),
      ...(removed.length ? [{ do: 'remove_repos', installationId: id, repoIds: removed }] : []),
    ];
  }

  // A push to the default branch: the lockfiles may have changed. Branch
  // pushes, tags and deleted branches are not what the repository runs.
  if (event === 'push') {
    const repo = repoOf(payload.repository);
    const branch = payload.repository?.default_branch;
    if (!repo || !branch || payload.deleted || payload.ref !== `refs/heads/${branch}`) return [];
    const commits = Array.isArray(payload.commits) ? payload.commits : null;
    // GitHub lists at most 20 commits in a push; past that the paths are partial.
    const complete = Boolean(commits && commits.length < 20);
    const paths = complete ? [...new Set(commits.flatMap((c) => [...(c.added ?? []), ...(c.modified ?? []), ...(c.removed ?? [])]))] : [];
    return [{ do: 'push', installationId: id, repoId: repo.id, commit: String(payload.after ?? '').slice(0, 40), paths, complete }];
  }

  return [];
}

/**
 * Which of a batch of new repositories the app should start scanning by
 * itself: all of them when they all fit under the plan's limit, since the
 * person already chose them on GitHub; none when they do not, so the person
 * chooses on our page rather than the app choosing for them.
 *
 * @returns {Set<number>} ids to enable
 */
export function autoEnable(repos, { enabledCount = 0, limit = Infinity } = {}) {
  const room = Math.max(0, limit - enabledCount);
  return repos.length <= room ? new Set(repos.map((r) => r.id)) : new Set();
}

export default { verifySignature, planEvent, autoEnable };
