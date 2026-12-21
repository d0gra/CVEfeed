/**
 * Scanning one repository the app was given: find its lockfiles at the head
 * of the default branch, read each one in memory, check it, and file the
 * findings under the install's owner as one project per lockfile.
 *
 * Projects are named `owner/repo/path/to/lockfile`, as the GitHub Action
 * names them, so a repository checked both ways is one project, not two.
 * The lockfile itself is never kept, as with every other way in.
 */
import config from '../../config.js';
import { MANIFEST_TYPES, describeManifest, parseManifest } from '../manifests.js';
import { sweepDependencies } from '../../deps.js';
import { inventoryPackages, scanCi, scanRecord } from '../scanHistory.js';
import { recordScan } from '../supabaseAdmin.js';
import { keepsInventory } from '../inventorySetting.js';
import { githubRequest, installationToken } from './appAuth.js';

// Directories whose lockfiles are not the project's own: installed copies,
// vendored code and test fixtures.
const SKIP_DIRS = new Set(['node_modules', 'vendor', 'bower_components', 'jspm_packages', 'third_party', 'fixtures', '__fixtures__', 'testdata']);
const NPM_EXACT = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml']);

const dirOf = (path) => (path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '');
const baseOf = (path) => path.slice(path.lastIndexOf('/') + 1);

/**
 * Which files in a git tree are lockfiles worth checking.
 *
 * A package.json is dropped wherever an npm lockfile sits beside it or in a
 * directory above it: the lockfile already says exactly what is installed,
 * and the package.json would only repeat it as ranges.
 *
 * @param entries git tree entries: { path, type, size, sha }
 * @returns {{ files: Array<{path, sha, size, type}>, skipped: Array<{path, reason}> }}
 */
export function findLockfiles(entries, { max = config.githubMaxLockfiles, maxBytes = config.depsMaxManifestBytes } = {}) {
  const candidates = [];
  for (const e of entries ?? []) {
    if (e?.type !== 'blob' || typeof e.path !== 'string') continue;
    const name = baseOf(e.path);
    if (!MANIFEST_TYPES[name]) continue;
    const dirs = e.path.split('/').slice(0, -1);
    if (dirs.some((d) => SKIP_DIRS.has(d) || d.startsWith('.'))) continue;
    candidates.push({ path: e.path, sha: e.sha, size: Number(e.size) || 0, type: name });
  }

  const npmLockDirs = new Set(candidates.filter((c) => NPM_EXACT.has(c.type)).map((c) => dirOf(c.path)));
  const coveredByLock = (dir) => {
    for (let d = dir; ; d = dirOf(d)) {
      if (npmLockDirs.has(d)) return true;
      if (d === '') return false;
    }
  };

  const skipped = [];
  const kept = [];
  for (const c of candidates) {
    if (c.type === 'package.json' && coveredByLock(dirOf(c.path))) continue;
    if (c.size > maxBytes) {
      skipped.push({ path: c.path, reason: `larger than ${Math.round(maxBytes / 1024)} KB` });
      continue;
    }
    kept.push(c);
  }

  // Nearest the root first: in a monorepo those are the ones that matter most.
  kept.sort((a, b) => a.path.split('/').length - b.path.split('/').length || a.path.localeCompare(b.path));
  for (const c of kept.slice(max)) skipped.push({ path: c.path, reason: `more than ${max} lockfiles in the repository` });
  return { files: kept.slice(0, max), skipped };
}

/**
 * Does a push that changed these paths need a rescan? Only if it touched a
 * lockfile or manifest we read: a push of code alone changes no findings.
 */
export function touchesLockfile(paths) {
  return (paths ?? []).some((p) => typeof p === 'string' && Boolean(MANIFEST_TYPES[baseOf(p)]));
}

/** The project name for one lockfile: owner/repo/path, at most 120 characters. */
export function projectLabel(fullName, path) {
  const label = `${fullName}/${path}`;
  return label.length <= 120 ? label : `…${label.slice(label.length - 119)}`;
}

const encPath = (fullName) => fullName.split('/').map(encodeURIComponent).join('/');

/** A scan the app could not do now but may on a later try (GitHub or OSV down). */
export class RetryableScanError extends Error {}

/**
 * Check one repository at the head of its default branch.
 *
 * Every outside call is injectable so the whole path is tested without a
 * network: `gh` for GitHub, `sweep` for the advisory lookup, `record` for
 * the history write.
 *
 * @returns {Promise<{ fullName, branch, commit, lockfiles: string[], scans: string[], skipped: object[], empty?: true }>}
 */
export async function scanRepository(
  { repoId, installationId, owner },
  {
    gh = githubRequest,
    token = installationToken,
    sweep = sweepDependencies,
    record = recordForOwner,
    progress = () => {},
  } = {},
) {
  // Progress is for the page watching the scan; it never stops the scan.
  const report = (p) => Promise.resolve().then(() => progress(p)).catch(() => {});
  const auth = await token(installationId);
  const call = (path, opts = {}) =>
    gh(path, { token: auth, ...opts }).catch((error) => {
      // 5xx and rate limits are worth another try; 404 and 403 mean the
      // repository went away or the install lost it, which a retry will not fix.
      if (!error.status || error.status >= 500 || error.status === 429) throw new RetryableScanError(error.message);
      throw error;
    });

  await report({ stage: 'reading' });
  const repo = await call(`/repositories/${encodeURIComponent(repoId)}`);
  const fullName = repo.full_name;
  const branch = repo.default_branch;

  let commit;
  try {
    commit = String(await call(`/repos/${encPath(fullName)}/commits/${encodeURIComponent(branch)}`, { raw: true, accept: 'application/vnd.github.sha' })).trim();
  } catch (error) {
    // 409: an empty repository has no commits to read.
    if (error.status === 409) return { fullName, branch, commit: null, lockfiles: [], scans: [], skipped: [], empty: true };
    throw error;
  }

  let tree = await call(`/repos/${encPath(fullName)}/git/trees/${commit}?recursive=1`);
  // Too big to list whole: GitHub cuts it short. The root is still worth reading.
  if (tree.truncated) tree = await call(`/repos/${encPath(fullName)}/git/trees/${commit}`);
  const { files, skipped } = findLockfiles(tree.tree);
  await report({ stage: 'found', lockfiles: files.map((f) => f.path).slice(0, 25), commit: String(commit).slice(0, 12) });

  const scans = [];
  for (const [n, file] of files.entries()) {
    await report({ stage: 'checking', file: file.path, done: n, total: files.length });
    const text = await call(`/repos/${encPath(fullName)}/git/blobs/${file.sha}`, { raw: true });
    const parsed = parseManifest(text, { type: file.type, max: config.depsMaxPackages });
    if (parsed.error || !parsed.packages.length) {
      skipped.push({ path: file.path, reason: parsed.error ? parsed.error.slice(0, 160) : 'no packages with versions' });
      continue;
    }
    await report({ stage: 'checking', file: file.path, done: n, total: files.length, packages: parsed.packages.length });
    const manifest = describeManifest(parsed, { max: config.depsMaxPackages });
    const result = await sweep({ packages: parsed.packages, onlyExploitable: false, includeClean: false, tool: parsed.tool });
    // An advisory source that could not be reached is a failed check, never a clean one.
    if (result.error && !result.packages) throw new RetryableScanError(`advisory lookup failed: ${result.error}`);

    const ci = scanCi({
      ci: { provider: 'github', repo: fullName, ref: branch, commit, runUrl: `${config.githubWebUrl}/${fullName}/blob/${commit}/${file.path}` },
    });
    const id = await record(owner, { result, manifest, ci, label: projectLabel(fullName, file.path), coordinates: parsed.packages });
    if (id) scans.push(id);
  }

  return { fullName, branch, commit, lockfiles: files.map((f) => f.path), scans, skipped };
}

/** File one lockfile's findings under the owner, with the package list if they keep an inventory. */
async function recordForOwner(owner, { result, manifest, ci, label, coordinates }) {
  const { row } = scanRecord(result, { manifest, ci });
  const packages = (await keepsInventory(owner)) ? inventoryPackages(coordinates) : null;
  return recordScan({
    ...row,
    ...(packages?.length ? { packages } : {}),
    owner,
    keyId: null,
    source: 'app',
    label,
    keep: config.scanHistoryKeep,
  });
}

export default { touchesLockfile, findLockfiles, projectLabel, scanRepository, RetryableScanError };
