/**
 * What a dependency check leaves behind in its owner's history.
 *
 * The findings, and nothing that was not a finding: the lockfile is never
 * kept, and neither is the list of packages that came back clean - together
 * those would be an inventory of someone's private dependencies, which is not
 * what anyone asked us to remember. What is kept is what they came for: what
 * is vulnerable, how badly, and what to upgrade to.
 *
 * Pure functions, so the boundary is tested rather than assumed.
 */

export const SCAN_SOURCES = ['web', 'cli', 'action', 'api'];

// Past this, the per-advisory detail is dropped and the row says so. The
// worklist (patchFirst, upgrades) is always kept: it is the useful part and is
// small by construction.
export const MAX_RESULT_BYTES = 400_000;

/**
 * Where did this check come from? The client says so in X-Cvefeed-Source;
 * anything unrecognised is recorded as plain API use rather than trusted.
 * A session token can only have come from the website.
 */
export function scanSource(req, principal) {
  if (principal?.kind === 'user') return 'web';
  const claimed = String(req.get?.('x-cvefeed-source') ?? '').trim().toLowerCase();
  if (claimed === 'cli' || claimed === 'action') return claimed;
  return 'api';
}

/** CI systems a client may say it ran in; anything else is dropped. */
export const CI_PROVIDERS = ['github', 'gitlab', 'bitbucket', 'azure', 'circleci', 'jenkins', 'buildkite', 'git'];

const oneLine = (v, max) =>
  typeof v === 'string' ? v.replace(/[\p{Cc}\p{Cf}]/gu, '').trim().slice(0, max) : '';

/**
 * Where a CI run came from, as the client read it from its environment:
 * provider, repository, branch, commit and a link to the run. All of it is the
 * caller's claim about their own build, shown back to them alone, so it is
 * validated for shape rather than trusted - and dropped field by field when a
 * field does not fit, never allowed to fail the check.
 *
 * @returns {null | { provider: string, repo?: string, ref?: string, commit?: string, runUrl?: string }}
 */
export function scanCi(body) {
  const ci = body?.ci;
  if (!ci || typeof ci !== 'object' || Array.isArray(ci)) return null;
  const provider = oneLine(ci.provider, 20).toLowerCase();
  if (!CI_PROVIDERS.includes(provider)) return null;

  const out = { provider };
  const repo = oneLine(ci.repo, 140);
  // Path segments of a forge address: no empty ones, and none that are only dots.
  if (/^[\w.-]+(\/[\w.-]+){1,4}$/.test(repo) && !repo.split('/').some((seg) => /^\.+$/.test(seg))) out.repo = repo;
  const ref = oneLine(ci.ref, 160).replace(/^refs\/(heads|tags)\//, '');
  if (ref && /^[\w./@+-]+$/.test(ref)) out.ref = ref;
  const commit = oneLine(ci.commit, 64).toLowerCase();
  if (/^[0-9a-f]{7,64}$/.test(commit)) out.commit = commit;
  const runUrl = oneLine(ci.runUrl, 400);
  try {
    const u = new URL(runUrl);
    if (u.protocol === 'https:' && !u.username && !u.password) out.runUrl = u.toString();
  } catch {
    /* no link, or not one worth keeping */
  }
  return out;
}

/** A short, human label: the file name the client sent, else the format, else nothing. */
export function scanLabel(body, manifest) {
  const sent = typeof body?.label === 'string' ? body.label : typeof body?.manifestType === 'string' ? body.manifestType : '';
  const clean = sent.replace(/[\p{Cc}\p{Cf}]/gu, ' ').replace(/\s+/g, ' ').trim().slice(0, 120);
  return clean || scanCi(body)?.repo || manifest?.format || null;
}

/**
 * The stored shape of one result.
 *
 * @returns {{ row: object, truncated: boolean }}
 */
export function scanRecord(result, { manifest, onlyExploitable = false, ci = null } = {}) {
  const kept = {
    ...(manifest ? { manifest } : {}),
    // Which repository, branch and commit a CI run checked, and its link.
    ...(ci ? { ci } : {}),
    // So a reopened scan says it was filtered, rather than looking cleaner
    // than the lockfile was.
    ...(onlyExploitable ? { onlyExploitable: true } : {}),
    ...(result.rejected?.length ? { rejected: result.rejected.slice(0, 50) } : {}),
    checked: result.checked ?? 0,
    ecosystems: result.ecosystems ?? [],
    vulnerablePackages: result.vulnerablePackages ?? 0,
    advisories: result.advisories ?? 0,
    withKnownExploit: result.withKnownExploit ?? 0,
    cleanPackages: result.cleanPackages ?? 0,
    ...(result.notExploitable?.length ? { notExploitable: result.notExploitable } : {}),
    ...(result.unknownPackages ? { unknownPackages: result.unknownPackages } : {}),
    ...(result.patchFirst?.length ? { patchFirst: result.patchFirst } : {}),
    ...(result.upgrades?.length ? { upgrades: result.upgrades } : {}),
    packages: result.packages ?? [],
    ...(result.osv ? { osv: { ok: result.osv.ok, ...(result.osv.error ? { error: result.osv.error } : {}) } } : {}),
    // Deliberately absent: `clean` (the clean packages by name) and anything
    // else from the request body beyond the validated `ci` above.
  };

  let truncated = false;
  if (Buffer.byteLength(JSON.stringify(kept)) > MAX_RESULT_BYTES) {
    // Keep each package and its advisory ids, drop the prose.
    kept.packages = kept.packages.map((p) => ({
      ...p,
      vulnerabilities: (p.vulnerabilities ?? []).map((v) => ({
        id: v.id,
        severity: v.severity,
        cvss: v.cvss,
        knownExploited: v.knownExploited,
        ...(v.exploitation ? { exploitation: { maturity: v.exploitation.maturity, evidence: v.exploitation.evidence } } : {}),
        fixedIn: v.fixedIn,
      })),
    }));
    truncated = true;
    if (Buffer.byteLength(JSON.stringify(kept)) > MAX_RESULT_BYTES) kept.packages = [];
  }

  return {
    truncated,
    row: {
      manifestFormat: manifest?.format ?? null,
      ecosystems: kept.ecosystems,
      checked: kept.checked,
      // Vulnerable packages hidden by "only exploitable" are still vulnerable:
      // the history row must never read cleaner than the lockfile was.
      vulnerable: kept.vulnerablePackages + (kept.notExploitable?.length ?? 0),
      advisories: kept.advisories,
      withExploit: kept.withKnownExploit,
      osvOk: result.osv?.ok !== false,
      truncated,
      result: { ...kept, ...(truncated ? { truncated: true } : {}) },
    },
  };
}

const SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);
const MATURITIES = new Set(['observed', 'weaponized', 'public-exploit', 'proof-of-concept']);

/**
 * Every finding across a set of stored scans, in a compact shape a dashboard
 * can work from without downloading each result.
 *
 * A finding is one advisory on one package (`ecosystem:package|advisory`),
 * whatever version it was found at: upgrading to a version that is still
 * affected does not fix it. Each scan lists the findings it saw, by index
 * into `findings`, with the version it saw each at.
 *
 * What a scan could not see is said, never guessed: a scan filtered to
 * exploitable findings is marked, and so is one trimmed so far that nothing
 * is left to compare.
 *
 * @param {Array<{id: string, result?: object}>} rows
 * @returns {{ scans: Array<{id: string, seen: Array<[number, string]>, onlyExploitable?: true, blind?: true}>, findings: object[] }}
 */
export function findingsIndex(rows) {
  const findings = [];
  const at = new Map();
  const text = (v, n) => (typeof v === 'string' ? v.slice(0, n) : undefined);

  const scans = (rows ?? []).map((row) => {
    const result = row?.result ?? {};
    const seen = new Map();
    for (const pkg of Array.isArray(result.packages) ? result.packages : []) {
      if (!pkg || typeof pkg.package !== 'string') continue;
      for (const v of Array.isArray(pkg.vulnerabilities) ? pkg.vulnerabilities : []) {
        if (!v || typeof v.id !== 'string') continue;
        const key = `${pkg.ecosystem ?? ''}:${pkg.package}|${v.id}`;
        let i = at.get(key);
        if (i === undefined) {
          i = findings.length;
          at.set(key, i);
          findings.push({ key, ecosystem: pkg.ecosystem ?? null, package: pkg.package, id: v.id });
        }
        // Rows come newest first, so the first sight of each field is the
        // freshest; a trimmed scan only fills what is still missing.
        const f = findings[i];
        const severity = String(v.severity ?? '').toLowerCase();
        f.severity ??= SEVERITIES.has(severity) ? severity : undefined;
        f.cvss ??= Number.isFinite(v.cvss) ? v.cvss : undefined;
        f.summary ??= text(v.summary, 240);
        f.fixedIn ??= Array.isArray(v.fixedIn) && v.fixedIn.length ? v.fixedIn.slice(0, 5).map(String) : undefined;
        if (v.knownExploited) f.knownExploited = true;
        const maturity = v.exploitation?.maturity;
        if (MATURITIES.has(maturity) && !f.maturity) f.maturity = maturity;
        if (!seen.has(i)) seen.set(i, String(pkg.version ?? ''));
      }
    }
    return {
      id: row.id,
      seen: [...seen.entries()],
      ...(result.onlyExploitable ? { onlyExploitable: true } : {}),
      ...(result.truncated && !(result.packages ?? []).length && (row.vulnerable ?? result.vulnerablePackages ?? 0) > 0 ? { blind: true } : {}),
    };
  });

  // Drop the empty fields, so the payload carries only what is known.
  for (const f of findings) for (const k of Object.keys(f)) if (f[k] === undefined) delete f[k];
  return { scans, findings };
}

export default { SCAN_SOURCES, CI_PROVIDERS, MAX_RESULT_BYTES, scanSource, scanLabel, scanCi, scanRecord, findingsIndex };
