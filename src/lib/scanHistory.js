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

/** A short, human label: the file name the client sent, else the format, else nothing. */
export function scanLabel(body, manifest) {
  const sent = typeof body?.label === 'string' ? body.label : typeof body?.manifestType === 'string' ? body.manifestType : '';
  const clean = sent.replace(/[\p{Cc}\p{Cf}]/gu, ' ').replace(/\s+/g, ' ').trim().slice(0, 120);
  return clean || manifest?.format || null;
}

/**
 * The stored shape of one result.
 *
 * @returns {{ row: object, truncated: boolean }}
 */
export function scanRecord(result, { manifest, onlyExploitable = false } = {}) {
  const kept = {
    ...(manifest ? { manifest } : {}),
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
    // from the request body.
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

export default { SCAN_SOURCES, MAX_RESULT_BYTES, scanSource, scanLabel, scanRecord };
