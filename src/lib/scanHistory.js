/**
 * What a dependency check leaves behind in its owner's history.
 *
 * The findings: what is vulnerable, how badly, and what to upgrade to. The
 * lockfile is never kept. The full package list - an inventory of someone's
 * private dependencies - is kept only for an account that turned the
 * inventory on, in its own column (see inventoryPackages and inventoryIndex);
 * the result below never carries the clean packages either way.
 *
 * Pure functions, so the boundary is tested rather than assumed.
 */

export const SCAN_SOURCES = ['web', 'cli', 'action', 'api', 'app'];

// Past this, the per-advisory detail is dropped and the row says so. The
// worklist (patchFirst, upgrades, actions) is always kept: it is the useful part and is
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
    ...(result.actions?.length ? { actions: result.actions } : {}),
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
        ...(Number.isFinite(v.epssPercent) ? { epssPercent: v.epssPercent } : {}),
        ...(v.exploitation ? { exploitation: { maturity: v.exploitation.maturity, evidence: v.exploitation.evidence } } : {}),
        fixedIn: v.fixedIn,
      })),
    }));
    truncated = true;
    // Next to go is the detail of how each package gets in. Its route, the
    // direct dependencies above it and the command stay: they are the fix.
    if (Buffer.byteLength(JSON.stringify(kept)) > MAX_RESULT_BYTES) {
      kept.packages = kept.packages.map(({ parents, chain, blockedBy, fix, ...p }) => ({
        ...p,
        ...(fix?.command ? { fix: { command: fix.command } } : {}),
      }));
    }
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

const ROUTES = new Set(['direct', 'refresh', 'parent', 'go', 'nofix', 'unknown']);
/** Most further copies of one package, at other versions, listed per sighting. */
const MAX_COPIES = 4;

/**
 * How one vulnerable package got into one project, and what changes it there:
 * the part of a finding that differs between projects. Null when the scan
 * recorded none of it. Scans from before routes have only `direct` and `via`.
 */
function relationOf(pkg) {
  const text = (v, n) => (typeof v === 'string' && v ? v.slice(0, n) : undefined);
  const list = (v, n) => (Array.isArray(v) ? v.slice(0, n) : []);
  const relatives = (v, n) =>
    list(v, n)
      .map((r) => ({ name: text(r?.name, 214), version: text(r?.version, 100), range: text(r?.range, 100) }))
      .filter((r) => r.name);
  const roots = relatives(pkg.roots, 3);
  const blockedBy = relatives(pkg.blockedBy, 5);
  const chain = list(pkg.chain, 6).map((n) => text(n, 214)).filter(Boolean);
  const command = text(pkg.fix?.command, 600);
  const hint = text(pkg.fix?.hint, 600);
  const override = text(pkg.fix?.override?.text, 1000);
  const rel = {
    ...(ROUTES.has(pkg.route) ? { route: pkg.route } : {}),
    ...(typeof pkg.direct === 'boolean' ? { direct: pkg.direct } : {}),
    ...(pkg.direct === false && text(pkg.via, 214) ? { via: text(pkg.via, 214) } : {}),
    ...(chain.length ? { chain } : {}),
    ...(roots.length ? { roots } : {}),
    ...(blockedBy.length ? { blockedBy } : {}),
    ...(pkg.dev === true ? { dev: true } : {}),
    ...(pkg.routeInferred === true ? { inferred: true } : {}),
    ...(text(pkg.tool, 20) ? { tool: text(pkg.tool, 20) } : {}),
    // The one version that clears every advisory on the package.
    ...(pkg.route && text(pkg.upgradeTo, 100) ? { to: text(pkg.upgradeTo, 100) } : {}),
    ...(command ? { command } : {}),
    ...(hint ? { hint } : {}),
    ...(override ? { override: { file: text(pkg.fix.override.file, 60), text: override } } : {}),
  };
  return Object.keys(rel).length ? rel : null;
}

/**
 * Every finding across a set of stored scans, in a compact shape a dashboard
 * can work from without downloading each result.
 *
 * A finding is one advisory on one package (`ecosystem:package|advisory`),
 * whatever version it was found at: upgrading to a version that is still
 * affected does not fix it. Each scan lists the findings it saw, by index
 * into `findings`, with the version it saw each at.
 *
 * How a package gets into a project, and so what fixes it, is the project's
 * own: qs may be listed by one and pulled in by express in another. Each
 * sighting is [finding, version, relation?, copies?], `relation` an index
 * into `rels` (each distinct one listed once, however many scans saw it).
 * `copies` holds the package's other vulnerable versions in the same project,
 * as [version, relation?]. A finding's own `direct` and `via` stay a summary
 * over all projects: direct if any project lists it.
 *
 * What a scan could not see is said, never guessed: a scan filtered to
 * exploitable findings is marked, and so is one trimmed so far that nothing
 * is left to compare.
 *
 * @param {Array<{id: string, result?: object}>} rows
 * @returns {{ scans: Array<{id: string, seen: Array<[number, string, number?, Array?]>, onlyExploitable?: true, blind?: true}>, findings: object[], rels: object[] }}
 */
export function findingsIndex(rows) {
  const findings = [];
  const at = new Map();
  const rels = [];
  const relAt = new Map(); // the relation as JSON -> its index
  const text = (v, n) => (typeof v === 'string' ? v.slice(0, n) : undefined);
  const relIndex = (pkg) => {
    const rel = relationOf(pkg);
    if (!rel) return null;
    const key = JSON.stringify(rel);
    if (!relAt.has(key)) relAt.set(key, rels.push(rel) - 1);
    return relAt.get(key);
  };

  const scans = (rows ?? []).map((row) => {
    const result = row?.result ?? {};
    const seen = new Map();
    for (const pkg of Array.isArray(result.packages) ? result.packages : []) {
      if (!pkg || typeof pkg.package !== 'string') continue;
      let rel; // worked out once, and only for a package with a finding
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
        f.epss ??= Number.isFinite(v.epssPercent) ? v.epssPercent : undefined;
        // Direct if any project lists it itself; else what pulls it in.
        if (pkg.direct === true) {
          f.direct = true;
          delete f.via;
        } else if (pkg.direct === false && f.direct !== true) {
          f.direct = false;
          f.via ??= typeof pkg.via === 'string' ? pkg.via.slice(0, 120) : undefined;
        }
        const maturity = v.exploitation?.maturity;
        if (MATURITIES.has(maturity) && !f.maturity) f.maturity = maturity;
        const version = String(pkg.version ?? '');
        if (rel === undefined) rel = relIndex(pkg);
        const sighting = seen.get(i);
        if (!sighting) seen.set(i, rel === null ? [i, version] : [i, version, rel]);
        else if (sighting[1] !== version) {
          // Another vulnerable copy in the same project, with a fix of its own.
          const copies = (sighting[3] ??= []);
          if (sighting[2] === undefined) sighting[2] = null;
          if (copies.length < MAX_COPIES && !copies.some(([x]) => x === version)) copies.push(rel === null ? [version] : [version, rel]);
        }
      }
    }
    return {
      id: row.id,
      seen: [...seen.values()],
      ...(result.onlyExploitable ? { onlyExploitable: true } : {}),
      ...(result.truncated && !(result.packages ?? []).length && (row.vulnerable ?? result.vulnerablePackages ?? 0) > 0 ? { blind: true } : {}),
    };
  });

  // Drop the empty fields, so the payload carries only what is known.
  for (const f of findings) for (const k of Object.keys(f)) if (f[k] === undefined) delete f[k];
  return { scans, findings, rels };
}


/* ---------- the dependency inventory ---------- */

const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'];

/** Most packages one check keeps in its list: the manifest cap, with room. */
export const MAX_INVENTORY = 5000;

/** Bits of a kept package's fourth element. */
export const INV_APPROXIMATE = 1;
export const INV_DIRECT = 2;
export const INV_TRANSITIVE = 4;

/**
 * The package list a check keeps when its owner has the inventory on: each
 * package once, as [ecosystem, name, version, flags?, parent?]. `flags` says
 * whether the version was read from a range, and whether the project lists
 * the package itself or something else pulls it in; `parent` is the index in
 * this same list of the package that does. Nothing else from the lockfile.
 *
 * Lists kept before the relation was read have at most a fourth element of 1
 * (approximate), which still reads the same.
 */
export function inventoryPackages(coordinates) {
  const at = new Map(); // ecosystem\0name\0version -> index
  const out = [];
  const parents = []; // [index, parent key]
  const keyOf = (eco, name, version) => `${eco}\u0000${name}\u0000${version}`;
  for (const c of coordinates ?? []) {
    const ecosystem = typeof c?.ecosystem === 'string' ? c.ecosystem.slice(0, 40) : '';
    const name = typeof c?.name === 'string' ? c.name.slice(0, 214) : '';
    const version = typeof c?.version === 'string' ? c.version.slice(0, 100) : '';
    if (!ecosystem || !name || !version) continue;
    const key = keyOf(ecosystem, name, version);
    if (at.has(key)) continue;
    at.set(key, out.length);
    const flags = (c.approximate ? INV_APPROXIMATE : 0) | (c.direct === true ? INV_DIRECT : 0) | (c.direct === false ? INV_TRANSITIVE : 0);
    if (c.direct === false && typeof c.parent?.name === 'string' && typeof c.parent?.version === 'string') {
      parents.push([out.length, keyOf(ecosystem, c.parent.name.slice(0, 214), c.parent.version.slice(0, 100))]);
    }
    out.push(flags ? [ecosystem, name, version, flags] : [ecosystem, name, version]);
    if (out.length >= MAX_INVENTORY) break;
  }
  for (const [i, parentKey] of parents) {
    const j = at.get(parentKey);
    if (j !== undefined && j !== i) out[i][4] = j;
  }
  return out;
}

/** The dashboard's name for a scan's project, as the browser names it. */
export const projectName = (scan) => scan?.label || scan?.manifest_format || 'Pasted manifest';

/** How one kept package is in its project: { rel, via } - via runs from the direct dependency down. */
function relationIn(list, i) {
  const flags = Number(list[i]?.[3]) || 0;
  if (flags & INV_DIRECT) return { rel: 'direct', via: [] };
  if (!(flags & INV_TRANSITIVE)) return { rel: null, via: [] };
  const via = [];
  const seen = new Set([i]);
  let j = list[i][4];
  while (Number.isInteger(j) && list[j] && !seen.has(j) && via.length < 6) {
    seen.add(j);
    via.unshift(list[j][1]);
    if ((Number(list[j][3]) || 0) & INV_DIRECT) break;
    j = list[j][4];
  }
  // The nearest four are the ones that say most; a longer chain keeps its top.
  return { rel: 'transitive', via: via.length > 4 ? [via[0], '…', ...via.slice(-2)] : via };
}

/**
 * The newest kept list of each project, read once: the projects, and for
 * every package at a version, where it is used and how.
 *
 * @param rows newest first; only the first row per project is read.
 * @returns {{ projects: object[], uses: Map<string, Array<{p: number, rel: string|null, via: string[], approximate?: true}>>, rows: object[] }}
 *   `uses` is keyed `ecosystem\0name\0version`.
 */
export function readLists(rows) {
  const projects = [];
  const uses = new Map();
  const read = [];
  const taken = new Set();
  for (const row of rows ?? []) {
    if (!Array.isArray(row?.packages)) continue;
    const name = projectName(row);
    if (taken.has(name)) continue;
    taken.add(name);
    const p = projects.length;
    projects.push({ name, scanId: row.id, at: row.created_at, source: row.source ?? null, count: row.packages.length });
    read.push(row);
    row.packages.forEach((t, i) => {
      if (!Array.isArray(t) || t.length < 3) return;
      const key = `${t[0]}\u0000${t[1]}\u0000${t[2]}`;
      if (!uses.has(key)) uses.set(key, []);
      const how = relationIn(row.packages, i);
      uses.get(key).push({ p, ...how, ...((Number(t[3]) || 0) & INV_APPROXIMATE ? { approximate: true } : {}) });
    });
  }
  return { projects, uses, rows: read };
}

/**
 * Every dependency in use, from the newest kept list of each project.
 *
 * One row per package (ecosystem and name), with each version in use, the
 * projects using it and how (direct, or transitive and through what), and
 * what that project's check found against that version: exploitable,
 * vulnerable, or nothing known. Projects index into `projects`.
 *
 * @param {Array<{id: string, label?: string, manifest_format?: string, source?: string, created_at: string, packages?: any[], result?: object}>} rows
 *   newest first; only the first row per project is read.
 */
export function inventoryIndex(rows) {
  const { projects, uses, rows: read } = readLists(rows);

  // What each project's check found, by package and version.
  const found = projects.map(() => new Map());
  read.forEach((row, p) => {
    const result = row.result ?? {};
    for (const pkg of Array.isArray(result.packages) ? result.packages : []) {
      if (!pkg || typeof pkg.package !== 'string') continue;
      const vulns = Array.isArray(pkg.vulnerabilities) ? pkg.vulnerabilities : [];
      // As findingsIndex: known exploited, or exploit code at a known maturity.
      const exploit = vulns.some((v) => v?.knownExploited || MATURITIES.has(v?.exploitation?.maturity));
      const severity = SEVERITY_ORDER.find((sev) => vulns.some((v) => String(v?.severity ?? '').toLowerCase() === sev)) ?? null;
      found[p].set(`${pkg.ecosystem}\u0000${pkg.package}\u0000${pkg.version}`, {
        status: exploit ? 'exploitable' : 'vulnerable',
        advisories: vulns.length,
        ...(severity ? { severity } : {}),
        ...(typeof pkg.upgradeTo === 'string' ? { upgradeTo: pkg.upgradeTo } : {}),
      });
    }
    // Hidden by "only exploitable", but vulnerable all the same.
    for (const ref of Array.isArray(result.notExploitable) ? result.notExploitable : []) {
      const at = typeof ref === 'string' ? ref.lastIndexOf('@') : -1;
      if (at <= 0) continue;
      for (const eco of new Set(row.packages.map((t) => t?.[0]).filter(Boolean))) {
        const key = `${eco}\u0000${ref.slice(0, at)}\u0000${ref.slice(at + 1)}`;
        if (!found[p].has(key)) found[p].set(key, { status: 'vulnerable' });
      }
    }
  });

  const byPackage = new Map();
  for (const [key, list] of uses) {
    const [ecosystem, name, version] = key.split('\u0000');
    const pkgKey = `${ecosystem}\u0000${name}`;
    let entry = byPackage.get(pkgKey);
    if (!entry) {
      entry = { ecosystem, name, versions: [] };
      byPackage.set(pkgKey, entry);
    }
    const v = { version, projects: [], paths: [], status: 'clean' };
    for (const use of list) {
      v.projects.push(use.p);
      v.paths.push({ rel: use.rel, ...(use.via.length ? { via: use.via } : {}) });
      if (use.approximate) v.approximate = true;
      const hit = found[use.p].get(key);
      if (hit && (v.status === 'clean' || (v.status === 'vulnerable' && hit.status === 'exploitable'))) Object.assign(v, hit);
    }
    entry.versions.push(v);
  }

  const RANK = { exploitable: 0, vulnerable: 1, clean: 2 };
  const relOf = (versions) => {
    const rels = new Set(versions.flatMap((v) => v.paths.map((x) => x.rel)));
    return rels.has('direct') ? 'direct' : rels.has('transitive') ? 'transitive' : null;
  };
  const packages = [...byPackage.values()]
    .map((e) => {
      const versions = e.versions.sort((a, b) => RANK[a.status] - RANK[b.status] || b.projects.length - a.projects.length);
      return { ecosystem: e.ecosystem, name: e.name, status: versions[0].status, rel: relOf(versions), versions };
    })
    .sort((a, b) => RANK[a.status] - RANK[b.status] || a.name.localeCompare(b.name));

  return {
    projects,
    packages,
    totals: {
      packages: packages.length,
      exploitable: packages.filter((x) => x.status === 'exploitable').length,
      vulnerable: packages.filter((x) => x.status !== 'clean').length,
      drift: packages.filter((x) => x.versions.length > 1).length,
      direct: packages.filter((x) => x.rel === 'direct').length,
      transitive: packages.filter((x) => x.rel === 'transitive').length,
      unknownRelation: packages.filter((x) => x.rel === null).length,
    },
  };
}

export default { SCAN_SOURCES, CI_PROVIDERS, MAX_RESULT_BYTES, scanSource, scanLabel, scanCi, scanRecord, findingsIndex, inventoryPackages, inventoryIndex, readLists, projectName, MAX_INVENTORY };
