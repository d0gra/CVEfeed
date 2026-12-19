/**
 * Triage decisions on findings: "not affected", "risk accepted" and the rest.
 *
 * A finding is one advisory on one package in one project, and a decision is
 * keyed the same way. A decision for project '*' covers every project of the
 * account; an exact project decision wins over it.
 *
 * Statuses are OpenVEX's four - not_affected, affected, fixed,
 * under_investigation - plus risk_accepted, which always ends: an accepted
 * risk that never came back up for review would be a finding quietly lost.
 *
 * Three of them close a finding: not_affected, fixed and an unexpired
 * risk_accepted. Closed findings leave the default views and stop counting
 * against a CI gate; affected and under_investigation stay open, labelled.
 */

export const STATUSES = ['not_affected', 'affected', 'fixed', 'under_investigation', 'risk_accepted'];
export const JUSTIFICATIONS = [
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist',
];
export const CLOSING = new Set(['not_affected', 'fixed', 'risk_accepted']);
export const ALL_PROJECTS = '*';
export const RISK_DEFAULT_DAYS = 90;
export const RISK_MAX_DAYS = 365;
const DAY = 86_400_000;

const ADVISORY = /^[A-Z0-9][A-Z0-9._:-]{2,80}$/;

/** The key a decision and a finding share. */
export const decisionKey = (project, advisory, ecosystem, pkg) =>
  [project, String(advisory).toUpperCase(), String(ecosystem), String(pkg)].join('\u0000');

/**
 * Check and normalise a decision someone sent. Returns `{ ok, value }` or
 * `{ ok: false, error, code }`. `now` is injectable for tests.
 */
export function validateDecision(body, now = new Date()) {
  const fail = (error, code = 'decision_invalid') => ({ ok: false, error, code });
  const b = body && typeof body === 'object' ? body : {};
  const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');

  const project = str(b.project, 200) || ALL_PROJECTS;
  const advisory = str(b.advisory, 81).toUpperCase();
  const ecosystem = str(b.ecosystem, 40);
  const pkg = str(b.package, 300);
  const status = str(b.status, 40);
  const justification = str(b.justification, 80) || null;
  const note = typeof b.note === 'string' && b.note.trim() ? b.note.trim().slice(0, 2000) : null;

  if (!ADVISORY.test(advisory)) return fail('advisory must be an advisory id such as CVE-2024-1234 or GHSA-xxxx-xxxx-xxxx.');
  if (!ecosystem || !pkg) return fail('ecosystem and package are required: a decision is about one package.');
  if (!STATUSES.includes(status)) return fail(`status must be one of: ${STATUSES.join(', ')}.`);
  if (status === 'not_affected' && !JUSTIFICATIONS.includes(justification ?? '')) {
    return fail(`"not affected" needs a justification: one of ${JUSTIFICATIONS.join(', ')}.`, 'justification_required');
  }
  if (status !== 'not_affected' && justification) return fail('A justification only goes with "not affected".');

  let expiresAt = null;
  if (status === 'risk_accepted') {
    if (!note) return fail('Accepting a risk needs a note saying why.', 'note_required');
    if (b.expiresAt === undefined || b.expiresAt === null || b.expiresAt === '') {
      expiresAt = new Date(now.getTime() + RISK_DEFAULT_DAYS * DAY);
    } else {
      const at = new Date(b.expiresAt);
      if (Number.isNaN(at.getTime())) return fail('expiresAt must be a date.');
      if (at.getTime() <= now.getTime()) return fail('expiresAt must be in the future.');
      if (at.getTime() > now.getTime() + RISK_MAX_DAYS * DAY) return fail(`An accepted risk can last at most ${RISK_MAX_DAYS} days.`);
      expiresAt = at;
    }
  } else if (b.expiresAt) {
    return fail('Only an accepted risk has an end date.');
  }

  return {
    ok: true,
    value: { project, advisory, ecosystem, package: pkg, status, justification, note, expiresAt: expiresAt?.toISOString() ?? null },
  };
}

/** A stored row as the API's shape. */
export const fromRow = (row, now = new Date()) => ({
  id: row.id,
  project: row.project,
  advisory: row.advisory,
  ecosystem: row.ecosystem,
  package: row.package,
  status: row.status,
  ...(row.justification ? { justification: row.justification } : {}),
  ...(row.note ? { note: row.note } : {}),
  ...(row.expires_at ? { expiresAt: row.expires_at, expired: Date.parse(row.expires_at) <= now.getTime() } : {}),
  updatedAt: row.updated_at,
});

/**
 * An index over an account's decisions: `lookup(project, ids, ecosystem, pkg)`
 * returns the decision that applies, or null. `ids` are every id the advisory
 * is known by (canonical id, CVE, GHSA, OSV id), so a decision recorded
 * against the GHSA still applies where the finding shows the CVE.
 */
export function decisionIndex(decisions = [], now = new Date()) {
  const map = new Map();
  for (const d of decisions) {
    const shaped = d.updatedAt !== undefined || d.expired !== undefined ? d : fromRow(d, now);
    map.set(decisionKey(shaped.project, shaped.advisory, shaped.ecosystem, shaped.package), shaped);
  }
  const lookup = (project, ids, ecosystem, pkg) => {
    const list = (Array.isArray(ids) ? ids : [ids]).filter(Boolean);
    for (const scope of [project, ALL_PROJECTS]) {
      if (scope == null) continue;
      for (const id of list) {
        const hit = map.get(decisionKey(scope, id, ecosystem, pkg));
        if (hit) return hit;
      }
    }
    return null;
  };
  return { size: map.size, lookup };
}

/** Whether a decision closes its finding right now. */
export const closes = (decision) => Boolean(decision && CLOSING.has(decision.status) && !decision.expired);

/** The compact form a finding carries. */
export const tag = (d) =>
  d
    ? {
        status: d.status,
        ...(d.justification ? { justification: d.justification } : {}),
        ...(d.expiresAt ? { expiresAt: d.expiresAt } : {}),
        ...(d.expired ? { expired: true } : {}),
        ...(d.project === ALL_PROJECTS ? { allProjects: true } : {}),
        id: d.id,
      }
    : undefined;

/** Every id an advisory row is known by. */
export const idsOf = (item) =>
  [...new Set([item.id, item.cveId, item.ghsaId, item.osvId, item.advisoryId].filter(Boolean).map((v) => String(v).toUpperCase()))];

/**
 * Apply decisions to a dependency check's result (deps.js shape): each
 * vulnerability gets `decision`, and `open` counts what is still open.
 * Returns a new result; the input is untouched.
 */
export function applyToCheck(result, index, project) {
  let open = 0;
  let closed = 0;
  const packages = (result.packages ?? []).map((pkg) => ({
    ...pkg,
    vulnerabilities: (pkg.vulnerabilities ?? []).map((v) => {
      const d = index.lookup(project, idsOf(v), pkg.ecosystem, pkg.package);
      if (closes(d)) closed += 1;
      else open += 1;
      return d ? { ...v, decision: tag(d) } : v;
    }),
  }));
  return { ...result, packages, decisions: { open, closed } };
}

/**
 * Apply decisions to My dependencies rows: each `affects` entry gets its
 * decision, and the row is `closed` when every place it lands is closed.
 */
export function applyToFeed(items, index) {
  return items.map((item) => {
    const ids = idsOf(item);
    let open = 0;
    const affects = (item.affects ?? []).map((a) => {
      const d = index.lookup(a.project, ids, a.ecosystem, a.package);
      if (!closes(d)) open += 1;
      return d ? { ...a, decision: tag(d) } : a;
    });
    return { ...item, affects, openAffects: open, closed: affects.length > 0 && open === 0 };
  });
}

/**
 * An OpenVEX 0.2.0 document for these decisions. Products are package URLs
 * where the ecosystem has a purl type, and the bare name otherwise.
 */
const PURL_TYPES = {
  npm: 'npm', pypi: 'pypi', go: 'golang', 'crates.io': 'cargo', maven: 'maven', nuget: 'nuget',
  rubygems: 'gem', packagist: 'composer', pub: 'pub', hex: 'hex', swifturl: 'swift',
};
export function purlFor(ecosystem, name) {
  const type = PURL_TYPES[String(ecosystem).toLowerCase()];
  if (!type) return `${ecosystem}:${name}`;
  if (type === 'maven' && name.includes(':')) {
    const [group, artifact] = name.split(':');
    return `pkg:maven/${encodeURIComponent(group)}/${encodeURIComponent(artifact)}`;
  }
  const encoded = name.startsWith('@') ? `%40${name.slice(1).split('/').map(encodeURIComponent).join('/')}` : name.split('/').map(encodeURIComponent).join('/');
  return `pkg:${type}/${encoded}`;
}

export function toOpenVex(decisions, { author = 'CVEfeed account', now = new Date(), id } = {}) {
  const statements = decisions
    .filter((d) => !d.expired)
    .map((d) => {
      // OpenVEX has no "risk accepted": it is "affected", with the reason and
      // its end date as the action statement.
      const status = d.status === 'risk_accepted' ? 'affected' : d.status;
      return {
        vulnerability: { name: d.advisory },
        products: [{ '@id': purlFor(d.ecosystem, d.package), ...(d.project !== ALL_PROJECTS ? { identifiers: { cvefeed_project: d.project } } : {}) }],
        status,
        ...(d.justification ? { justification: d.justification } : {}),
        ...(status === 'affected'
          ? {
              action_statement:
                d.status === 'risk_accepted'
                  ? `Risk accepted until ${d.expiresAt}: ${d.note ?? ''}`.trim()
                  : (d.note ?? 'Under remediation.'),
            }
          : d.note
            ? { status_notes: d.note }
            : {}),
        timestamp: d.updatedAt,
      };
    });
  return {
    '@context': 'https://openvex.dev/ns/v0.2.0',
    '@id': id ?? `https://cvefeed.dev/vex/${now.getTime()}`,
    author,
    timestamp: now.toISOString(),
    version: 1,
    statements,
  };
}

export default {
  STATUSES, JUSTIFICATIONS, CLOSING, ALL_PROJECTS, validateDecision, fromRow, decisionIndex, closes, tag, idsOf,
  applyToCheck, applyToFeed, toOpenVex, purlFor,
};
