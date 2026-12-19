/**
 * Triage decisions: validation, which decision applies where, and what they
 * do to a dependency check, My dependencies rows and the OpenVEX export.
 *
 *   node test/decisions.mjs
 */
process.env.MONGODB_URI = '';
process.env.DISK_CACHE_DIR = (await import('node:fs')).mkdtempSync(
  (await import('node:path')).join((await import('node:os')).tmpdir(), 'cvefeed-decisions-'),
);

import assert from 'node:assert/strict';

const {
  validateDecision, decisionIndex, applyToCheck, applyToFeed, toOpenVex, purlFor, closes, fromRow, RISK_MAX_DAYS,
} = await import('../src/lib/decisions.js');

let pass = 0;
let fail = 0;
const check = (name, fn) => {
  try {
    fn();
    pass++;
    console.log(`PASS  ${name}`);
  } catch (error) {
    fail++;
    console.log(`FAIL  ${name}  ${error.message}`);
  }
};

const now = new Date('2026-12-19T12:00:00Z');
const base = { advisory: 'cve-2021-44228', ecosystem: 'Maven', package: 'org.apache.logging.log4j:log4j-core' };

/* ---------- validation ---------- */

check('"not affected" without a justification is refused', () => {
  const r = validateDecision({ ...base, status: 'not_affected' }, now);
  assert.equal(r.ok, false);
  assert.equal(r.code, 'justification_required');
});
check('"not affected" with a justification is accepted, advisory upper-cased, project defaults to all', () => {
  const r = validateDecision({ ...base, status: 'not_affected', justification: 'vulnerable_code_not_in_execute_path' }, now);
  assert.equal(r.ok, true);
  assert.equal(r.value.advisory, 'CVE-2021-44228');
  assert.equal(r.value.project, '*');
  assert.equal(r.value.expiresAt, null);
});
check('a justification on any other status is refused', () => {
  assert.equal(validateDecision({ ...base, status: 'fixed', justification: 'component_not_present' }, now).ok, false);
});
check('accepting a risk needs a note', () => {
  assert.equal(validateDecision({ ...base, status: 'risk_accepted' }, now).code, 'note_required');
});
check('an accepted risk defaults to 90 days and is capped', () => {
  const r = validateDecision({ ...base, status: 'risk_accepted', note: 'WAF rule in place' }, now);
  assert.equal(r.value.expiresAt, '2027-03-19T12:00:00.000Z');
  const tooLong = new Date(now.getTime() + (RISK_MAX_DAYS + 1) * 86_400_000).toISOString();
  assert.equal(validateDecision({ ...base, status: 'risk_accepted', note: 'x', expiresAt: tooLong }, now).ok, false);
  assert.equal(validateDecision({ ...base, status: 'risk_accepted', note: 'x', expiresAt: '2020-01-01' }, now).ok, false);
});
check('only an accepted risk has an end date', () => {
  assert.equal(validateDecision({ ...base, status: 'affected', expiresAt: '2027-01-01' }, now).ok, false);
});
check('malformed advisories and missing packages are refused', () => {
  assert.equal(validateDecision({ ...base, advisory: 'x', status: 'fixed' }, now).ok, false);
  assert.equal(validateDecision({ advisory: 'CVE-2024-1234', status: 'fixed' }, now).ok, false);
  assert.equal(validateDecision({ ...base, status: 'ignored' }, now).ok, false);
});

/* ---------- which decision applies ---------- */

const rows = [
  { id: 'a', project: '*', advisory: 'CVE-2021-44228', ecosystem: 'Maven', package: base.package, status: 'not_affected', justification: 'component_not_present', updated_at: '2026-12-01' },
  { id: 'b', project: 'api', advisory: 'CVE-2021-44228', ecosystem: 'Maven', package: base.package, status: 'affected', updated_at: '2026-12-02' },
  { id: 'c', project: 'web', advisory: 'GHSA-JFH8-C2JP-5V3Q', ecosystem: 'Maven', package: base.package, status: 'risk_accepted', note: 'x', expires_at: '2026-12-01T00:00:00Z', updated_at: '2026-11-01' },
  { id: 'd', project: 'web', advisory: 'GHSA-AAAA-BBBB-CCCC', ecosystem: 'npm', package: 'lodash', status: 'risk_accepted', note: 'x', expires_at: '2027-01-01T00:00:00Z', updated_at: '2026-11-01' },
];
const index = decisionIndex(rows, now);

check('an exact project decision wins over the all-projects one', () => {
  assert.equal(index.lookup('api', ['CVE-2021-44228'], 'Maven', base.package).id, 'b');
  assert.equal(index.lookup('batch', ['CVE-2021-44228'], 'Maven', base.package).id, 'a');
});
check('a decision recorded against an alias applies to the finding', () => {
  assert.equal(index.lookup('web', ['CVE-2021-44228', 'GHSA-JFH8-C2JP-5V3Q'], 'Maven', base.package).id, 'c');
});
check('an expired accepted risk is open again', () => {
  const d = index.lookup('web', ['GHSA-JFH8-C2JP-5V3Q'], 'Maven', base.package);
  assert.equal(d.expired, true);
  assert.equal(closes(d), false);
  assert.equal(closes(index.lookup('web', ['GHSA-AAAA-BBBB-CCCC'], 'npm', 'lodash')), true);
});
check('a decision is for one package: same advisory, other package, stays open', () => {
  assert.equal(index.lookup('api', ['CVE-2021-44228'], 'Maven', 'org.apache.logging.log4j:log4j-api'), null);
});

/* ---------- applied to a check ---------- */

check('a check counts only open findings, so a decision unblocks a gate', () => {
  const result = {
    packages: [
      { ecosystem: 'Maven', package: base.package, version: '2.14.1', vulnerabilities: [{ id: 'CVE-2021-44228' }, { id: 'CVE-2021-45046' }] },
      { ecosystem: 'npm', package: 'lodash', version: '4.17.15', vulnerabilities: [{ id: 'CVE-2020-8203', osvId: 'GHSA-AAAA-BBBB-CCCC' }] },
    ],
  };
  const out = applyToCheck(result, index, 'web');
  assert.deepEqual(out.decisions, { open: 1, closed: 2 });
  assert.equal(out.packages[0].vulnerabilities[0].decision.status, 'not_affected');
  assert.equal(out.packages[0].vulnerabilities[0].decision.allProjects, true);
  assert.equal(out.packages[0].vulnerabilities[1].decision, undefined);
  assert.equal(result.packages[0].vulnerabilities[0].decision, undefined, 'input untouched');
});

/* ---------- applied to My dependencies ---------- */

check('a feed row is closed only when every place it lands is closed', () => {
  const items = [
    {
      id: 'CVE-2021-44228',
      cveId: 'CVE-2021-44228',
      affects: [
        { project: 'api', ecosystem: 'Maven', package: base.package },
        { project: 'batch', ecosystem: 'Maven', package: base.package },
      ],
    },
    { id: 'CVE-2020-8203', ghsaId: 'GHSA-AAAA-BBBB-CCCC', affects: [{ project: 'web', ecosystem: 'npm', package: 'lodash' }] },
  ];
  const [log4j, lodash] = applyToFeed(items, index);
  assert.equal(log4j.closed, false, 'api is decided "affected", which stays open');
  assert.equal(log4j.openAffects, 1);
  assert.equal(log4j.affects[1].decision.status, 'not_affected');
  assert.equal(lodash.closed, true);
});

/* ---------- OpenVEX ---------- */

check('OpenVEX: shape, statuses, risk accepted as affected with an action', () => {
  const doc = toOpenVex(rows.map((r) => fromRow(r, now)), { now, id: 'https://example.test/vex/1' });
  assert.equal(doc['@context'], 'https://openvex.dev/ns/v0.2.0');
  assert.equal(doc.version, 1);
  assert.equal(doc.statements.length, 3, 'the expired decision is left out');
  const accepted = doc.statements.find((s) => s.vulnerability.name === 'GHSA-AAAA-BBBB-CCCC');
  assert.equal(accepted.status, 'affected');
  assert.match(accepted.action_statement, /^Risk accepted until 2027-01-01/);
  const na = doc.statements.find((s) => s.status === 'not_affected');
  assert.equal(na.justification, 'component_not_present');
  assert.equal(na.products[0]['@id'], 'pkg:maven/org.apache.logging.log4j/log4j-core');
  for (const s of doc.statements) {
    assert.ok(['not_affected', 'affected', 'fixed', 'under_investigation'].includes(s.status));
    if (s.status === 'affected') assert.ok(s.action_statement, 'affected needs an action statement');
  }
});
check('purls for common ecosystems', () => {
  assert.equal(purlFor('npm', '@types/node'), 'pkg:npm/%40types/node');
  assert.equal(purlFor('PyPI', 'requests'), 'pkg:pypi/requests');
  assert.equal(purlFor('crates.io', 'zip'), 'pkg:cargo/zip');
  assert.equal(purlFor('Go', 'golang.org/x/net'), 'pkg:golang/golang.org/x/net');
  assert.equal(purlFor('Hackage', 'aeson'), 'Hackage:aeson');
});

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
