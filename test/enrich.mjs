/**
 * The bulk enrichers: FIRST's EPSS file and CVE.org records (with CISA SSVC).
 *
 * Pure parsing and normalising, plus the store rule that a feed source's EPSS
 * copy only seeds a new record. No network, no database.
 *
 *   node test/enrich.mjs
 */
process.env.MONGODB_URI = '';
process.env.DISK_CACHE_DIR = (await import('node:fs')).mkdtempSync(
  (await import('node:path')).join((await import('node:os')).tmpdir(), 'cvefeed-enrich-'),
);

import assert from 'node:assert/strict';

const { parseEpss, parseHeader, toPercent } = await import('../src/sources/epss.js');
const { normalizeCveOrg, ssvcFrom, changesSince, recordUrl } = await import('../src/sources/cveorg.js');
const { upsertOp } = await import('../src/store/cveStore.js');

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
const collect = async (iter) => {
  const out = [];
  for await (const x of iter) out.push(x);
  return out;
};

/* ---------- EPSS ---------- */

const file = [
  '#model_version:v2025.03.14,score_date:2026-12-19T00:00:00+0000',
  'cve,epss,percentile',
  'CVE-2021-44228,0.94358,0.99957',
  'cve-2024-0001,0.00043,0.1',
  'CVE-bad,0.5,0.5',
  'CVE-2024-0002,not-a-number,0.5',
  'CVE-2024-0003,1.5,0.5',
  '',
];
const rows = await collect(parseEpss(file));

check('EPSS header gives the score date and model', () => {
  assert.deepEqual(rows[0], { header: { modelVersion: 'v2025.03.14', scoreDate: '2026-12-19' } });
  assert.equal(parseHeader('#score_date:2025-01-02T00:00:00+0000').scoreDate, '2025-01-02');
});
check('EPSS fractions become percentages', () => {
  assert.deepEqual(rows[1], { cveId: 'CVE-2021-44228', epss: 94.358, percentile: 99.957 });
  assert.equal(toPercent('0.00043'), 0.043);
});
check('EPSS ids are upper-cased', () => assert.equal(rows[2].cveId, 'CVE-2024-0001'));
check('EPSS skips malformed and out-of-range rows', () => assert.equal(rows.length, 3));

check('a feed source EPSS copy only seeds a new record', () => {
  const op = upsertOp({ key: 'cve:CVE-2024-1', cveId: 'CVE-2024-1', epss: 12.5, title: 'x' });
  assert.equal(op.updateOne.update.$set.epss, undefined);
  assert.equal(op.updateOne.update.$setOnInsert.epss, 12.5);
});

/* ---------- CVE.org ---------- */

const record = (adp = [], state = 'PUBLISHED') => ({
  dataType: 'CVE_RECORD',
  cveMetadata: {
    state,
    cveId: 'CVE-2021-44228',
    assignerShortName: 'apache',
    datePublished: '2021-12-10T00:00:00.000Z',
    dateUpdated: '2025-10-21T23:25:23.121Z',
  },
  containers: {
    cna: {
      title: 'Apache Log4j2 JNDI features do not protect against attacker controlled LDAP',
      descriptions: [{ lang: 'en', value: 'Apache Log4j2 <b>2.0-beta9</b> through 2.15.0 ...' }],
      affected: [
        { vendor: 'Apache Software Foundation', product: 'Apache Log4j2', versions: [{ version: '2.0-beta9', status: 'affected', lessThan: '2.15.0' }] },
        { vendor: 'n/a', product: 'n/a' },
      ],
    },
    adp,
  },
});
const cisaAdp = {
  providerMetadata: { shortName: 'CISA-ADP' },
  metrics: [
    { cvssV3_1: { baseScore: 10 } },
    {
      other: {
        type: 'ssvc',
        content: {
          options: [{ Exploitation: 'active' }, { Automatable: 'yes' }, { 'Technical Impact': 'total' }],
          version: '2.0.3',
          timestamp: '2025-02-04T14:25:34Z',
        },
      },
    },
  ],
};

check('SSVC is read from the CISA-ADP container', () => {
  assert.deepEqual(ssvcFrom(record([cisaAdp])), {
    exploitation: 'active', automatable: 'yes', technicalImpact: 'total', version: '2.0.3', timestamp: '2025-02-04T14:25:34Z',
  });
});
check('no CISA-ADP container means no SSVC', () => {
  assert.equal(ssvcFrom(record([{ providerMetadata: { shortName: 'CVE' }, metrics: [] }])), null);
  assert.equal(normalizeCveOrg(record()).set.ssvc, undefined);
});
check('unknown SSVC values are dropped, not guessed', () => {
  const odd = structuredClone(cisaAdp);
  odd.metrics[1].other.content.options = [{ Exploitation: 'maybe' }, { Automatable: 'no' }];
  assert.deepEqual(ssvcFrom(record([odd])), { automatable: 'no', version: '2.0.3', timestamp: '2025-02-04T14:25:34Z' });
});
check('the CNA record is kept beside the feed fields, never over them', () => {
  const { cveId, set } = normalizeCveOrg(record([cisaAdp]));
  assert.equal(cveId, 'CVE-2021-44228');
  assert.deepEqual(Object.keys(set).sort(), ['cna', 'ssvc']);
  assert.equal(set.cna.assigner, 'apache');
  assert.equal(set.cna.published, '2021-12-10T00:00:00.000Z');
  assert.ok(!set.cna.description.includes('<b>'), 'markup stripped');
  assert.equal(set.cna.affected.length, 1, 'n/a entries dropped');
  assert.equal(set.cna.affected[0].versions[0].lessThan, '2.15.0');
});
check('a rejected record says so', () => assert.equal(normalizeCveOrg(record([], 'REJECTED')).set.cna.state, 'REJECTED'));
check('a record without a CVE id is refused', () => assert.equal(normalizeCveOrg({ cveMetadata: { cveId: 'nope' } }), null));

check('record paths follow the List layout', () => {
  assert.equal(recordUrl('CVE-2021-44228'), 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2021/44xxx/CVE-2021-44228.json');
  assert.equal(recordUrl('CVE-2024-0999'), 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2024/0xxx/CVE-2024-0999.json');
  assert.equal(recordUrl('../etc/passwd'), null);
});

const log = [
  { fetchTime: '2026-12-19T12:00:00.000Z', new: [{ cveId: 'CVE-2026-0003', githubLink: 'https://evil.example/x.json' }], updated: [{ cveId: 'CVE-2026-0001' }] },
  { fetchTime: '2026-12-19T11:00:00.000Z', new: [], updated: [{ cveId: 'CVE-2026-0001' }, { cveId: 'CVE-2026-0002' }] },
  { fetchTime: '2026-12-19T10:00:00.000Z', new: [{ cveId: 'CVE-2026-0009' }], updated: [] },
];
check('delta: only changes after the cursor, oldest first, each id once', () => {
  const { changes, newest } = changesSince(log, '2026-12-19T10:30:00.000Z');
  assert.deepEqual(changes.map((c) => c.cveId), ['CVE-2026-0002', 'CVE-2026-0003', 'CVE-2026-0001']);
  assert.equal(newest, '2026-12-19T12:00:00.000Z');
});
check('delta: links come from the id, never from the log', () => {
  const { changes } = changesSince(log, null);
  assert.ok(changes.every((c) => c.url.startsWith('https://raw.githubusercontent.com/CVEProject/cvelistV5/')));
});

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
