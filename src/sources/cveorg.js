/**
 * CVE.org records, and the CISA SSVC decision points inside them.
 *
 * The CVE List (github.com/CVEProject/cvelistV5) is the record of record: the
 * CNA's own title, text, dates and affected products. CISA's Vulnrichment
 * work is published into the same records as an "ADP" container, so reading
 * them also yields CISA's SSVC decision points - Exploitation (none, poc,
 * active), Automatable (yes, no) and Technical Impact (partial, total) - with
 * no second source to follow.
 *
 * Like EPSS this only enriches CVEs the store already holds. Nothing here
 * creates a record, and nothing overwrites the feed's own title, text or
 * dates: the CNA's version is kept beside them as `cna`.
 */
import { fetchJson } from '../lib/http.js';
import { toPlainText } from '../lib/text.js';

export const DELTA_LOG_URL = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json';
const RAW_BASE = 'https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves';

export const meta = {
  id: 'cveorg',
  name: 'CVE.org',
  label: 'CVE List records, with CISA Vulnrichment (SSVC)',
  homepage: 'https://www.cve.org/',
};

const CVE = /^CVE-(\d{4})-(\d{4,})$/;
const SSVC_EXPLOITATION = new Set(['none', 'poc', 'active']);
const SSVC_AUTOMATABLE = new Set(['yes', 'no']);
const SSVC_IMPACT = new Set(['partial', 'total']);
const MAX_AFFECTED = 20;
const MAX_VERSIONS = 12;

/** Where a record lives in the repository: cves/2021/44xxx/CVE-2021-44228.json. */
export function recordUrl(cveId) {
  const m = CVE.exec(String(cveId ?? '').toUpperCase());
  if (!m) return null;
  const bucket = `${Math.floor(Number(m[2]) / 1000)}xxx`;
  return `${RAW_BASE}/${m[1]}/${bucket}/CVE-${m[1]}-${m[2]}.json`;
}

const lower = (v) => String(v ?? '').trim().toLowerCase();

/** CISA's SSVC decision points from a record's ADP containers, or null. */
export function ssvcFrom(record) {
  for (const adp of record?.containers?.adp ?? []) {
    if (adp?.providerMetadata?.shortName !== 'CISA-ADP') continue;
    for (const metric of adp.metrics ?? []) {
      if (metric?.other?.type !== 'ssvc') continue;
      const content = metric.other.content ?? {};
      const options = Object.assign({}, ...(content.options ?? []).filter((o) => o && typeof o === 'object'));
      const exploitation = lower(options.Exploitation);
      const automatable = lower(options.Automatable);
      const technicalImpact = lower(options['Technical Impact']);
      const out = {
        ...(SSVC_EXPLOITATION.has(exploitation) ? { exploitation } : {}),
        ...(SSVC_AUTOMATABLE.has(automatable) ? { automatable } : {}),
        ...(SSVC_IMPACT.has(technicalImpact) ? { technicalImpact } : {}),
      };
      if (!Object.keys(out).length) return null;
      if (content.version) out.version = String(content.version);
      if (content.timestamp) out.timestamp = String(content.timestamp);
      return out;
    }
  }
  return null;
}

/** One affected entry, small: vendor, product, and a few version statements. */
function affectedEntry(a) {
  const vendor = toPlainText(a?.vendor, 120) || null;
  const product = toPlainText(a?.product ?? a?.packageName, 160) || null;
  if (!vendor && !product) return null;
  if (lower(vendor) === 'n/a' && lower(product) === 'n/a') return null;
  const versions = (a.versions ?? [])
    .slice(0, MAX_VERSIONS)
    .map((v) => ({
      version: String(v?.version ?? '').slice(0, 80),
      status: v?.status === 'unaffected' ? 'unaffected' : v?.status === 'affected' ? 'affected' : 'unknown',
      ...(v?.lessThan ? { lessThan: String(v.lessThan).slice(0, 80) } : {}),
      ...(v?.lessThanOrEqual ? { lessThanOrEqual: String(v.lessThanOrEqual).slice(0, 80) } : {}),
    }))
    .filter((v) => v.version);
  return {
    vendor,
    product,
    ...(a.packageName ? { packageName: String(a.packageName).slice(0, 160) } : {}),
    ...(a.collectionURL ? { collectionURL: String(a.collectionURL).slice(0, 200) } : {}),
    ...(a.defaultStatus ? { defaultStatus: String(a.defaultStatus) } : {}),
    versions,
  };
}

/**
 * A v5 record as the update the store applies: `{ cveId, set }`, or null when
 * the record is not a usable CVE. `set` holds `cna` (and `ssvc` when CISA
 * has scored it) - never the feed's own title, description or dates.
 */
export function normalizeCveOrg(record) {
  const metaData = record?.cveMetadata ?? {};
  const cveId = String(metaData.cveId ?? '').toUpperCase();
  if (!CVE.test(cveId)) return null;
  const cna = record?.containers?.cna ?? {};
  const english = (cna.descriptions ?? []).find((d) => /^en/i.test(d?.lang ?? '')) ?? cna.descriptions?.[0];
  const rejected = metaData.state === 'REJECTED';

  const set = {
    cna: {
      state: metaData.state === 'REJECTED' ? 'REJECTED' : 'PUBLISHED',
      assigner: metaData.assignerShortName ?? null,
      title: toPlainText(cna.title, 300) || null,
      description: toPlainText(
        english?.value ?? (rejected ? cna.rejectedReasons?.[0]?.value : ''),
        2000,
      ) || null,
      published: metaData.datePublished ?? null,
      updated: metaData.dateUpdated ?? null,
      affected: (cna.affected ?? []).map(affectedEntry).filter(Boolean).slice(0, MAX_AFFECTED),
    },
  };
  const ssvc = ssvcFrom(record);
  if (ssvc) set.ssvc = ssvc;
  return { cveId, set };
}

/**
 * What changed since `cursor` (an ISO time), from the delta log: the last
 * 30 days of the List, newest entry first. Returns `{ changes, newest }`,
 * oldest change first, each id once with its latest link.
 */
export function changesSince(deltaLog, cursor) {
  const since = cursor ? Date.parse(cursor) : 0;
  const byId = new Map();
  let newest = cursor ?? null;
  const entries = (Array.isArray(deltaLog) ? deltaLog : [])
    .filter((e) => e?.fetchTime && Date.parse(e.fetchTime) > since)
    .sort((a, b) => Date.parse(a.fetchTime) - Date.parse(b.fetchTime));
  for (const entry of entries) {
    for (const change of [...(entry.new ?? []), ...(entry.updated ?? [])]) {
      const id = String(change?.cveId ?? '').toUpperCase();
      if (!CVE.test(id)) continue;
      byId.delete(id); // keep insertion order = time of latest change
      // The path is rebuilt from the id rather than taken from the log, so a
      // malformed link can never send this anywhere but the List itself.
      byId.set(id, { cveId: id, url: recordUrl(id), at: entry.fetchTime });
    }
    newest = entry.fetchTime;
  }
  return { changes: [...byId.values()], newest };
}

export const fetchDeltaLog = () => fetchJson(DELTA_LOG_URL, { retries: 1 });
export const fetchRecord = (url) => fetchJson(url, { retries: 1 });

export default { meta, recordUrl, ssvcFrom, normalizeCveOrg, changesSince, fetchDeltaLog, fetchRecord };
