/**
 * EPSS, straight from FIRST's daily file.
 *
 * Until now EPSS reached this feed second-hand: GitHub's advisory database
 * and EUVD each carry a copy, for the records they happen to describe, as of
 * whenever they last copied it. Most CVEs had no score at all, and the ones
 * that did could be weeks old. FIRST publishes every scored CVE once a day as
 * one gzipped CSV (about 300,000 rows), so this reads that instead.
 *
 * This is not a feed source. A source's records become documents, and 300,000
 * documents holding nothing but a number would bury the real ones. The file
 * only enriches CVEs the store already holds (see scripts/refresh.js --epss).
 *
 * The file looks like:
 *
 *   #model_version:v2025.03.14,score_date:2025-03-20T00:00:00+0000
 *   cve,epss,percentile
 *   CVE-1999-0001,0.01141,0.77736
 *
 * Both numbers are fractions. Every page and API here shows EPSS as a
 * percentage (see github.js), so both are stored as percentages.
 */
import { Readable } from 'node:stream';
import { createGunzip } from 'node:zlib';
import { createInterface } from 'node:readline';
import { fetchWithRetry } from '../lib/http.js';

export const EPSS_URL = 'https://epss.empiricalsecurity.com/epss_scores-current.csv.gz';

export const meta = {
  id: 'epss',
  name: 'FIRST EPSS',
  label: 'Exploit Prediction Scoring System, daily scores from FIRST',
  homepage: 'https://www.first.org/epss/',
};

const CVE = /^CVE-\d{4}-\d{4,}$/;

/** A fraction as a percentage, to three decimals, or null. */
export const toPercent = (value) => {
  const n = Number.parseFloat(value);
  if (!Number.isFinite(n) || n < 0 || n > 1) return null;
  return Math.round(n * 100 * 1000) / 1000;
};

/** The comment line's fields: `{ modelVersion, scoreDate }` (scoreDate as YYYY-MM-DD). */
export function parseHeader(line) {
  const fields = Object.fromEntries(
    String(line)
      .replace(/^#/, '')
      .split(',')
      .map((part) => {
        const at = part.indexOf(':');
        return at === -1 ? [part.trim(), ''] : [part.slice(0, at).trim(), part.slice(at + 1).trim()];
      }),
  );
  const date = /^(\d{4}-\d{2}-\d{2})/.exec(fields.score_date ?? '')?.[1] ?? null;
  return { modelVersion: fields.model_version || null, scoreDate: date };
}

/**
 * Read the file's lines. Yields `{ header }` once, then `{ cveId, epss, percentile }`
 * per scored CVE. Malformed rows are skipped, never guessed at.
 */
export async function* parseEpss(lines) {
  let header = null;
  for await (const raw of lines) {
    const line = String(raw).trim();
    if (!line) continue;
    if (line.startsWith('#')) {
      if (!header) {
        header = parseHeader(line);
        yield { header };
      }
      continue;
    }
    if (line.startsWith('cve,')) continue;
    const [id, epss, percentile] = line.split(',');
    const cveId = String(id ?? '').toUpperCase();
    if (!CVE.test(cveId)) continue;
    const e = toPercent(epss);
    const p = toPercent(percentile);
    if (e === null) continue;
    yield { cveId, epss: e, percentile: p };
  }
}

/** Download today's file and read it as it arrives; nothing is held whole. */
export async function* downloadEpss({ url = EPSS_URL } = {}) {
  const response = await fetchWithRetry(url, { headers: { Accept: 'application/gzip' } });
  // fetch has already undone any Content-Encoding; the .gz is the file itself.
  const body = Readable.fromWeb(response.body).pipe(createGunzip());
  yield* parseEpss(createInterface({ input: body, crlfDelay: Infinity }));
}

export default { meta, EPSS_URL, parseEpss, parseHeader, downloadEpss, toPercent };
