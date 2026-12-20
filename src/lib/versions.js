/**
 * Version comparison per ecosystem, and the upgrade decisions built on it.
 *
 * The dependency sweep used to report the first `fixed` event it found in an
 * advisory, from any branch. For CVE-2025-29927 that told next@14.1.0 to
 * "upgrade" to 13.5.9, and for Flask it offered a git commit hash, because
 * GIT ranges were read like version ranges. Choosing a fix needs two things
 * the repo did not have: an order on versions, and OSV's range semantics.
 *
 *   compare(ecosystem, a, b)  -1 | 0 | 1, or null when either side cannot be
 *                             read. Null is an answer: the caller then lists
 *                             the fixes instead of choosing one.
 *   isAffected(...)           OSV's evaluation of ECOSYSTEM/SEMVER ranges.
 *   fixFor(...)               the fix for the branch the installed version is
 *                             on, else the lowest fix above it.
 *   planUpgrade(...)          the lowest single version that clears every
 *                             advisory against a package, re-checked against
 *                             all of them, never at or below what is installed.
 *
 * Deliberately dependency-free. The rules are each ecosystem's own:
 * semver 2.0 (npm, crates.io, Go, Packagist, NuGet, Hex, Pub, SwiftURL),
 * PEP 440 (PyPI), Maven's ComparableVersion ordering, Gem::Version.
 */

const SEMVER_LIKE = new Set(['npm', 'crates.io', 'Go', 'Packagist', 'NuGet', 'Hex', 'Pub', 'SwiftURL']);

const sign = (n) => (n < 0 ? -1 : n > 0 ? 1 : 0);

/* ---------- semver ---------- */

function parseSemver(raw) {
  let text = String(raw ?? '').trim();
  if (!text) return null;
  text = text.replace(/^v/i, '').replace(/\+incompatible$/i, '');
  text = text.split('+')[0]; // build metadata never affects precedence
  const dash = text.indexOf('-');
  const core = dash === -1 ? text : text.slice(0, dash);
  const pre = dash === -1 ? [] : text.slice(dash + 1).split('.').filter(Boolean);
  const parts = core.split('.');
  if (!parts.length || parts.some((p) => !/^\d+$/.test(p))) return null;
  return { release: parts.map(Number), pre };
}

function compareIdentifiers(a, b) {
  const an = /^\d+$/.test(a);
  const bn = /^\d+$/.test(b);
  if (an && bn) return sign(Number(a) - Number(b));
  if (an) return -1; // numeric identifiers sort below alphanumeric ones
  if (bn) return 1;
  return sign(a.localeCompare(b, 'en', { sensitivity: 'base' }) || (a < b ? -1 : a > b ? 1 : 0));
}

function compareSemver(a, b) {
  const x = parseSemver(a);
  const y = parseSemver(b);
  if (!x || !y) return null;
  const len = Math.max(x.release.length, y.release.length, 3);
  for (let i = 0; i < len; i += 1) {
    const d = (x.release[i] ?? 0) - (y.release[i] ?? 0);
    if (d) return sign(d);
  }
  if (!x.pre.length && !y.pre.length) return 0;
  if (!x.pre.length) return 1; // a release outranks its prereleases
  if (!y.pre.length) return -1;
  for (let i = 0; i < Math.max(x.pre.length, y.pre.length); i += 1) {
    if (x.pre[i] === undefined) return -1;
    if (y.pre[i] === undefined) return 1;
    const d = compareIdentifiers(x.pre[i], y.pre[i]);
    if (d) return d;
  }
  return 0;
}

/* ---------- PEP 440 ---------- */

const PEP440 =
  /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|alpha|b|beta|c|rc|pre|preview)[-_.]?(\d*))?(?:(?:-(\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\d*)))?(?:[-_.]?(dev)[-_.]?(\d*))?(?:\+[a-z0-9.]+)?$/i;
const PRE_RANK = { a: 0, alpha: 0, b: 1, beta: 1, c: 2, rc: 2, pre: 2, preview: 2 };

function parsePep440(raw) {
  const m = PEP440.exec(String(raw ?? '').trim().toLowerCase());
  if (!m) return null;
  const release = m[2].split('.').map(Number);
  while (release.length > 1 && release[release.length - 1] === 0) release.pop();
  const pre = m[3] ? [PRE_RANK[m[3]], Number(m[4] || 0)] : null;
  const postN = m[5] ?? (m[6] ? m[7] || '0' : null);
  const post = postN === null || postN === undefined ? null : Number(postN);
  const dev = m[8] ? Number(m[9] || 0) : null;
  return { epoch: Number(m[1] || 0), release, pre, post, dev };
}

function comparePep440(a, b) {
  const x = parsePep440(a);
  const y = parsePep440(b);
  if (!x || !y) return null;
  if (x.epoch !== y.epoch) return sign(x.epoch - y.epoch);
  for (let i = 0; i < Math.max(x.release.length, y.release.length); i += 1) {
    const d = (x.release[i] ?? 0) - (y.release[i] ?? 0);
    if (d) return sign(d);
  }
  // A dev release of a final version sorts before its pre-releases.
  const preKey = (v) => (v.pre ? v.pre : v.dev !== null && v.post === null ? [-1, 0] : [Infinity, 0]);
  const [xp, yp] = [preKey(x), preKey(y)];
  if (xp[0] !== yp[0]) return sign(xp[0] - yp[0]);
  if (xp[1] !== yp[1]) return sign(xp[1] - yp[1]);
  const xpost = x.post ?? -1;
  const ypost = y.post ?? -1;
  if (xpost !== ypost) return sign(xpost - ypost);
  const xdev = x.dev ?? Infinity;
  const ydev = y.dev ?? Infinity;
  return xdev === ydev ? 0 : xdev < ydev ? -1 : 1;
}

/* ---------- Maven ---------- */

// Maven's well-known qualifiers, in order; "" is the release itself.
const MAVEN_QUALIFIERS = ['alpha', 'beta', 'milestone', 'rc', 'snapshot', '', 'sp'];
const MAVEN_ALIASES = { a: 'alpha', b: 'beta', m: 'milestone', cr: 'rc', ga: '', final: '', release: '' };

function mavenTokens(raw) {
  const text = String(raw ?? '').trim().toLowerCase();
  if (!text) return null;
  // Split on separators and on digit/letter transitions, as Maven does.
  const tokens = text
    .split(/[.\-_]|(?<=\d)(?=[a-z])|(?<=[a-z])(?=\d)/)
    .filter((t) => t !== '')
    .map((t) => (/^\d+$/.test(t) ? Number(t) : MAVEN_ALIASES[t] ?? t));
  // Zeros before a qualifier or the end carry nothing: 2.15.0-rc1 is 2.15-rc-1.
  const out = [];
  for (const t of tokens) {
    if (typeof t === 'string') while (out.length && out[out.length - 1] === 0) out.pop();
    out.push(t);
  }
  while (out.length && (out[out.length - 1] === 0 || out[out.length - 1] === '')) out.pop();
  return out;
}

function qualifierRank(q) {
  const i = MAVEN_QUALIFIERS.indexOf(q);
  return i === -1 ? MAVEN_QUALIFIERS.length : i; // unknown qualifiers after the known ones
}

function compareMavenToken(x, y) {
  const missing = (t) => t === undefined;
  if (missing(x) && missing(y)) return 0;
  // A missing token is the release: below any number, above a pre-release.
  if (missing(x)) return typeof y === 'number' ? -1 : sign(qualifierRank('') - qualifierRank(y));
  if (missing(y)) return -compareMavenToken(y, x);
  if (typeof x === 'number' && typeof y === 'number') return sign(x - y);
  if (typeof x === 'number') return 1;
  if (typeof y === 'number') return -1;
  const d = qualifierRank(x) - qualifierRank(y);
  if (d) return sign(d);
  return x < y ? -1 : x > y ? 1 : 0;
}

function compareMaven(a, b) {
  const x = mavenTokens(a);
  const y = mavenTokens(b);
  if (!x || !y) return null;
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    const d = compareMavenToken(x[i], y[i]);
    if (d) return d;
  }
  return 0;
}

/* ---------- RubyGems ---------- */

function gemSegments(raw) {
  const text = String(raw ?? '').trim();
  if (!/^[0-9]+(\.[0-9a-z]+)*(-[0-9a-z.]+)?$/i.test(text)) return null;
  const segments = text
    .replace(/-/g, '.pre.')
    .split(/\.|(?<=\d)(?=[a-z])|(?<=[a-z])(?=\d)/i)
    .filter(Boolean)
    .map((s) => (/^\d+$/.test(s) ? Number(s) : s.toLowerCase()));
  while (segments.length > 1 && segments[segments.length - 1] === 0) segments.pop();
  return segments;
}

function compareGem(a, b) {
  const x = gemSegments(a);
  const y = gemSegments(b);
  if (!x || !y) return null;
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    const s = x[i];
    const t = y[i];
    if (s === t) continue;
    // A missing segment is 0 against a number, and the release itself against
    // a string segment - which marks a pre-release and sorts below it.
    if (s === undefined) {
      if (typeof t === 'string') return 1;
      if (t === 0) continue;
      return -1;
    }
    if (t === undefined) {
      if (typeof s === 'string') return -1;
      if (s === 0) continue;
      return 1;
    }
    if (typeof s === 'number' && typeof t === 'number') return sign(s - t);
    if (typeof s === 'number') return 1;
    if (typeof t === 'number') return -1;
    return s < t ? -1 : 1;
  }
  return 0;
}

/* ---------- generic ---------- */

function compareNumeric(a, b) {
  const parse = (v) => {
    const parts = String(v ?? '').trim().split(/[.-]/);
    return parts.length && parts.every((p) => /^\d+$/.test(p)) ? parts.map(Number) : null;
  };
  const x = parse(a);
  const y = parse(b);
  if (!x || !y) return null;
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d) return sign(d);
  }
  return 0;
}

/** Order two versions of one ecosystem: -1, 0, 1, or null if either is unreadable. */
export function compare(ecosystem, a, b) {
  if (a === undefined || a === null || b === undefined || b === null) return null;
  if (SEMVER_LIKE.has(ecosystem)) return compareSemver(a, b);
  if (ecosystem === 'PyPI') return comparePep440(a, b);
  if (ecosystem === 'Maven') return compareMaven(a, b);
  if (ecosystem === 'RubyGems') return compareGem(a, b);
  return compareNumeric(a, b);
}

/** Whether `value` reads as a version of this ecosystem at all. */
export function isComparable(ecosystem, value) {
  return compare(ecosystem, value, value) === 0;
}

/** The leading version number, for spotting a major-version jump. */
export function majorOf(ecosystem, version) {
  const match = String(version ?? '').replace(/^v/i, '').match(/^(?:\d+!)?(\d+)(?:\.(\d+))?/);
  if (!match) return null;
  const major = Number(match[1]);
  // Under semver a 0.x minor bump is a breaking change too: 0.21 -> 0.22.
  if (major === 0 && SEMVER_LIKE.has(ecosystem) && match[2] !== undefined) return `0.${match[2]}`;
  return String(major);
}

/* ---------- OSV ranges ---------- */

/**
 * Events sorted the way OSV's evaluation requires, or null when any event's
 * version cannot be read (the range is then not used to choose anything).
 * `introduced: "0"` is the bottom of the order.
 */
function sortedEvents(ecosystem, events) {
  const version = (e) => e.introduced ?? e.fixed ?? e.last_affected ?? e.limit;
  const usable = (events ?? []).filter((e) => version(e) !== undefined && e.limit === undefined);
  for (const e of usable) {
    if (e.introduced === '0') continue;
    if (!isComparable(ecosystem, version(e))) return null;
  }
  return [...usable].sort((a, b) => {
    if (a.introduced === '0') return b.introduced === '0' ? 0 : -1;
    if (b.introduced === '0') return 1;
    return compare(ecosystem, version(a), version(b)) || 0;
  });
}

/**
 * Is `version` inside one range? true | false | null (cannot tell).
 *
 * OSV's algorithm: walk the sorted events; an introduced at or below the
 * version opens the range, a fixed at or below it closes it, a last_affected
 * strictly below it closes it.
 */
function inRange(ecosystem, version, events) {
  const sorted = sortedEvents(ecosystem, events);
  if (!sorted || !isComparable(ecosystem, version)) return null;
  let affected = false;
  for (const e of sorted) {
    if (e.introduced !== undefined) {
      if (e.introduced === '0' || compare(ecosystem, version, e.introduced) >= 0) affected = true;
    } else if (e.fixed !== undefined) {
      if (compare(ecosystem, version, e.fixed) >= 0) affected = false;
    } else if (e.last_affected !== undefined) {
      if (compare(ecosystem, version, e.last_affected) > 0) affected = false;
    }
  }
  return affected;
}

/** Whether any of an advisory's ranges contains `version`: true | false | null. */
export function isAffected(ecosystem, version, ranges) {
  let unknown = false;
  for (const range of ranges ?? []) {
    const hit = inRange(ecosystem, version, range.events);
    if (hit === true) return true;
    if (hit === null) unknown = true;
  }
  return unknown ? null : false;
}

/**
 * The fix for one advisory, given the installed version.
 *
 *   { fix, sameBranch, comparable }
 *
 * The fix that closes the range the installed version is in comes first: for
 * next@14.1.0 that is 14.2.25, not 13.5.9. When that branch is never fixed
 * (last_affected, or an open range), the lowest fixed version above the
 * installed one on any branch, with sameBranch: false.
 */
export function fixFor(ecosystem, version, ranges) {
  if (!isComparable(ecosystem, version)) return { fix: null, sameBranch: false, comparable: false };

  for (const range of ranges ?? []) {
    const sorted = sortedEvents(ecosystem, range.events);
    if (!sorted || inRange(ecosystem, version, range.events) !== true) continue;
    // The first boundary above the installed version closes its branch.
    const boundary = sorted.find(
      (e) =>
        (e.fixed !== undefined && compare(ecosystem, version, e.fixed) < 0) ||
        (e.last_affected !== undefined && compare(ecosystem, version, e.last_affected) <= 0) ||
        (e.introduced !== undefined && e.introduced !== '0' && compare(ecosystem, version, e.introduced) < 0),
    );
    if (boundary?.fixed !== undefined) return { fix: boundary.fixed, sameBranch: true, comparable: true };
  }

  const above = fixesAbove(ecosystem, version, ranges);
  return { fix: above[0] ?? null, sameBranch: false, comparable: true };
}

/** Every readable fixed version above `version`, ascending. */
function fixesAbove(ecosystem, version, ranges) {
  const fixes = new Set();
  for (const range of ranges ?? []) {
    for (const e of range.events ?? []) {
      if (e.fixed !== undefined && compare(ecosystem, e.fixed, version) > 0) fixes.add(e.fixed);
    }
  }
  return [...fixes].sort((a, b) => compare(ecosystem, a, b));
}

/**
 * The lowest single version that clears every advisory against one package.
 *
 * `advisories` is [{ id, ranges }]. The answer is the highest of the
 * per-advisory fixes, then re-checked against every advisory's ranges - a
 * later release can sit inside another advisory's range - stepping up to the
 * next known fix until one clears them all.
 *
 *   { upgradeTo, majorBump, clears, unfixed: [ids], note? }
 */
export function planUpgrade(ecosystem, version, advisories) {
  const unfixed = [];
  const fixes = [];
  let comparable = isComparable(ecosystem, version);

  for (const advisory of advisories) {
    const { fix, comparable: ok } = fixFor(ecosystem, version, advisory.ranges);
    if (!ok) comparable = false;
    if (fix) fixes.push(fix);
    else unfixed.push(advisory.id);
  }

  if (!comparable) {
    return {
      upgradeTo: null,
      majorBump: false,
      clears: 0,
      unfixed,
      note: `The installed version "${version}" cannot be ordered against ${ecosystem} releases, so fixes are listed per advisory rather than chosen.`,
    };
  }
  if (!fixes.length) {
    return { upgradeTo: null, majorBump: false, clears: 0, unfixed, note: 'No advisory against this package names a fixed version.' };
  }

  const fixable = advisories.filter((a) => !unfixed.includes(a.id));
  const candidates = [...new Set([...fixes, ...fixable.flatMap((a) => fixesAbove(ecosystem, version, a.ranges))])]
    .filter((v) => compare(ecosystem, v, version) > 0)
    .sort((a, b) => compare(ecosystem, a, b));
  const floor = fixes.reduce((hi, v) => (compare(ecosystem, v, hi) > 0 ? v : hi));

  for (const candidate of candidates) {
    if (compare(ecosystem, candidate, floor) < 0) continue;
    if (fixable.every((a) => isAffected(ecosystem, candidate, a.ranges) === false)) {
      return {
        upgradeTo: candidate,
        majorBump: majorOf(ecosystem, candidate) !== majorOf(ecosystem, version),
        clears: fixable.length,
        unfixed,
        ...(unfixed.length ? { note: `${unfixed.length} advisor${unfixed.length === 1 ? 'y has' : 'ies have'} no fixed version; upgrading does not clear ${unfixed.length === 1 ? 'it' : 'them'}.` } : {}),
      };
    }
  }

  return {
    upgradeTo: null,
    majorBump: false,
    clears: 0,
    unfixed,
    note: `No single published fix clears all ${fixable.length} advisories; see each advisory's own fix.`,
  };
}

/* ---------- range specifiers ---------- */

/**
 * Does a dependency's declared range admit `version`? true | false | null.
 *
 * The range is what a parent package asks for (`^6.10.0`, `>=7.1.2,<9`,
 * `~> 2.0`), in its ecosystem's own grammar: npm's node-semver, Composer's,
 * PEP 440 (with poetry's ^ and ~), and RubyGems'. Null means the range could
 * not be read - a git URL, a dist-tag, a workspace link - and is never taken
 * as either answer. Every grammar is lowered to sets of comparators (OR of
 * ANDs) and checked with compare(), so ordering stays each ecosystem's own.
 */
export function satisfies(ecosystem, version, spec) {
  const range = String(spec ?? '').trim();
  if (!isComparable(ecosystem, version)) return null;
  let sets;
  try {
    if (ecosystem === 'npm') sets = npmSets(range);
    else if (ecosystem === 'Packagist') sets = composerSets(range);
    else if (ecosystem === 'PyPI') sets = pep440Sets(range);
    else if (ecosystem === 'RubyGems') sets = gemSets(range);
    else if (SEMVER_LIKE.has(ecosystem)) sets = npmSets(range);
    else return null;
  } catch {
    return null;
  }
  if (!sets) return null;
  // node-semver: a prerelease only matches a set naming the same release.
  const pre = ecosystem === 'npm' && /^v?\d+\.\d+\.\d+-/.test(String(version));
  let unknown = false;
  for (const set of sets) {
    if (pre && !set.some(([, v]) => /-/.test(v) && compare(ecosystem, String(v).split('-')[0], String(version).split('-')[0]) === 0)) continue;
    let ok = true;
    for (const [op, v] of set) {
      const c = compare(ecosystem, version, v);
      if (c === null) {
        ok = null;
        break;
      }
      const pass = op === '>=' ? c >= 0 : op === '>' ? c > 0 : op === '<=' ? c <= 0 : op === '<' ? c < 0 : op === '!=' ? c !== 0 : c === 0;
      if (!pass) {
        ok = false;
        break;
      }
    }
    if (ok === true) return true;
    if (ok === null) unknown = true;
  }
  return unknown ? null : false;
}

/** "1.2.x" -> { parts: [1, 2], rest: '' }; wildcards end the parts. */
function partial(text) {
  const m = String(text).trim().replace(/^[=v]+/i, '').match(/^(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(?:\.(\d+))?([-+.].*|[a-z].*)?$/i);
  if (!m) throw new Error('unreadable');
  const parts = [];
  for (const p of [m[1], m[2], m[3], m[4]]) {
    if (p === undefined || /^[xX*]$/.test(p)) break;
    parts.push(Number(p));
  }
  return { parts, rest: m[5] ?? '' };
}
const ver = (parts, n = 3) => [...parts, 0, 0, 0, 0].slice(0, Math.max(n, parts.length)).join('.');
/** The version just past every one that starts with parts[0..i]. */
const bumpAt = (parts, i) => ver([...parts.slice(0, i), parts[i] + 1]);

/** Bounds for a caret: the leftmost non-zero part may not change (^0.0 and ^0 keep what they name). */
function caret(parts, rest, upperSuffix) {
  if (!parts.length) return [['>=', '0.0.0']];
  const nonZero = parts.findIndex((p) => p !== 0);
  const i = nonZero === -1 ? parts.length - 1 : nonZero;
  return [['>=', ver(parts) + rest], ['<', bumpAt(parts, i) + upperSuffix]];
}

/** Bounds for a tilde: npm/poetry fix the minor when given; Composer fixes all but the last part. */
function tilde(parts, rest, upperSuffix, composer = false) {
  if (!parts.length) return [['>=', '0.0.0']];
  const lower = ['>=', ver(parts) + rest];
  const i = composer ? Math.max(0, parts.length - 2) : parts.length >= 2 ? 1 : 0;
  return [lower, ['<', bumpAt(parts, i) + upperSuffix]];
}

/** A bare or operator comparator with partials and wildcards, as node-semver desugars it. */
function primitive(op, text, upperSuffix) {
  const { parts, rest } = partial(text);
  if (!parts.length) return op === '<' || op === '>' ? [['<', '0.0.0-0']] : [];
  const full = parts.length >= 3;
  switch (op) {
    case '':
    case '=':
    case '==':
      return full ? [['=', ver(parts) + rest]] : [['>=', ver(parts)], ['<', bumpAt(parts, parts.length - 1) + upperSuffix]];
    case '>':
      return full ? [['>', ver(parts) + rest]] : [['>=', bumpAt(parts, parts.length - 1)]];
    case '>=':
      return [['>=', ver(parts) + (full ? rest : '')]];
    case '<':
      return [['<', ver(parts) + (full ? rest : upperSuffix)]];
    case '<=':
      return full ? [['<=', ver(parts) + rest]] : [['<', bumpAt(parts, parts.length - 1) + upperSuffix]];
    case '!=':
      return [['!=', ver(parts) + rest]];
    default:
      throw new Error('operator');
  }
}

function npmSets(range) {
  const r = range.replace(/^npm:(?:@[^/@]+\/)?[^@]+@/, '');
  if (/^(?:[a-z+]+:|github:|git\b|https?:|file:|link:|workspace:)/i.test(r) || /\//.test(r)) return null;
  if (r === '' || r === '*' || /^x$/i.test(r)) return [[]];
  if (!/^[\s\d.xX*^~<>=|v,a-z+-]+$/i.test(r)) return null;
  // A word that is not part of a version is a dist-tag ("latest", "next").
  if (/^[a-z]+$/i.test(r)) return null;
  return r.split('||').map((set) => {
    const s = set.trim();
    const hyphen = s.match(/^(\S+)\s+-\s+(\S+)$/);
    if (hyphen) return [...primitive('>=', hyphen[1], '-0'), ...primitive('<=', hyphen[2], '-0')];
    if (!s) return [];
    return s
      .replace(/(\^|~>?|[<>]=?|=)\s+/g, '$1')
      .split(/\s+/)
      .flatMap((tok) => {
        const m = tok.match(/^(\^|~>?|[<>]=?|=)?(.+)$/);
        const { parts, rest } = partial(m[2]);
        if (m[1] === '^') return caret(parts, rest, '-0');
        if (m[1] === '~' || m[1] === '~>') return tilde(parts, rest, '-0');
        return primitive(m[1] ?? '', m[2], '-0');
      });
  });
}

function composerSets(range) {
  const r = range.replace(/@(?:dev|alpha|beta|RC|stable)\b/gi, '').trim();
  if (/^dev-|\bdev-|^self\.version$/i.test(r)) return null;
  if (r === '' || r === '*') return [[]];
  return r.split(/\s*\|\|?\s*/).map((set) => {
    const s = set.trim();
    const hyphen = s.match(/^(\S+)\s+-\s+(\S+)$/);
    if (hyphen) return [...primitive('>=', hyphen[1], ''), ...primitive('<=', hyphen[2], '')];
    return s
      .replace(/(\^|~|[<>!]=?|==?)\s+/g, '$1')
      .split(/\s*,\s*|\s+/)
      .filter(Boolean)
      .flatMap((tok) => {
        const m = tok.match(/^(\^|~|[<>!]=?|==?)?(.+)$/);
        const { parts, rest } = partial(m[2]);
        if (m[1] === '^') return caret(parts, rest, '');
        if (m[1] === '~') return tilde(parts, rest, '', true);
        return primitive(m[1] ?? '', m[2], '');
      });
  });
}

function pep440Sets(range) {
  const r = range.split(';')[0].trim();
  if (r === '' || r === '*') return [[]];
  if (/[@/]/.test(r)) return null;
  return r.split('||').map((set) =>
    set
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean)
      .flatMap((tok) => {
        const m = tok.match(/^(~=|===?|!=|[<>]=?|\^|~)?\s*(.+)$/);
        const op = m[1] ?? '==';
        const text = m[2].trim();
        if (op === '~=') {
          const { parts } = partial(text);
          if (parts.length < 2) throw new Error('~= needs two parts');
          return [['>=', text], ['<', bumpAt(parts, parts.length - 2)]];
        }
        // Poetry writes ^ and ~ as npm does, without npm's prerelease floor.
        if (op === '^') return caret(partial(text).parts, '', '');
        if (op === '~') return tilde(partial(text).parts, '', '');
        if ((op === '==' || op === '!=') && /\.\*$/.test(text)) {
          const { parts } = partial(text);
          const bounds = [['>=', ver(parts, parts.length)], ['<', bumpAt(parts, parts.length - 1)]];
          if (op === '==') return bounds;
          throw new Error('!= with a wildcard is not one set');
        }
        if (op === '===') return [['=', text]];
        return [[op === '==' ? '=' : op, text]];
      }),
  );
}

function gemSets(range) {
  const r = range.trim();
  if (r === '' || r === '>= 0') return [[]];
  return [
    r
      .split(',')
      .map((t) => t.trim())
      .filter(Boolean)
      .flatMap((tok) => {
        const m = tok.match(/^(~>|[<>!]=?|=)?\s*(.+)$/);
        const op = m[1] ?? '=';
        const text = m[2].trim();
        if (op === '~>') {
          // ~> 2.2 is >= 2.2, < 3; ~> 2.2.0 is >= 2.2.0, < 2.3.
          const { parts } = partial(text);
          if (parts.length < 2) return [['>=', text]];
          return [['>=', text], ['<', bumpAt(parts, parts.length - 2)]];
        }
        return [[op, text]];
      }),
  ];
}

export default { compare, isComparable, majorOf, isAffected, fixFor, planUpgrade, satisfies };
