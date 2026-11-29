/**
 * Package coordinates in, checked one at a time.
 *
 * Every way a caller can name an installed package is read here, and each one
 * is either accepted exactly or rejected with a reason the caller can act on.
 * Nothing is silently guessed, and one bad item never sinks the others. The
 * audit found every one of these producing a confident wrong answer:
 *
 *   Maven "log4j-core" (no groupId)  OSV knows no such package, so a
 *                                    Log4Shell-vulnerable 2.14.1 came back
 *                                    "clean".
 *   version "^4.17.0"                floored to 4.17.0 without a word.
 *   ecosystem "pypi"                 OSV rejected the whole batch, reported
 *                                    as "OSV.dev could not be reached".
 *
 * Accepted forms, mixed freely in one list:
 *   "pkg:npm/lodash@4.17.15"                 package URL (purl spec)
 *   "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
 *   "npm:lodash@4.17.15"                     ecosystem:name@version shorthand
 *   { name, ecosystem, version }             the original object form
 */
import { normalizeEcosystem } from './manifests.js';

/** purl `type` -> OSV ecosystem. */
const PURL_TYPES = {
  npm: 'npm',
  pypi: 'PyPI',
  maven: 'Maven',
  golang: 'Go',
  cargo: 'crates.io',
  gem: 'RubyGems',
  nuget: 'NuGet',
  composer: 'Packagist',
  hex: 'Hex',
  pub: 'Pub',
  cran: 'CRAN',
  swift: 'SwiftURL',
};

/** A version that is a range or a placeholder rather than something installed. */
const NOT_A_VERSION = /[\^~<>=*|,\s]|^(?:x|latest|any|next)$|\.x(?:\.|$)/i;

const decode = (part) => {
  try {
    return decodeURIComponent(part);
  } catch {
    return part;
  }
};

/** Parse a package URL into { name, ecosystem, version }, or { reason }. */
export function parsePurl(text) {
  const match = /^pkg:([a-z0-9.+-]+)\/([^@?#]+)(?:@([^?#]+))?/i.exec(String(text).trim());
  if (!match) return { reason: 'Not a package URL. Expected pkg:<type>/<name>@<version>.' };
  const [, rawType, path, version] = match;
  const ecosystem = PURL_TYPES[rawType.toLowerCase()];
  if (!ecosystem) return { reason: `Unsupported purl type "${rawType}".` };

  const segments = path.split('/').filter(Boolean).map(decode);
  let name;
  if (ecosystem === 'Maven') {
    if (segments.length < 2) return { reason: 'A Maven purl needs a namespace (groupId): pkg:maven/<groupId>/<artifactId>@<version>.' };
    name = `${segments.slice(0, -1).join('.')}:${segments[segments.length - 1]}`;
  } else {
    // npm scopes (@scope/name), Go module paths, Packagist vendor/name.
    name = segments.join('/');
  }
  return { name, ecosystem, version: version ? decode(version) : undefined };
}

/** Parse "ecosystem:name@version". The version is after the last @. */
function parseShorthand(text) {
  const colon = text.indexOf(':');
  if (colon <= 0) return { reason: 'Expected ecosystem:name@version, e.g. npm:lodash@4.17.15, or a purl.' };
  const ecosystem = text.slice(0, colon);
  const rest = text.slice(colon + 1);
  const at = rest.lastIndexOf('@');
  if (at <= 0) return { name: rest, ecosystem, version: undefined };
  return { name: rest.slice(0, at), ecosystem, version: rest.slice(at + 1) };
}

/**
 * One coordinate, checked.
 *
 *   { ok: true, pkg: { name, ecosystem, version } }
 *   { ok: false, input, reason }
 */
export function readCoordinate(input) {
  let raw;
  if (typeof input === 'string') {
    const text = input.trim();
    raw = text.toLowerCase().startsWith('pkg:') ? parsePurl(text) : parseShorthand(text);
  } else if (input && typeof input === 'object') {
    raw = { name: input.name, ecosystem: input.ecosystem, version: input.version };
  } else {
    raw = { reason: 'Each package is a purl string, an ecosystem:name@version string, or {name, ecosystem, version}.' };
  }

  const shown = typeof input === 'string' ? input : JSON.stringify(input ?? null).slice(0, 120);
  if (raw.reason) return { ok: false, input: shown, reason: raw.reason };

  const name = String(raw.name ?? '').trim();
  const ecosystem = normalizeEcosystem(raw.ecosystem);
  const version = String(raw.version ?? '').trim().replace(/^v(?=\d)/, '');

  if (!name) return { ok: false, input: shown, reason: 'Missing package name.' };
  if (!ecosystem) {
    return { ok: false, input: shown, reason: `Unknown ecosystem "${raw.ecosystem ?? ''}". Use one of npm, PyPI, Maven, Go, crates.io, RubyGems, NuGet, Packagist.` };
  }
  if (ecosystem === 'Maven' && !name.includes(':')) {
    return {
      ok: false,
      input: shown,
      reason: `Maven packages are named groupId:artifactId, e.g. org.apache.logging.log4j:${name}. Without the groupId nothing can be matched, and an empty match would read as safe.`,
    };
  }
  if (!version) return { ok: false, input: shown, reason: 'Missing version. Give the installed version, not a range.' };
  if (NOT_A_VERSION.test(version)) {
    return {
      ok: false,
      input: shown,
      reason: `"${version}" is a range or placeholder, not an installed version. Read the exact version from the lockfile or \`npm ls\` / \`pip freeze\` / \`go list -m all\`.`,
    };
  }

  return { ok: true, pkg: { name, ecosystem, version } };
}

/** Every coordinate in a list, split into the accepted and the rejected. */
export function readCoordinates(list) {
  const accepted = [];
  const rejected = [];
  for (const item of Array.isArray(list) ? list : []) {
    const result = readCoordinate(item);
    if (result.ok) accepted.push(result.pkg);
    else rejected.push({ input: result.input, reason: result.reason });
  }
  return { accepted, rejected };
}

export default { readCoordinate, readCoordinates, parsePurl };
