/**
 * Turning a dependency manifest into package coordinates.
 *
 * The point of this file is that "is my dependency vulnerable" is a question
 * about a *coordinate* - an ecosystem, a name and an exact version - and not
 * about words. Free-text search over advisory prose cannot answer it: npm
 * `zip` and crates.io `zip` are different software with different advisories,
 * and lodash 4.17.21 is fine where 4.17.15 is not. So the first job is to get
 * from whatever the caller pasted to a list of coordinates, honestly, saying
 * which ones could not be read rather than quietly dropping them.
 *
 * Lockfiles are preferred over manifests for one reason: a lockfile states the
 * version that is actually installed, while `"lodash": "^4.17.15"` states a
 * range. A range has to be coerced to its floor to be queryable at all, which
 * can only ever be approximate - so anything coerced is flagged, and the
 * caller is told to paste the lockfile instead.
 *
 * No parser here is a full implementation of its format. Each one reads the
 * name/version pairs and ignores everything else, which is all that is needed
 * and keeps a hostile manifest from being interesting.
 */

/** OSV's ecosystem identifiers, as the ones we can actually parse for. */
export const ECOSYSTEMS = [
  'npm',
  'PyPI',
  'Go',
  'crates.io',
  'RubyGems',
  'Maven',
  'NuGet',
  'Packagist',
  'Hex',
  'Pub',
  'CRAN',
  'SwiftURL',
];

/** Case-insensitive match onto the canonical spelling OSV expects. */
const BY_LOWER = new Map(ECOSYSTEMS.map((e) => [e.toLowerCase(), e]));

const ALIASES = {
  node: 'npm',
  nodejs: 'npm',
  javascript: 'npm',
  js: 'npm',
  python: 'PyPI',
  pypi: 'PyPI',
  pip: 'PyPI',
  golang: 'Go',
  go: 'Go',
  rust: 'crates.io',
  cargo: 'crates.io',
  crates: 'crates.io',
  ruby: 'RubyGems',
  gem: 'RubyGems',
  gems: 'RubyGems',
  java: 'Maven',
  maven: 'Maven',
  php: 'Packagist',
  composer: 'Packagist',
  dotnet: 'NuGet',
  nuget: 'NuGet',
  elixir: 'Hex',
  dart: 'Pub',
  flutter: 'Pub',
  r: 'CRAN',
  swift: 'SwiftURL',
};

export function normalizeEcosystem(value) {
  const text = String(value ?? '').trim();
  if (!text) return null;
  const lower = text.toLowerCase();
  return BY_LOWER.get(lower) ?? ALIASES[lower] ?? null;
}

/** The manifest formats we can read, and the ecosystem each one implies. */
export const MANIFEST_TYPES = {
  'package.json': { ecosystem: 'npm', exact: false },
  'package-lock.json': { ecosystem: 'npm', exact: true },
  'npm-shrinkwrap.json': { ecosystem: 'npm', exact: true },
  'yarn.lock': { ecosystem: 'npm', exact: true },
  'pnpm-lock.yaml': { ecosystem: 'npm', exact: true },
  'requirements.txt': { ecosystem: 'PyPI', exact: true },
  'poetry.lock': { ecosystem: 'PyPI', exact: true },
  'Pipfile.lock': { ecosystem: 'PyPI', exact: true },
  'go.mod': { ecosystem: 'Go', exact: true },
  'Cargo.lock': { ecosystem: 'crates.io', exact: true },
  'Gemfile.lock': { ecosystem: 'RubyGems', exact: true },
  'composer.lock': { ecosystem: 'Packagist', exact: true },
};

export const MANIFEST_TYPE_IDS = Object.keys(MANIFEST_TYPES);

/**
 * The tool that manages each format, which decides the command a fix is
 * given in. yarn.lock and requirements.txt are refined from their content:
 * Berry writes __metadata, pip-compile writes "# via".
 */
const TOOL_OF = {
  'package.json': 'npm',
  'package-lock.json': 'npm',
  'npm-shrinkwrap.json': 'npm',
  'yarn.lock': 'yarn-classic',
  'pnpm-lock.yaml': 'pnpm',
  'requirements.txt': 'pip',
  'poetry.lock': 'poetry',
  'Pipfile.lock': 'pipenv',
  'go.mod': 'go',
  'Cargo.lock': 'cargo',
  'Gemfile.lock': 'bundler',
  'composer.lock': 'composer',
};

/** The longest chain kept from a direct dependency down to a package's parent. */
export const MAX_CHAIN = 6;

/* ---------- versions ---------- */

// A version-shaped token: digits, then anything a release might carry.
const VERSION = /\d+(?:\.\d+)*(?:[.-][0-9A-Za-z.+-]+)?/;

/**
 * Coerce a range specifier to something queryable.
 *
 * `^4.17.15` and `>=4.17.15 <5` both become `4.17.15`: the lowest version the
 * range admits, which is the one most likely to be vulnerable. That makes a
 * false positive possible where the installed version is newer, so every
 * coerced coordinate is marked `approximate` and the answer says so.
 *
 * Specifiers with no concrete version at all (`*`, `latest`, a git URL, a
 * workspace link) cannot be coerced, and are reported as skipped.
 */
export function coerceVersion(specifier) {
  const text = String(specifier ?? '').trim();
  if (!text) return null;
  // Not a version at all: a URL, a git ref, a local or workspace path.
  if (/^(?:[a-z+]+:|\.{1,2}\/|\/|github:|file:|link:|workspace:|npm:)/i.test(text)) return null;
  if (/^(?:\*|x|latest|any)$/i.test(text)) return null;

  const match = text.match(VERSION);
  if (!match) return null;
  const exact = /^v?\d+(?:\.\d+)*(?:[.-][0-9A-Za-z.+-]+)?$/.test(text);
  return { version: match[0], approximate: !exact };
}

/* ---------- the dependency graph ---------- */

/**
 * Which packages a project lists itself, and what pulls in the rest.
 *
 * A parser that can read the graph gives each entry an `id` (unique within
 * that file) and `children` (ids it depends on), and may name `roots` - the
 * ids the project depends on directly - and `selves`, the project's own
 * packages (a Cargo workspace member), which are neither. With no roots the
 * packages nothing depends on are taken as direct. A breadth-first walk from
 * there gives every entry `direct` (true, false, or null when unreachable)
 * and `parentIndex`, the nearest entry that pulls it in, so the shortest
 * path back to a direct dependency can be told.
 *
 * Entries that already say `direct` (go.mod, package.json) are left alone.
 *
 * What a fix needs on top of that, for each transitive entry:
 *  - `parentEdges`: every entry that pulls it in, nearest first (at most
 *    MAX_PARENTS), each with the range it asks for when the parser read one
 *    into the parent's `ranges` (child id -> range specifier);
 *  - `rootIndexes`: the direct dependencies its chains start from (at most
 *    MAX_ROOTS), which are what the project can actually change.
 * And for every entry, `dev`: true when only `devRoots` reach it. A parser
 * that read the lockfile's own dev flag sets `dev` itself, and that stands.
 */
export const MAX_PARENTS = 5;
export const MAX_ROOTS = 3;
// Roots are found by a walk from each direct dependency; past this many steps
// a huge graph keeps the roots found so far rather than stalling the check.
const ROOT_WALK_BUDGET = 2_000_000;

export function relate(found, { roots, selves = [], devRoots } = {}) {
  const byId = new Map();
  found.forEach((entry, i) => {
    if (entry.id !== undefined && !byId.has(entry.id)) byId.set(entry.id, i);
  });
  if (!byId.size) return found;

  const self = new Set(selves.map((id) => byId.get(id)).filter((i) => i !== undefined));
  let start = (roots ?? []).map((id) => byId.get(id)).filter((i) => i !== undefined);
  if (!roots) {
    const pulled = new Set();
    found.forEach((entry) => (entry.children ?? []).forEach((c) => pulled.add(byId.get(c))));
    start = found.map((_, i) => i).filter((i) => !pulled.has(i) && !self.has(i));
  }

  const seen = new Set();
  const queue = [];
  const order = []; // the order the walk took them: nearest the top first
  for (const i of start) {
    if (seen.has(i)) continue;
    seen.add(i);
    found[i].direct = true;
    queue.push(i);
  }
  for (const i of self) {
    if (seen.has(i)) continue;
    seen.add(i);
    queue.push(i);
  }
  for (let head = 0; head < queue.length; head++) {
    const i = queue[head];
    order.push(i);
    for (const c of found[i].children ?? []) {
      const j = byId.get(c);
      if (j === undefined || seen.has(j)) continue;
      seen.add(j);
      if (self.has(i)) found[j].direct = true;
      else {
        found[j].direct = false;
        found[j].parentIndex = i;
      }
      queue.push(j);
    }
  }
  found.forEach((entry, i) => {
    if (!seen.has(i) && entry.direct === undefined) entry.direct = null;
  });

  // Every way in to a transitive entry, in walk order, so the first edge is
  // the one that set parentIndex.
  for (const i of order) {
    if (self.has(i)) continue;
    const ranges = found[i].ranges;
    for (const c of found[i].children ?? []) {
      const j = byId.get(c);
      if (j === undefined || j === i || found[j].direct !== false) continue;
      const edges = (found[j].parentEdges ??= []);
      if (edges.length >= MAX_PARENTS || edges.some((e) => e.index === i)) continue;
      const range = typeof ranges?.[c] === 'string' ? ranges[c].trim() : '';
      edges.push(range ? { index: i, range } : { index: i });
    }
  }

  // Dev-only: reached from dev roots and from nothing else.
  if (devRoots) {
    const dev = new Set(devRoots.map((id) => byId.get(id)).filter((i) => i !== undefined));
    const prod = new Set();
    const walk = [...start, ...self].filter((i) => !dev.has(i));
    walk.forEach((i) => prod.add(i));
    for (let head = 0; head < walk.length; head++) {
      for (const c of found[walk[head]].children ?? []) {
        const j = byId.get(c);
        if (j === undefined || prod.has(j)) continue;
        prod.add(j);
        walk.push(j);
      }
    }
    for (const i of order) if (found[i].dev === undefined && !self.has(i)) found[i].dev = !prod.has(i);
  }

  // The direct dependencies each transitive entry hangs from. Runtime ones
  // first, so a dev tool does not take a slot a runtime root needs.
  const directs = order.filter((i) => found[i].direct === true).sort((a, b) => Number(found[a].dev === true) - Number(found[b].dev === true));
  let budget = ROOT_WALK_BUDGET;
  for (const r of directs) {
    const stack = [r];
    const visited = new Set(stack);
    while (stack.length && budget > 0) {
      const i = stack.pop();
      for (const c of found[i].children ?? []) {
        budget -= 1;
        const j = byId.get(c);
        // A direct dependency is its own root; the walk stops there.
        if (j === undefined || visited.has(j) || found[j].direct !== false) continue;
        visited.add(j);
        const rs = (found[j].rootIndexes ??= []);
        if (rs.length < MAX_ROOTS) rs.push(r);
        stack.push(j);
      }
    }
  }
  return found;
}

/** Names compare loosely where the registry does: PyPI and Composer. */
const looseName = (name) => String(name).toLowerCase().replace(/[-_.]+/g, '-');

/* ---------- parsers ---------- */

/** Every parser yields { name, version, approximate? } or records a skip. */

function parsePackageJson(text) {
  const json = JSON.parse(text);
  const found = [];
  const skipped = [];
  const blocks = ['dependencies', 'devDependencies', 'optionalDependencies'];

  for (const block of blocks) {
    const deps = json?.[block];
    if (!deps || typeof deps !== 'object') continue;
    for (const [name, specifier] of Object.entries(deps)) {
      const coerced = coerceVersion(specifier);
      if (!coerced) {
        skipped.push({ name, reason: `No concrete version in "${String(specifier).slice(0, 40)}".` });
        continue;
      }
      found.push({ name, ...coerced, direct: true });
    }
  }
  return { found, skipped };
}

const NPM_DEP_BLOCKS = ['dependencies', 'optionalDependencies', 'peerDependencies'];

function parsePackageLock(text) {
  const json = JSON.parse(text);
  const found = [];

  // v2 and v3 keep a flat map keyed by install path.
  if (json?.packages && typeof json.packages === 'object') {
    const all = json.packages;
    // Where Node would find `name` when required from the package at `from`:
    // its own node_modules first, then each one further up.
    const resolve = (from, name) => {
      let base = from;
      for (;;) {
        const candidate = `${base ? `${base}/` : ''}node_modules/${name}`;
        if (all[candidate]) return candidate;
        if (!base) return null;
        const up = base.lastIndexOf('/node_modules/');
        base = up >= 0 ? base.slice(0, up) : '';
      }
    };
    const childrenOf = (path, entry, blocks) =>
      blocks.flatMap((block) => Object.keys(entry?.[block] ?? {})).map((name) => resolve(path, name)).filter(Boolean);
    // The range each child is asked for at, keyed by the path it resolves to.
    const rangesOf = (path, entry) => {
      const ranges = {};
      for (const block of NPM_DEP_BLOCKS) {
        for (const [name, range] of Object.entries(entry?.[block] ?? {})) {
          const to = resolve(path, name);
          if (to && typeof range === 'string' && !(to in ranges)) ranges[to] = range;
        }
      }
      return ranges;
    };

    for (const [path, entry] of Object.entries(all)) {
      if (!path || !entry?.version || entry.link) continue;
      // "node_modules/a/node_modules/b" -> "b"; scopes keep their slash.
      const name = entry.name ?? path.split('node_modules/').pop();
      if (name) {
        found.push({
          name,
          version: entry.version,
          id: path,
          children: childrenOf(path, entry, NPM_DEP_BLOCKS),
          ranges: rangesOf(path, entry),
          // npm marks what only dev dependencies need; no flag is runtime.
          dev: entry.dev === true,
        });
      }
    }
    // The project's own dependencies, and its workspaces' (paths outside
    // node_modules), are the direct ones.
    const owners = Object.entries(all).filter(([path]) => !path.includes('node_modules/'));
    const roots = owners.flatMap(([path, entry]) => childrenOf(path, entry, ['devDependencies', ...NPM_DEP_BLOCKS]));
    const selves = owners.map(([path]) => path).filter(Boolean);
    return { found: relate(found, { roots, selves }), skipped: [] };
  }

  // v1 nests them instead, and says what each needs under `requires`.
  const walk = (deps, scope) => {
    for (const [name, entry] of Object.entries(deps ?? {})) {
      const id = `${scope}>${name}`;
      if (entry?.version && !/^(?:[a-z+]+:|github:)/i.test(entry.version)) {
        found.push({ name, version: entry.version, id, scope: id, requires: entry.requires ?? {}, dev: entry.dev === true });
      }
      if (entry?.dependencies) walk(entry.dependencies, id);
    }
  };
  walk(json?.dependencies, '');
  const ids = new Set(found.map((f) => f.id));
  for (const entry of found) {
    entry.children = [];
    entry.ranges = {};
    for (const [name, range] of Object.entries(entry.requires)) {
      // Its own nested copy first, then each enclosing scope's.
      let to = null;
      for (let scope = entry.scope; ; scope = scope.slice(0, scope.lastIndexOf('>'))) {
        if (ids.has(`${scope}>${name}`)) {
          to = `${scope}>${name}`;
          break;
        }
        if (!scope) break;
      }
      if (!to) continue;
      entry.children.push(to);
      if (typeof range === 'string') entry.ranges[to] = range;
    }
    delete entry.requires;
    delete entry.scope;
  }

  return { found: relate(found), skipped: [] };
}

/**
 * Just enough YAML for pnpm-lock.yaml: nested block mappings and scalars.
 * Flow collections (`{integrity: ...}`) stay raw strings and block sequences
 * are skipped, since nothing read from the lockfile is in either.
 */
function readYamlMappings(text) {
  const root = {};
  const stack = [{ indent: -1, obj: root }];
  const unquote = (v) => {
    const t = v.trim();
    if (t.startsWith("'") && t.endsWith("'") && t.length > 1) return t.slice(1, -1).replace(/''/g, "'");
    if (t.startsWith('"') && t.endsWith('"') && t.length > 1) return t.slice(1, -1).replace(/\\"/g, '"');
    return t;
  };
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || line.startsWith('- ') || line === '-') continue;
    const indent = raw.length - raw.trimStart().length;
    // A quoted key may hold a colon (a tarball URL); an unquoted one ends at
    // the first ": " or at a trailing ":".
    const m = line.match(/^('(?:[^']|'')*'|"(?:[^"\\]|\\.)*"|[^'"][^]*?):(?:\s+(.*))?$/);
    if (!m) continue;
    while (stack.length > 1 && stack[stack.length - 1].indent >= indent) stack.pop();
    const parent = stack[stack.length - 1].obj;
    const key = unquote(m[1]);
    const value = (m[2] ?? '').replace(/\s+#.*$/, '');
    if (value === '') {
      const child = {};
      parent[key] = child;
      stack.push({ indent, obj: child });
    } else {
      parent[key] = unquote(value);
    }
  }
  return root;
}

/**
 * pnpm-lock.yaml, lockfile v5.x, v6 and v9.
 *
 * `importers` (or, in a v5/v6 single project, the top-level dependency
 * blocks) are what the project asks for. Packages are keyed by name and
 * version with any peer suffix: `/qs/6.10.0` (v5), `/qs@6.10.0(peer@1)` (v6),
 * `qs@6.10.0` (v9, whose graph is under `snapshots`). Each package's
 * dependencies are resolved versions, not ranges, so no ranges are kept.
 * v5 and v6 flag what only dev dependencies need; v9 does not, so there it is
 * worked out from which importer block each root sits in.
 */
function parsePnpmLock(text) {
  // pnpm 10 may write a first document for its own tooling; the lockfile
  // proper is the last one.
  const docs = text
    .split(/^---[ \t]*$/m)
    .map(readYamlMappings)
    .filter((d) => d && d.lockfileVersion !== undefined);
  const doc = docs[docs.length - 1] ?? {};
  const v5 = parseFloat(String(doc.lockfileVersion)) < 6;
  const found = [];
  const skipped = [];

  // "qs@6.10.0(peer@1)" -> { name: "qs", ver: "6.10.0(peer@1)" }; v5 "qs/6.10.0_peer@1".
  const splitKey = (key) => {
    const k = String(key).replace(/^\//, '');
    // v5 peers are written with "+" for "/", so the last slash ends the name.
    if (v5) {
      const at = k.lastIndexOf('/');
      return at > 0 ? { name: k.slice(0, at), ver: k.slice(at + 1) } : null;
    }
    const base = k.replace(/\(.*$/, '');
    const at = base.lastIndexOf('@');
    return at > 0 ? { name: base.slice(0, at), ver: k.slice(at + 1) } : null;
  };
  // The version pnpm installed, without the peers it was resolved against.
  const plain = (ver) => ver.replace(/\(.*$/, '').replace(/_.*$/, '');
  // A dependency's value names its package: a version, an alias
  // ("string-width@4.2.3" or "/string-width@4.2.3"), or a link.
  const idOf = (name, value) => {
    const v = String(value ?? '').trim();
    if (!v || /^(?:link|file|workspace):/.test(v)) return null;
    if (v.startsWith('/')) {
      const s = splitKey(v);
      return s ? `${s.name}@${s.ver}` : null;
    }
    if (/^@?[^@\d(][^@]*@/.test(v)) {
      const s = splitKey(v);
      return s ? `${s.name}@${s.ver}` : null;
    }
    return `${name}@${v}`;
  };
  const versionOf = (dep) => (dep && typeof dep === 'object' ? dep.version : dep);

  const graph = doc.snapshots && typeof doc.snapshots === 'object' ? doc.snapshots : doc.packages;
  for (const [key, entry] of Object.entries(graph ?? {})) {
    const s = splitKey(key);
    if (!s) continue;
    const version = plain(s.ver);
    if (!/^\d/.test(version)) {
      skipped.push({ name: s.name, reason: 'Installed from a URL or git, not a registry version.' });
      continue;
    }
    const children = [];
    for (const block of ['dependencies', 'optionalDependencies']) {
      for (const [name, value] of Object.entries(entry?.[block] ?? {})) {
        const id = idOf(name, value);
        if (id) children.push(id);
      }
    }
    found.push({
      name: s.name,
      version,
      id: `${s.name}@${s.ver}`,
      children,
      ...(typeof entry?.dev === 'boolean' || entry?.dev === 'true' || entry?.dev === 'false'
        ? { dev: entry.dev === true || entry.dev === 'true' }
        : {}),
    });
  }

  const importers = doc.importers && typeof doc.importers === 'object' ? doc.importers : { '.': doc };
  const prodRoots = new Set();
  const devRoots = new Set();
  for (const importer of Object.values(importers)) {
    for (const block of ['dependencies', 'optionalDependencies', 'devDependencies']) {
      for (const [name, dep] of Object.entries(importer?.[block] ?? {})) {
        const id = idOf(name, versionOf(dep));
        if (id) (block === 'devDependencies' ? devRoots : prodRoots).add(id);
      }
    }
  }
  const roots = [...new Set([...prodRoots, ...devRoots])];
  return { found: relate(found, { roots, devRoots: [...devRoots].filter((id) => !prodRoots.has(id)) }), skipped };
}

function parsePipfileLock(text) {
  const json = JSON.parse(text);
  const found = [];
  const skipped = [];
  for (const block of ['default', 'develop']) {
    for (const [name, entry] of Object.entries(json?.[block] ?? {})) {
      const coerced = coerceVersion(entry?.version);
      if (!coerced) {
        skipped.push({ name, reason: 'No pinned version in the lock entry.' });
        continue;
      }
      found.push({ name, version: coerced.version, dev: block === 'develop' });
    }
  }
  return { found, skipped };
}

function parseComposerLock(text) {
  const json = JSON.parse(text);
  const found = [];
  for (const block of ['packages', 'packages-dev']) {
    for (const entry of json?.[block] ?? []) {
      const coerced = coerceVersion(entry?.version);
      if (!entry?.name || !coerced) continue;
      // php, ext-*, lib-* are the platform, not packages.
      const wants = Object.entries(entry.require ?? {}).filter(([n]) => n.includes('/'));
      const children = wants.map(([n]) => looseName(n));
      const ranges = Object.fromEntries(wants.filter(([, r]) => typeof r === 'string').map(([n, r]) => [looseName(n), r]));
      found.push({ name: entry.name, version: coerced.version, id: looseName(entry.name), children, ranges, dev: block === 'packages-dev' });
    }
  }
  return { found: relate(found), skipped: [] };
}

function parseYarnLock(text) {
  const found = [];
  // v1: `"lodash@^4.17.15":` then an indented `version "4.17.21"`.
  // Berry: `"lodash@npm:^4.17.15":` then `version: 4.17.21`.
  // Each entry's `dependencies:` block names what it needs by the same
  // specifiers the headers use, which is how the graph is joined up.
  const specOwner = new Map(); // "name@range" -> entry id
  let current = null; // { specs, name, version, deps, inDeps }
  const flush = () => {
    if (current?.name && current.version) {
      const id = current.specs[0];
      for (const spec of current.specs) specOwner.set(spec, id);
      found.push({ name: current.name, version: current.version, id, wants: current.deps });
    }
    current = null;
  };
  const unquote = (v) => v.trim().replace(/^"|"$/g, '');

  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trimEnd();
    if (!line || line.trimStart().startsWith('#')) continue;

    if (!/^\s/.test(line) && line.endsWith(':')) {
      flush();
      // A header lists every specifier resolving to this one entry.
      const specs = line.slice(0, -1).split(',').map(unquote).filter(Boolean);
      // Strip the specifier: everything from the last @ that is not the scope's.
      const at = specs[0]?.lastIndexOf('@') ?? -1;
      current = at > 0 ? { specs, name: specs[0].slice(0, at), version: null, deps: [], inDeps: false } : null;
      continue;
    }
    if (!current) continue;

    const indent = line.length - line.trimStart().length;
    const version = line.match(/^\s+version:?\s+"?([^"\s]+)"?$/);
    if (version && indent <= 2) {
      current.version = version[1];
      current.inDeps = false;
      continue;
    }
    if (/^\s+(?:dependencies|optionalDependencies):\s*$/.test(line)) {
      current.inDeps = true;
      continue;
    }
    if (indent <= 2) {
      current.inDeps = false;
      continue;
    }
    if (current.inDeps) {
      // v1: `    debug "^4.1.0"`; berry: `    debug: "npm:^4.1.0"`.
      const dep = line.trim().match(/^("?[^"\s:]+"?):?\s+(.+)$/);
      if (dep) current.deps.push([unquote(dep[1]), unquote(dep[2])]);
    }
  }
  flush();

  for (const entry of found) {
    entry.children = [];
    entry.ranges = {};
    for (const [name, range] of entry.wants) {
      const to = specOwner.get(`${name}@${range}`) ?? specOwner.get(`${name}@npm:${range}`);
      if (!to) continue;
      entry.children.push(to);
      // Berry writes "npm:^4.1.0"; the range is what follows the protocol.
      if (!(to in entry.ranges)) entry.ranges[to] = range.replace(/^npm:/, '');
    }
    delete entry.wants;
  }
  return { found: relate(found), skipped: [] };
}

function parseRequirements(text) {
  const found = [];
  const skipped = [];
  // pip-compile writes, under each pin, what brought it in:
  //   "    # via flask", or "    # via" then "    #   flask" lines, and
  //   "    # via -r requirements.in" for what the project asked for itself.
  let last = null;
  let inVia = false;
  let sawVia = false;
  const via = (entry, what) => {
    const name = what.trim();
    if (!name) return;
    sawVia = true;
    if (/^-r\b|^-c\b|\.in$|\.txt$/.test(name)) entry.selfVia = true;
    else entry.viaNames.push(looseName(name.split(/\s/)[0]));
  };

  for (const raw of text.split(/\r?\n/)) {
    const comment = raw.match(/^\s+#\s*(via\b)?\s*(.*)$/);
    if (comment && last) {
      if (comment[1]) {
        inVia = true;
        via(last, comment[2]);
      } else if (inVia) via(last, comment[2]);
      continue;
    }
    inVia = false;

    // Comments, blank lines, pip flags and includes.
    const line = raw.split(/\s+#|^#/)[0].trim();
    if (!line || line.startsWith('-') || line.startsWith('#')) continue;
    // A hash-pinned requirement continues over lines; the name/version is on
    // the first, and `--hash` fragments are ignored by the flag check above.
    const body = line.replace(/\\$/, '').trim();

    const match = body.match(/^([A-Za-z0-9._-]+)\s*(?:\[[^\]]*\])?\s*(.*)$/);
    if (!match) continue;
    const [, name, rest] = match;

    const pinned = rest.match(/===?\s*([^,;\s]+)/);
    if (pinned) {
      last = { name, version: pinned[1], id: looseName(name), viaNames: [] };
      found.push(last);
      continue;
    }
    const coerced = rest ? coerceVersion(rest) : null;
    if (coerced) {
      last = { name, version: coerced.version, approximate: true, id: looseName(name), viaNames: [] };
      found.push(last);
      continue;
    }
    last = null;
    skipped.push({ name, reason: rest ? `Unpinned specifier "${rest.slice(0, 30)}".` : 'No version given.' });
  }

  // Without pip-compile's notes there is no telling what is direct.
  if (!sawVia) {
    for (const entry of found) {
      delete entry.id;
      delete entry.viaNames;
    }
    return { found, skipped };
  }
  const byName = new Map(found.map((f) => [f.id, f]));
  for (const entry of found) {
    for (const name of entry.viaNames) {
      const parent = byName.get(name);
      if (parent) (parent.children ??= []).push(entry.id);
    }
  }
  const roots = found.filter((f) => f.selfVia).map((f) => f.id);
  for (const entry of found) {
    delete entry.viaNames;
    delete entry.selfVia;
  }
  return { found: relate(found, { roots }), skipped };
}

function parseGoMod(text) {
  const found = [];
  let inBlock = false;

  for (const raw of text.split(/\r?\n/)) {
    const line = raw.split('//')[0].trim();
    if (!line) continue;
    // Go marks what the module does not import itself.
    const direct = !/\/\/\s*indirect\b/.test(raw);

    if (/^require\s*\($/.test(line)) {
      inBlock = true;
      continue;
    }
    if (inBlock && line === ')') {
      inBlock = false;
      continue;
    }

    const single = line.match(/^require\s+(\S+)\s+(v\S+)$/);
    if (single) {
      found.push({ name: single[1], version: single[2].replace(/^v/, ''), direct });
      continue;
    }
    if (inBlock) {
      const entry = line.match(/^(\S+)\s+(v\S+)$/);
      // Replace/exclude directives sit outside the require block, so anything
      // in here with two fields is a module requirement.
      if (entry) found.push({ name: entry[1], version: entry[2].replace(/^v/, ''), direct });
    }
  }
  return { found, skipped: [] };
}

/**
 * Cargo.lock and poetry.lock are both TOML arrays of tables with the same two
 * fields we care about, so one reader serves both. Deliberately not a TOML
 * parser: it reads `name` and `version` inside `[[package]]` and nothing else.
 */
function parseTomlLock(text) {
  const found = [];
  let current = null;
  let table = null; // the [package.*] sub-table being read, if any
  let inDepsArray = false; // Cargo's multi-line `dependencies = [`

  const flush = () => {
    if (current?.name && current.version) {
      found.push({
        name: current.name,
        version: current.version,
        source: current.source ?? null,
        wants: current.wants,
        wantRanges: current.wantRanges,
        // poetry: `category = "dev"` before lock 2.0, `groups = [...]` after.
        ...(current.category ? { dev: current.category === 'dev' } : {}),
        ...(current.groups ? { dev: !current.groups.includes('main') } : {}),
      });
    }
    current = null;
    table = null;
    inDepsArray = false;
  };
  const cargoDeps = (chunk) => {
    for (const m of chunk.matchAll(/"([^"]+)"/g)) current.wants.push(m[1]);
  };

  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (/^\[\[(?:package|tool\.poetry\.)/.test(line) || line === '[[package]]') {
      flush();
      current = { wants: [], wantRanges: {} };
      continue;
    }
    if (inDepsArray) {
      cargoDeps(line);
      if (line.includes(']')) inDepsArray = false;
      continue;
    }
    // A sub-table of the package (poetry's [package.dependencies]) keeps it
    // open; any other table ends it.
    if (line.startsWith('[') && !line.startsWith('[[')) {
      if (current && /^\[package\.[A-Za-z-]+\]$/.test(line)) {
        table = line.slice(9, -1);
        continue;
      }
      flush();
      continue;
    }
    if (!current) continue;

    if (table) {
      if (table === 'dependencies') {
        const dep = line.match(/^"?([A-Za-z0-9._-]+)"?\s*=\s*(.*)$/);
        if (dep && !current.wants.includes(dep[1]) && dep[1].toLowerCase() !== 'python') {
          current.wants.push(dep[1]);
          // `click = ">=7.1.2"` or `click = {version = ">=7.1.2", ...}`; a
          // list of alternatives by marker has no one range, so none is kept.
          const range = dep[2].match(/^"([^"]*)"/) ?? dep[2].match(/^\{[^}]*\bversion\s*=\s*"([^"]*)"/);
          if (range && range[1].trim()) current.wantRanges[looseName(dep[1])] = range[1].trim();
        }
      }
      continue;
    }
    const field = line.match(/^(name|version|source|category)\s*=\s*"([^"]+)"/);
    if (field) {
      current[field[1]] = field[2];
      continue;
    }
    const groups = line.match(/^groups\s*=\s*\[([^\]]*)\]/);
    if (groups) {
      current.groups = [...groups[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
      continue;
    }
    const deps = line.match(/^dependencies\s*=\s*\[(.*)$/);
    if (deps) {
      cargoDeps(deps[1]);
      inDepsArray = !deps[1].includes(']');
    }
  }
  flush();

  // Cargo names a dependency "name" when one version is locked, else
  // "name version"; poetry by name alone.
  const byName = new Map();
  found.forEach((f) => {
    f.id = `${looseName(f.name)} ${f.version}`;
    if (!byName.has(looseName(f.name))) byName.set(looseName(f.name), []);
    byName.get(looseName(f.name)).push(f.id);
  });
  for (const f of found) {
    f.children = [];
    f.ranges = {};
    for (const w of f.wants) {
      const [n, v] = w.split(' ');
      const ids = byName.get(looseName(n)) ?? [];
      const to = v ? ids.find((id) => id === `${looseName(n)} ${v}`) : ids[0];
      if (!to) continue;
      f.children.push(to);
      // Cargo.lock names no ranges; poetry.lock does.
      const range = f.wantRanges[looseName(n)];
      if (range) f.ranges[to] = range;
    }
    delete f.wants;
    delete f.wantRanges;
  }
  // A Cargo package with no source is the workspace's own crate: what it
  // needs is direct. Poetry has no such entry, so the roots are inferred.
  const isCargo = found.some((f) => f.source);
  const selves = isCargo ? found.filter((f) => !f.source).map((f) => f.id) : [];
  for (const f of found) delete f.source;
  return { found: isCargo ? relate(found, { roots: [], selves }) : relate(found), skipped: [] };
}

function parseGemfileLock(text) {
  const found = [];
  const roots = [];
  let inSpecs = false;
  let inDependencies = false;
  let last = null;

  for (const raw of text.split(/\r?\n/)) {
    if (/^\s*specs:\s*$/.test(raw)) {
      inSpecs = true;
      continue;
    }
    // A new top-level section ends the spec list; DEPENDENCIES is what the
    // Gemfile asks for itself.
    if (/^\S/.test(raw)) {
      inSpecs = false;
      inDependencies = raw.trim() === 'DEPENDENCIES';
      continue;
    }
    if (inDependencies) {
      const dep = raw.match(/^ {2}([^\s!(]+)/);
      if (dep) roots.push(dep[1].toLowerCase());
      continue;
    }
    if (!inSpecs) continue;

    // Four-space entries are the gems themselves; six-space ones are what
    // each needs, by name, with a constraint rather than a version.
    const entry = raw.match(/^ {4}(\S+) \(([^)]+)\)\s*$/);
    if (entry) {
      const coerced = coerceVersion(entry[2]);
      last = coerced ? { name: entry[1], version: coerced.version, id: entry[1].toLowerCase(), children: [], ranges: {} } : null;
      if (last) found.push(last);
      continue;
    }
    const need = raw.match(/^ {6}(\S+)(?: \(([^)]+)\))?/);
    if (need && last) {
      const id = need[1].toLowerCase();
      last.children.push(id);
      if (need[2]) last.ranges[id] = need[2].trim();
    }
  }
  return { found: relate(found, roots.length ? { roots } : {}), skipped: [] };
}

const PARSERS = {
  'package.json': parsePackageJson,
  'package-lock.json': parsePackageLock,
  'npm-shrinkwrap.json': parsePackageLock,
  'yarn.lock': parseYarnLock,
  'pnpm-lock.yaml': parsePnpmLock,
  'requirements.txt': parseRequirements,
  'poetry.lock': parseTomlLock,
  'Pipfile.lock': parsePipfileLock,
  'go.mod': parseGoMod,
  'Cargo.lock': parseTomlLock,
  'Gemfile.lock': parseGemfileLock,
  'composer.lock': parseComposerLock,
};

/* ---------- detection ---------- */

/**
 * Work out which format was pasted.
 *
 * Callers can say, and should, but an agent handed a file by a user often will
 * not know - and guessing wrong is better diagnosed than guessed at, so the
 * caller is told what was detected.
 */
export function detectManifestType(text) {
  const sample = String(text ?? '');
  const head = sample.slice(0, 4000);

  if (/^\s*\{/.test(sample)) {
    // Distinguishing the JSON formats by their own marker fields rather than
    // by shape, which they partly share.
    if (/"lockfileVersion"\s*:/.test(head)) return 'package-lock.json';
    if (/"_meta"\s*:/.test(head) && /"pipfile-spec"/i.test(head)) return 'Pipfile.lock';
    if (/"packages-dev"\s*:/.test(head) || /"content-hash"\s*:/.test(head)) return 'composer.lock';
    if (/"dependencies"\s*:|"devDependencies"\s*:/.test(head)) return 'package.json';
    return null;
  }

  // pnpm: YAML opening with its lockfile version (after a `---` in pnpm 10).
  if (/^(?:---\s*\n)?lockfileVersion:\s*['"]?\d/.test(sample.trimStart())) return 'pnpm-lock.yaml';
  if (/^\s*module\s+\S+/m.test(head) || /^\s*go\s+\d+\.\d+/m.test(head)) return 'go.mod';
  if (/^\s*GEM\s*$/m.test(head) || /^\s*PLATFORMS\s*$/m.test(head)) return 'Gemfile.lock';
  if (/^\[\[package\]\]/m.test(head)) {
    // Both Cargo and poetry use [[package]]; poetry writes a metadata table.
    return /python-versions|content-hash|\[metadata\]/.test(sample) && !/\[\[package\]\][\s\S]*?source\s*=\s*"registry\+https:\/\/github\.com\/rust-lang/.test(sample)
      ? 'poetry.lock'
      : 'Cargo.lock';
  }
  if (/^__metadata:|^# yarn lockfile/m.test(head) || /^"[^"]+@(?:npm:)?[^"]*":\s*$/m.test(head)) return 'yarn.lock';
  if (/^[A-Za-z0-9._-]+\s*(?:\[[^\]]*\])?\s*[=<>~!]=/m.test(head)) return 'requirements.txt';

  return null;
}

/* ---------- entry point ---------- */

/**
 * Parse a pasted manifest into coordinates.
 *
 * Always resolves to a result: a manifest that cannot be parsed comes back
 * with an `error` and an empty list, because a dependency sweep that silently
 * returns "nothing vulnerable" for an unreadable file is worse than one that
 * says it could not read the file.
 */
export function parseManifest(text, { type, ecosystem, max = 1000 } = {}) {
  const body = String(text ?? '');
  if (!body.trim()) return { packages: [], skipped: [], error: 'The manifest was empty.' };

  const detected = type && PARSERS[type] ? type : detectManifestType(body);
  if (!detected) {
    return {
      packages: [],
      skipped: [],
      error:
        `Could not tell which manifest format this is. Pass manifestType as one of: ${MANIFEST_TYPE_IDS.join(', ')}.`,
    };
  }

  let parsed;
  try {
    parsed = PARSERS[detected](body);
  } catch (error) {
    return { packages: [], skipped: [], detected, error: `${detected} could not be parsed: ${error.message}` };
  }

  const eco = normalizeEcosystem(ecosystem) ?? MANIFEST_TYPES[detected].ecosystem;

  // One coordinate per name+version. A lockfile lists the same package at the
  // same version many times over, once per place it is installed.
  const seen = new Set();
  const packages = [];
  let truncated = 0;

  const found = parsed.found;
  const kept = new Map(); // key -> index in packages
  const bare = (v) => String(v).replace(/^v/, '');
  const ref = (e) => ({ name: e.name, version: bare(e.version) });
  // What pulls an entry in, and the direct dependencies it hangs from: added
  // to a package once per name@version, up to the caps.
  const addUnique = (list, item, cap) => {
    if (list.length < cap && !list.some((x) => x.name === item.name && x.version === item.version)) list.push(item);
  };
  const mergeWays = (pkg, entry) => {
    for (const edge of entry.parentEdges ?? []) {
      const p = found[edge.index];
      if (p?.name && p.version) addUnique((pkg.parents ??= []), { ...ref(p), ...(edge.range ? { range: edge.range.slice(0, 100) } : {}) }, MAX_PARENTS);
    }
    for (const i of entry.rootIndexes ?? []) {
      const r = found[i];
      if (r?.name && r.version) addUnique((pkg.roots ??= []), ref(r), MAX_ROOTS);
    }
  };
  for (const entry of found) {
    const name = String(entry.name ?? '').trim();
    if (!name || !entry.version) continue;
    const key = `${eco}|${name}|${entry.version}`;
    const parent = Number.isInteger(entry.parentIndex) ? found[entry.parentIndex] : null;
    if (seen.has(key)) {
      // Installed in several places: direct if the project asks for it
      // anywhere, otherwise the first place that says what pulled it in,
      // with every other way in added; dev only if dev everywhere.
      const pkg = packages[kept.get(key)];
      if (!pkg) continue;
      if (entry.dev !== true) delete pkg.dev;
      if (entry.direct === true && pkg.direct !== true) {
        pkg.direct = true;
        delete pkg.parent;
        delete pkg.parents;
        delete pkg.roots;
      } else if (pkg.direct !== true && entry.direct === false) {
        if (!pkg.parent && parent) {
          pkg.direct = false;
          pkg.parent = ref(parent);
        }
        if (pkg.direct === false) mergeWays(pkg, entry);
      }
      continue;
    }
    seen.add(key);

    if (packages.length >= max) {
      truncated += 1;
      continue;
    }
    kept.set(key, packages.length);
    // The shortest chain from a direct dependency down to its parent, as the
    // walk found it: the first name is what the project lists itself.
    const chain = [];
    if (entry.direct === false) {
      const visited = new Set();
      for (let j = entry.parentIndex; Number.isInteger(j) && found[j] && !visited.has(j); j = found[j].parentIndex) {
        visited.add(j);
        chain.unshift(found[j].name);
        if (found[j].direct === true) break;
      }
    }
    const pkg = {
      name,
      ecosystem: eco,
      version: bare(entry.version),
      ...(entry.approximate ? { approximate: true } : {}),
      ...(typeof entry.direct === 'boolean' ? { direct: entry.direct } : {}),
      ...(entry.direct === false && parent ? { parent: ref(parent) } : {}),
      ...(entry.dev === true ? { dev: true } : {}),
      ...(chain.length ? { chain: chain.length > MAX_CHAIN ? [chain[0], '…', ...chain.slice(-(MAX_CHAIN - 2))] : chain } : {}),
    };
    if (entry.direct === false) mergeWays(pkg, entry);
    packages.push(pkg);
  }

  let tool = TOOL_OF[detected] ?? null;
  if (detected === 'yarn.lock' && /^__metadata:/m.test(body)) tool = 'yarn-berry';
  if (detected === 'requirements.txt' && packages.some((p) => typeof p.direct === 'boolean')) tool = 'pip-compile';

  return {
    packages,
    skipped: parsed.skipped ?? [],
    detected,
    ecosystem: eco,
    tool,
    // Exact only if the format is a lockfile *and* nothing had to be coerced:
    // a requirements.txt line like "requests>=2.0" is a range, whatever the
    // file's format usually holds.
    exactVersions: MANIFEST_TYPES[detected].exact && !packages.some((p) => p.approximate),
    ...(truncated ? { truncated } : {}),
  };
}

/**
 * The manifest half of a sweep's answer, shaped once.
 *
 * Both the MCP tool and the HTTP route report this, and they drifted apart the
 * first time each shaped it for itself - the route forgot to pass on that a
 * package.json's versions are approximate, which is exactly the caveat a
 * caller must not lose.
 */
export function describeManifest(parsed, { max } = {}) {
  return {
    format: parsed.detected,
    ecosystem: parsed.ecosystem,
    packagesFound: parsed.packages.length,
    exactVersions: parsed.exactVersions,
    ...(parsed.exactVersions
      ? {}
      : {
          note:
            'This format states version ranges, not installed versions. Each was coerced to the ' +
            'lowest version the range admits, so a finding may not apply to what is actually ' +
            'installed - paste the lockfile for an exact answer.',
        }),
    ...(parsed.truncated ? { notChecked: parsed.truncated, ...(max ? { truncatedAt: max } : {}) } : {}),
    ...(parsed.skipped?.length ? { unreadable: parsed.skipped.slice(0, 20) } : {}),
  };
}

export default { parseManifest, describeManifest, detectManifestType, coerceVersion, normalizeEcosystem, ECOSYSTEMS, MANIFEST_TYPES };
