/*
 * Which packages a project lists itself and which arrive through another, as
 * each lockfile format records it, and how the inventory keeps and reads that.
 *
 *   node test/dependency-graph.mjs
 */

process.env.MONGODB_URI = '';
process.env.DISK_CACHE = 'false';

const { parseManifest, relate } = await import('../src/lib/manifests.js');
const { inventoryPackages, readLists, inventoryIndex } = await import('../src/lib/scanHistory.js');

let pass = 0;
let fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`);
};

/** name@version -> [direct, parent name] */
const graph = (text, type) => {
  const result = parseManifest(text, { type });
  return Object.fromEntries((result.packages ?? []).map((p) => [`${p.name}@${p.version}`, [p.direct ?? null, p.parent?.name ?? null]]));
};
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/* ---------- each format ---------- */

{
  const g = graph(JSON.stringify({ lockfileVersion: 3, packages: {
    '': { name: 'app', dependencies: { express: '^4', lodash: '^4' }, devDependencies: { jest: '^29' } },
    'node_modules/express': { version: '4.18.2', dependencies: { 'body-parser': '1.20.1', qs: '6.11.0' } },
    'node_modules/body-parser': { version: '1.20.1', dependencies: { qs: '6.11.0' } },
    'node_modules/body-parser/node_modules/qs': { version: '6.10.0' },
    'node_modules/qs': { version: '6.11.0' },
    'node_modules/lodash': { version: '4.17.15' },
    'node_modules/jest': { version: '29.0.0', dependencies: { lodash: '^4' } },
    'node_modules/a': { version: '1.0.0', dependencies: { b: '1' } },
    'node_modules/b': { version: '1.0.0', dependencies: { a: '1' } },
  } }), 'package-lock.json');
  check('package-lock: what the project lists is direct, dev dependencies included',
    g['express@4.18.2'][0] === true && g['jest@29.0.0'][0] === true);
  check('package-lock: a nested node_modules copy belongs to the package it sits under',
    same(g['qs@6.10.0'], [false, 'body-parser']) && same(g['qs@6.11.0'], [false, 'express']));
  check('package-lock: a package both listed and pulled in counts as direct', g['lodash@4.17.15'][0] === true);
  check('package-lock: a cycle nothing reaches neither hangs nor guesses', g['a@1.0.0'][0] === null && g['b@1.0.0'][0] === null);
}

check('package-lock v1: requires are the edges',
  same(graph(JSON.stringify({ lockfileVersion: 1, dependencies: { express: { version: '4.18.2', requires: { qs: '6' } }, qs: { version: '6.11.0' } } }), 'package-lock.json'),
    { 'express@4.18.2': [true, null], 'qs@6.11.0': [false, 'express'] }));

check('yarn v1: dependencies blocks are the edges',
  same(graph('# yarn lockfile v1\n\nexpress@^4.18.0:\n  version "4.18.2"\n  dependencies:\n    qs "6.11.0"\n\nqs@6.11.0:\n  version "6.11.0"\n', 'yarn.lock'),
    { 'express@4.18.2': [true, null], 'qs@6.11.0': [false, 'express'] }));

check('yarn berry: dependencies resolve through their npm: specs',
  same(graph('__metadata:\n  version: 6\n\n"express@npm:^4.18.0":\n  version: 4.18.2\n  resolution: "express@npm:4.18.2"\n  dependencies:\n    qs: "npm:6.11.0"\n  languageName: node\n\n"qs@npm:6.11.0":\n  version: 6.11.0\n', 'yarn.lock'),
    { 'express@4.18.2': [true, null], 'qs@6.11.0': [false, 'express'] }));

{
  const g = graph('version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n "serde",\n "time 0.3.1",\n]\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\ndependencies = ["itoa"]\n\n[[package]]\nname = "itoa"\nversion = "1.0.0"\nsource = "registry+x"\n\n[[package]]\nname = "time"\nversion = "0.3.1"\nsource = "registry+x"\n', 'Cargo.lock');
  check("Cargo.lock: the workspace's own dependencies are direct, theirs transitive",
    g['serde@1.0.0'][0] === true && g['time@0.3.1'][0] === true && same(g['itoa@1.0.0'], [false, 'serde']));
}

check('poetry.lock: [package.dependencies] are the edges, names compared loosely',
  same(graph('[[package]]\nname = "flask"\nversion = "2.0.0"\n\n[package.dependencies]\nclick = ">=7.1.2"\nJinja2 = ">=3.0"\n\n[[package]]\nname = "click"\nversion = "8.0.0"\n\n[[package]]\nname = "jinja2"\nversion = "3.0.0"\n\n[package.dependencies]\nMarkupSafe = ">=2.0"\n\n[[package]]\nname = "markupsafe"\nversion = "2.0.0"\n', 'poetry.lock'),
    { 'flask@2.0.0': [true, null], 'click@8.0.0': [false, 'flask'], 'jinja2@3.0.0': [false, 'flask'], 'markupsafe@2.0.0': [false, 'jinja2'] }));

check('Gemfile.lock: DEPENDENCIES are direct, indented specs transitive',
  same(graph('GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n    rails (7.0.0)\n      rack (~> 2.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rails (~> 7.0)\n', 'Gemfile.lock'),
    { 'rack@2.2.3': [false, 'rails'], 'rails@7.0.0': [true, null] }));

check('composer.lock: require entries are the edges, platform requirements ignored',
  same(graph(JSON.stringify({ packages: [{ name: 'laravel/framework', version: 'v10.0.0', require: { php: '^8', 'symfony/console': '^6' } }, { name: 'symfony/console', version: 'v6.0.0' }] }), 'composer.lock'),
    { 'laravel/framework@10.0.0': [true, null], 'symfony/console@6.0.0': [false, 'laravel/framework'] }));

check('go.mod: // indirect is transitive, with no parent to name',
  same(graph('module x\n\ngo 1.21\n\nrequire (\n\tgolang.org/x/net v0.17.0\n\tgithub.com/a/b v1.0.0 // indirect\n)\n', 'go.mod'),
    { 'golang.org/x/net@0.17.0': [true, null], 'github.com/a/b@1.0.0': [false, null] }));

check('requirements.txt from pip-compile: # via comments give the relation',
  same(graph('flask==2.0.0\n    # via -r requirements.in\nclick==8.0.0\n    # via flask\njinja2==3.0.0\n    # via\n    #   flask\n    #   other\n', 'requirements.txt'),
    { 'flask@2.0.0': [true, null], 'click@8.0.0': [false, 'flask'], 'jinja2@3.0.0': [false, 'flask'] }));

check('a plain requirements.txt says nothing, and nothing is guessed',
  same(graph('flask==2.0.0\nclick==8.0.0\n', 'requirements.txt'), { 'flask@2.0.0': [null, null], 'click@8.0.0': [null, null] }));

check('package.json: everything it lists is direct',
  same(graph(JSON.stringify({ dependencies: { lodash: '^4.17.15' } }), 'package.json'), { 'lodash@4.17.15': [true, null] }));

{
  // With no list of roots, the roots are what nothing depends on.
  const found = [
    { id: 'top', name: 'top', version: '1', children: ['mid'] },
    { id: 'mid', name: 'mid', version: '1', children: ['leaf'] },
    { id: 'leaf', name: 'leaf', version: '1', children: [] },
  ];
  relate(found, {});
  check('with no roots given, what nothing depends on is direct',
    found[0].direct === true && found[1].direct === false && found[2].direct === false && found[2].parentIndex === 1);
}

/* ---------- what a fix needs: every parent, its range, the roots, dev ---------- */

const pkgs = (text, type) => Object.fromEntries((parseManifest(text, { type }).packages ?? []).map((p) => [`${p.name}@${p.version}`, p]));

{
  const p = pkgs(JSON.stringify({ lockfileVersion: 3, packages: {
    '': { name: 'app', dependencies: { express: '^4', lodash: '^4' }, devDependencies: { jest: '^29' } },
    'node_modules/express': { version: '4.18.2', dependencies: { 'body-parser': '1.20.1', qs: '~6.11.0' } },
    'node_modules/body-parser': { version: '1.20.1', dependencies: { qs: '6.11.0' } },
    'node_modules/qs': { version: '6.11.0' },
    'node_modules/lodash': { version: '4.17.15' },
    'node_modules/jest': { version: '29.0.0', dev: true, dependencies: { minimist: '^1.2.0', lodash: '^4.17.0' } },
    'node_modules/minimist': { version: '1.2.5', dev: true },
  } }), 'package-lock.json');
  check('package-lock: every parent is kept, nearest first, with the range it asks for',
    same(p['qs@6.11.0'].parents, [{ name: 'express', version: '4.18.2', range: '~6.11.0' }, { name: 'body-parser', version: '1.20.1', range: '6.11.0' }]), JSON.stringify(p['qs@6.11.0'].parents));
  check('package-lock: a deep package names the direct dependency it hangs from', same(p['qs@6.11.0'].roots, [{ name: 'express', version: '4.18.2' }]));
  check("package-lock: npm's dev flag marks dev-only packages, direct or not", p['jest@29.0.0'].dev === true && p['minimist@1.2.5'].dev === true);
  check('package-lock: runtime packages carry no dev flag', !('dev' in p['express@4.18.2']) && !('dev' in p['qs@6.11.0']) && !('dev' in p['lodash@4.17.15']));
  check('a direct package carries no parents or roots', !('parents' in p['express@4.18.2']) && !('roots' in p['lodash@4.17.15']));
}

{
  // The same version installed twice, under two different parents.
  const p = pkgs(JSON.stringify({ lockfileVersion: 3, packages: {
    '': { dependencies: { a: '1', b: '1' } },
    'node_modules/a': { version: '1.0.0', dependencies: { x: '^1.0.0' } },
    'node_modules/a/node_modules/x': { version: '1.0.0' },
    'node_modules/b': { version: '1.0.0', dependencies: { x: '1.0.0' } },
    'node_modules/b/node_modules/x': { version: '1.0.0', dev: true },
  } }), 'package-lock.json');
  const x = p['x@1.0.0'];
  check('installed in two places: both parents and both roots are merged', x.parents.length === 2 && x.roots.length === 2, JSON.stringify(x));
  check('installed in two places: dev only if dev in every place', !('dev' in x));
}

check('package-lock v1: requires give the range',
  same(pkgs(JSON.stringify({ lockfileVersion: 1, dependencies: { express: { version: '4.18.2', requires: { qs: '~6.11.0' } }, qs: { version: '6.11.0' } } }), 'package-lock.json')['qs@6.11.0'].parents,
    [{ name: 'express', version: '4.18.2', range: '~6.11.0' }]));

check('yarn berry: the range is kept without its npm: protocol',
  same(pkgs('__metadata:\n  version: 6\n\n"express@npm:^4.18.0":\n  version: 4.18.2\n  dependencies:\n    qs: "npm:~6.11.0"\n\n"qs@npm:~6.11.0":\n  version: 6.11.0\n', 'yarn.lock')['qs@6.11.0'].parents,
    [{ name: 'express', version: '4.18.2', range: '~6.11.0' }]));

{
  const p = pkgs(JSON.stringify({
    packages: [{ name: 'laravel/framework', version: 'v10.0.0', require: { php: '^8', 'symfony/console': '^6.2' } }, { name: 'symfony/console', version: 'v6.0.0' }],
    'packages-dev': [{ name: 'phpunit/phpunit', version: '10.0.0' }],
  }), 'composer.lock');
  check('composer.lock: require gives the range, packages-dev is dev',
    p['symfony/console@6.0.0'].parents[0].range === '^6.2' && p['phpunit/phpunit@10.0.0'].dev === true && !('dev' in p['symfony/console@6.0.0']));
}

{
  const p = pkgs('[[package]]\nname = "flask"\nversion = "2.0.0"\ncategory = "main"\n\n[package.dependencies]\nclick = ">=7.1.2"\nJinja2 = {version = ">=3.0", optional = true}\n\n[[package]]\nname = "click"\nversion = "8.0.0"\ncategory = "main"\n\n[[package]]\nname = "jinja2"\nversion = "3.0.0"\ncategory = "main"\n\n[[package]]\nname = "pytest"\nversion = "7.0.0"\ncategory = "dev"\n', 'poetry.lock');
  check('poetry.lock: plain and table ranges are kept', p['click@8.0.0'].parents[0].range === '>=7.1.2' && p['jinja2@3.0.0'].parents[0].range === '>=3.0', JSON.stringify(p['jinja2@3.0.0']));
  check('poetry.lock: category = "dev" is dev', p['pytest@7.0.0'].dev === true && !('dev' in p['flask@2.0.0']));
  const g2 = pkgs('[[package]]\nname = "pytest"\nversion = "7.0.0"\ngroups = ["dev"]\n\n[[package]]\nname = "flask"\nversion = "2.0.0"\ngroups = ["main", "dev"]\n', 'poetry.lock');
  check('poetry.lock 2.x: groups without main are dev', g2['pytest@7.0.0'].dev === true && !('dev' in g2['flask@2.0.0']));
}

check('Gemfile.lock: the constraint under a spec is its range',
  pkgs('GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n    rails (7.0.0)\n      rack (>= 2.2.0, < 4)\n\nDEPENDENCIES\n  rails\n', 'Gemfile.lock')['rack@2.2.3'].parents[0].range === '>= 2.2.0, < 4');

check('Cargo.lock names no ranges, so none are made up',
  !('range' in pkgs('[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["serde"]\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+x"\ndependencies = ["itoa"]\n\n[[package]]\nname = "itoa"\nversion = "1.0.0"\nsource = "registry+x"\n', 'Cargo.lock')['itoa@1.0.0'].parents[0]));

{
  const p = pkgs(JSON.stringify({ default: { flask: { version: '==2.0.0' }, click: { version: '==8.0.0' } }, develop: { pytest: { version: '==7.0.0' }, click: { version: '==8.0.0' } } }), 'Pipfile.lock');
  check('Pipfile.lock: develop-only is dev, in both is not', p['pytest@7.0.0'].dev === true && !('dev' in p['click@8.0.0']) && !('dev' in p['flask@2.0.0']));
}

/* ---------- pnpm-lock.yaml ---------- */

const PNPM_V9 = `lockfileVersion: '9.0'

settings:
  autoInstallPeers: true

importers:

  .:
    dependencies:
      express:
        specifier: ^4.18.0
        version: 4.18.2
      react-dom:
        specifier: ^18.2.0
        version: 18.2.0(react@18.2.0)
      strip:
        specifier: npm:strip-ansi@^6.0.1
        version: strip-ansi@6.0.1
    devDependencies:
      vitest:
        specifier: ^1.0.0
        version: 1.0.0

  packages/ui:
    dependencies:
      app:
        specifier: workspace:*
        version: link:../..
      '@scope/kit':
        specifier: ^2.0.0
        version: 2.0.0

packages:

  express@4.18.2:
    resolution: {integrity: sha512-aaa}
    engines: {node: '>= 0.10.0'}

  qs@6.11.0:
    resolution: {integrity: sha512-bbb}

snapshots:

  '@scope/kit@2.0.0':
    dependencies:
      qs: 6.11.0

  express@4.18.2:
    dependencies:
      body-parser: 1.20.1
      qs: 6.11.0

  body-parser@1.20.1:
    dependencies:
      qs: 6.11.0

  qs@6.11.0: {}

  react@18.2.0: {}

  react-dom@18.2.0(react@18.2.0):
    dependencies:
      react: 18.2.0

  strip-ansi@6.0.1: {}

  vitest@1.0.0:
    dependencies:
      tinyspy: 2.0.0

  tinyspy@2.0.0: {}
`;

check('pnpm: detected from its lockfileVersion line', parseManifest(PNPM_V9).detected === 'pnpm-lock.yaml');
check('pnpm: detected after the first document of pnpm 10', parseManifest(`---\nlockfileVersion: '9.0'\n\nimporters:\n  .:\n    configDependencies: {}\n\n---\n${PNPM_V9}`).detected === 'pnpm-lock.yaml');

{
  const p = pkgs(PNPM_V9, 'pnpm-lock.yaml');
  check('pnpm v9: importers are direct, snapshots give the edges',
    p['express@4.18.2'].direct === true && p['qs@6.11.0'].direct === false && p['body-parser@1.20.1'].parent.name === 'express', JSON.stringify(p['qs@6.11.0']));
  check('pnpm v9: a peer suffix is not part of the version', p['react-dom@18.2.0']?.direct === true && p['react@18.2.0']?.direct === false);
  check('pnpm v9: an npm: alias resolves to the real package', p['strip-ansi@6.0.1']?.direct === true);
  check('pnpm v9: a workspace link is not a package', !Object.keys(p).some((k) => k.startsWith('app@')));
  check('pnpm v9: every workspace importer is a root', p['@scope/kit@2.0.0']?.direct === true);
  check('pnpm v9: qs hangs from express and the workspace kit',
    same(p['qs@6.11.0'].roots.map((r) => r.name).sort(), ['@scope/kit', 'express']) && p['qs@6.11.0'].parents.length === 3, JSON.stringify(p['qs@6.11.0']));
  check('pnpm v9: dev-only worked out from devDependencies', p['vitest@1.0.0'].dev === true && p['tinyspy@2.0.0'].dev === true && !('dev' in p['qs@6.11.0']));
  check('pnpm v9: versions are exact', parseManifest(PNPM_V9).exactVersions === true);
  const twoDocs = pkgs(`---\nlockfileVersion: '9.0'\n\nimporters:\n  .:\n    configDependencies: {}\n\n---\n${PNPM_V9}`, 'pnpm-lock.yaml');
  check('pnpm 10: the lockfile proper is the last document', twoDocs['express@4.18.2']?.direct === true);
}

{
  const p = pkgs(`lockfileVersion: '6.0'

dependencies:
  express:
    specifier: ^4.18.0
    version: 4.18.2

devDependencies:
  '@types/node':
    specifier: ^20.0.0
    version: 20.0.0

packages:

  /@types/node@20.0.0:
    resolution: {integrity: sha512-ccc}
    dev: true

  /express@4.18.2:
    resolution: {integrity: sha512-aaa}
    dependencies:
      qs: 6.11.0
    dev: false

  /qs@6.11.0:
    resolution: {integrity: sha512-bbb}
    dev: false
`, 'pnpm-lock.yaml');
  check('pnpm v6: top-level blocks are the roots, /name@version keys the packages',
    p['express@4.18.2']?.direct === true && p['qs@6.11.0']?.parent?.name === 'express' && p['@types/node@20.0.0']?.direct === true, JSON.stringify(Object.keys(p)));
  check("pnpm v6: the lockfile's own dev flag is used", p['@types/node@20.0.0'].dev === true && !('dev' in p['qs@6.11.0']));
}

{
  const p = pkgs(`lockfileVersion: 5.4

specifiers:
  '@babel/core': ^7.0.0
  react-dom: ^18.2.0

dependencies:
  '@babel/core': 7.0.0
  react-dom: 18.2.0_react@18.2.0

packages:

  /@babel/core/7.0.0:
    resolution: {integrity: sha512-ddd}
    dependencies:
      debug: 4.3.4
    dev: false

  /debug/4.3.4:
    resolution: {integrity: sha512-eee}
    dev: false

  /react-dom/18.2.0_react@18.2.0:
    resolution: {integrity: sha512-fff}
    dependencies:
      react: 18.2.0
    dev: false

  /react/18.2.0:
    resolution: {integrity: sha512-ggg}
    dev: false
`, 'pnpm-lock.yaml');
  check('pnpm v5: /name/version keys, scoped names and _peer suffixes',
    p['@babel/core@7.0.0']?.direct === true && p['debug@4.3.4']?.parent?.name === '@babel/core' && p['react-dom@18.2.0']?.direct === true && p['react@18.2.0']?.direct === false,
    JSON.stringify(Object.keys(p)));
}

/* ---------- what the inventory keeps ---------- */

const lock = JSON.stringify({ lockfileVersion: 3, packages: {
  '': { name: 'web', dependencies: { express: '^4', lodash: '^4' } },
  'node_modules/express': { version: '4.18.2', dependencies: { 'body-parser': '1' } },
  'node_modules/body-parser': { version: '1.20.1', dependencies: { qs: '6' } },
  'node_modules/qs': { version: '6.10.0' },
  'node_modules/lodash': { version: '4.17.15' },
} });
const parsed = parseManifest(lock, { type: 'package-lock.json' }).packages.map((p) => ({ ...p, ecosystem: 'npm' }));
const list = inventoryPackages(parsed);
const at = (name) => list.findIndex((t) => t[1] === name);
check('the kept list flags direct (2) and transitive (4), with the index of the parent',
  list[at('express')][3] === 2 && list[at('qs')][3] === 4 && list[at('qs')][4] === at('body-parser') && list[at('body-parser')][4] === at('express'),
  JSON.stringify(list));
check('the kept list holds nothing but coordinates, flags and a parent index',
  list.every((t) => t.length <= 5 && t.slice(0, 3).every((v) => typeof v === 'string')));

{
  const { projects, uses } = readLists([{ id: 's1', label: 'web', created_at: '2026-12-18T00:00:00Z', packages: list }]);
  const qs = uses.get('npm\u0000qs\u00006.10.0')[0];
  const express = uses.get('npm\u0000express\u00004.18.2')[0];
  check('a transitive package reads with the chain from the direct dependency down',
    projects.length === 1 && qs.rel === 'transitive' && same(qs.via, ['express', 'body-parser']), JSON.stringify(qs));
  check('a direct package reads as direct, with no chain', express.rel === 'direct' && express.via.length === 0);
}

{
  // A long chain keeps the top and the nearest two.
  const long = [['npm', 'a', '1', 2], ['npm', 'b', '1', 4, 0], ['npm', 'c', '1', 4, 1], ['npm', 'd', '1', 4, 2], ['npm', 'e', '1', 4, 3], ['npm', 'f', '1', 4, 4], ['npm', 'g', '1', 4, 5]];
  const { uses } = readLists([{ id: 's', label: 'x', created_at: '2026-12-18T00:00:00Z', packages: long }]);
  check('a chain longer than four is shortened, top kept', same(uses.get('npm\u0000g\u00001')[0].via, ['a', '…', 'e', 'f']), JSON.stringify(uses.get('npm\u0000g\u00001')[0].via));

  const loop = [['npm', 'x', '1', 4, 1], ['npm', 'y', '1', 4, 0]];
  const { uses: loopUses } = readLists([{ id: 's', label: 'x', created_at: '2026-12-18T00:00:00Z', packages: loop }]);
  check('a parent cycle in a stored list ends, not hangs', loopUses.get('npm\u0000x\u00001')[0].via.length <= 2);
}

{
  // Lists kept before the relation was read: [eco, name, version] or a 4th element of 1.
  const index = inventoryIndex([{ id: 'old', label: 'legacy', created_at: '2026-12-01T00:00:00Z', packages: [['npm', 'lodash', '4.17.15'], ['npm', 'react', '^18.0.0', 1]], result: {} }]);
  const react = index.packages.find((p) => p.name === 'react');
  check('an older list still reads: relation unknown, approximate kept',
    index.totals.unknownRelation === 2 && react.rel === null && react.versions[0].approximate === true, JSON.stringify(index.totals));
}

{
  const index = inventoryIndex([
    { id: 'w', label: 'web', created_at: '2026-12-18T00:00:00Z', packages: list, result: {} },
    { id: 'a', label: 'admin', created_at: '2026-12-17T00:00:00Z', packages: [['npm', 'qs', '6.10.0', 2]], result: {} },
  ]);
  const qs = index.packages.find((p) => p.name === 'qs');
  const paths = qs.versions[0].paths;
  check('one version used two ways in two projects keeps both, aligned with its projects',
    qs.versions[0].projects.length === 2 && paths.some((p) => p.rel === 'direct') && paths.some((p) => p.rel === 'transitive'), JSON.stringify(qs.versions[0]));
  check('a package direct anywhere reads as direct', qs.rel === 'direct');
  check('totals count direct and transitive packages', index.totals.direct >= 3 && index.totals.transitive >= 1, JSON.stringify(index.totals));
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exitCode = 1;
