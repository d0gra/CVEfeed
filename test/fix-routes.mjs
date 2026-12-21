/*
 * What to change to fix a vulnerable package: the route, the command in the
 * project's own tool, and the fix list built from them. Hermetic: OSV is
 * answered from records written here, nothing else is reachable.
 *
 *   node test/fix-routes.mjs
 */
process.env.MONGODB_URI = '';
process.env.DISK_CACHE = 'false';

import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

process.env.DISK_CACHE_DIR = mkdtempSync(join(tmpdir(), 'cvefeed-fix-routes-'));

// One advisory per package, fixed at the version given.
const ADVISORIES = {
  'npm|qs': ['GHSA-qs00-0000-0000', '6.10.3'],
  'npm|path-to-regexp': ['GHSA-ptr0-0000-0000', '0.1.12'],
  'npm|lodash': ['GHSA-lod0-0000-0000', '4.17.21'],
  'npm|minimist': ['GHSA-min0-0000-0000', '1.2.6'],
  'npm|left-pad': ['GHSA-lp00-0000-0000', null],
};
globalThis.fetch = async (url, init = {}) => {
  const u = String(url);
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
  if (u.endsWith('/v1/querybatch')) {
    const { queries } = JSON.parse(init.body);
    return json({ results: queries.map((q) => ({ vulns: ADVISORIES[`${q.package.ecosystem}|${q.package.name}`] ? [{ id: ADVISORIES[`${q.package.ecosystem}|${q.package.name}`][0] }] : [] })) });
  }
  const vuln = u.match(/\/v1\/vulns\/([^/?]+)$/);
  if (vuln) {
    const entry = Object.entries(ADVISORIES).find(([, [id]]) => id === decodeURIComponent(vuln[1]));
    if (!entry) return json({ code: 5 }, 404);
    const [key, [id, fixed]] = entry;
    const [ecosystem, name] = key.split('|');
    return json({
      id,
      summary: `Advisory for ${name}`,
      affected: [{ package: { ecosystem, name }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, ...(fixed ? [{ fixed }] : [{ last_affected: '99.0.0' }])] }] }],
    });
  }
  return new Response('not stubbed', { status: 404 });
};

const { routeFor, fixOf, buildActions, refreshCommand, overrideFor, toolFor } = await import('../src/lib/fixRoute.js');
const { parseManifest } = await import('../src/lib/manifests.js');
const { sweepDependencies } = await import('../src/deps.js');

let pass = 0;
let fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`);
};

/* ---------- the route ---------- */

const plan = (upgradeTo, extra = {}) => ({ upgradeTo, unfixed: [], ...extra });
const qs = (parents, extra = {}) => ({ ecosystem: 'npm', version: '6.10.0', direct: false, parents, ...extra });

check('every parent allows the fix: refresh', routeFor(qs([{ name: 'express', version: '4.18.2', range: '^6.10.0' }, { name: 'body-parser', version: '1.20.1', range: '~6.10.0' }]), plan('6.10.3'), 'npm').route === 'refresh');
{
  const r = routeFor(qs([{ name: 'express', version: '4.18.2', range: '^6.10.0' }, { name: 'body-parser', version: '1.20.1', range: '6.10.0' }]), plan('6.10.3'), 'npm');
  check('one parent pins it below the fix: parent, naming that parent', r.route === 'parent' && r.blockedBy.length === 1 && r.blockedBy[0].name === 'body-parser', JSON.stringify(r));
}
check('an unreadable range is never taken as allowing it', routeFor(qs([{ name: 'x', version: '1.0.0', range: 'github:a/b' }]), plan('6.10.3'), 'npm').route === 'unknown');
check('no ranges recorded (pip-compile): unknown', routeFor({ ecosystem: 'PyPI', version: '2.0.0', direct: false, parents: [{ name: 'flask', version: '2.0.0' }] }, plan('2.0.1'), 'pip-compile').route === 'unknown');
{
  const same = routeFor(qs([{ name: 'express', version: '4.18.2' }]), plan('6.10.3'), 'pnpm');
  const major = routeFor(qs([{ name: 'express', version: '4.18.2' }]), plan('7.0.0'), 'pnpm');
  check('pnpm records no ranges: a caret is assumed, and said', same.route === 'refresh' && same.inferred === true && major.route === 'parent' && major.inferred === true);
}
check('the project lists it: direct', routeFor({ ecosystem: 'npm', version: '1.0.0', direct: true }, plan('1.0.1'), 'npm').route === 'direct');
check('Go, listed or not: go get works', routeFor({ ecosystem: 'Go', version: '0.1.0', direct: false }, plan('0.2.0'), 'go').route === 'go');
check('no relation known: unknown', routeFor({ ecosystem: 'npm', version: '1.0.0' }, plan('1.0.1'), 'npm').route === 'unknown');
check('no fixed version anywhere: nofix', routeFor({ ecosystem: 'npm', version: '1.0.0', direct: true }, { upgradeTo: null, unfixed: ['A'] }, 'npm').route === 'nofix');
check('an unorderable version is unknown, not nofix',
  routeFor({ ecosystem: 'npm', version: 'abc', direct: true }, { upgradeTo: null, unfixed: ['A'], note: 'The installed version "abc" cannot be ordered against npm releases' }, 'npm').route === 'unknown');

/* ---------- the command, in the project's own tool ---------- */

const fix = (tool, route, pkg = {}) => fixOf({ package: 'qs', upgradeTo: '6.10.3', direct: false, ...pkg }, { route }, tool);
check('npm refresh updates in place, never installs', fix('npm', 'refresh').command === 'npm update qs');
check('Berry refresh is recursive', fix('yarn-berry', 'refresh').command === 'yarn up -R qs');
check('pnpm refresh reaches every depth', fix('pnpm', 'refresh').command === 'pnpm update --depth Infinity qs');
check('Yarn 1 has no command for it, and says what to do instead', fix('yarn-classic', 'refresh').command === null && /yarn\.lock/.test(fix('yarn-classic', 'refresh').hint));
check('Composer refresh updates, never requires', fix('composer', 'refresh').command === 'composer update qs');
check('Cargo refresh pins the version', fix('cargo', 'refresh').command === 'cargo update -p qs --precise 6.10.3');
check('pip-compile refresh upgrades the one package', fix('pip-compile', 'refresh').command === 'pip-compile --upgrade-package qs==6.10.3');
check('a direct npm package is installed at the fix', fix('npm', 'direct', { direct: true }).command === 'npm install qs@6.10.3');
check('a quoted name stays one shell word', refreshCommand('npm', ["a'b; rm -rf /"]) === `npm update 'a'\\''b; rm -rf /'`);
{
  const f = fixOf({ package: 'qs', upgradeTo: '6.10.3', direct: false, roots: [{ name: 'express', version: '4.18.2' }] },
    { route: 'parent', blockedBy: [{ name: 'body-parser', version: '1.20.1', range: '6.10.0' }] }, 'npm');
  check('a pinned package names the parent, the root above it, and the override',
    f.command === null && /body-parser@1\.20\.1/.test(f.hint) && /Upgrade express/.test(f.hint) && f.override.file === 'package.json' && /"overrides"/.test(f.override.text), JSON.stringify(f));
}
check('overrides use the tool\u2019s own key', /"resolutions"/.test(overrideFor('yarn-berry', [{ name: 'qs', to: '1' }]).text) && /"pnpm"/.test(overrideFor('pnpm', [{ name: 'qs', to: '1' }]).text));
check('a lockfile tool is used only for its own ecosystem', toolFor('npm', 'poetry') === 'npm' && toolFor('PyPI', 'poetry') === 'poetry');

/* ---------- the fix list ---------- */
{
  const v = (name, extra) => ({ package: name, ecosystem: 'npm', version: '1.0.0', upgradeTo: '1.0.1', tool: 'npm', vulnerabilities: [{ id: `ID-${name}` }], ...extra });
  const actions = buildActions([
    v('devtool', { route: 'direct', dev: true, fix: { command: 'npm install devtool@1.0.1' } }),
    v('a', { route: 'refresh' }),
    v('b', { route: 'refresh' }),
    v('c', { route: 'parent', roots: [{ name: 'express', version: '4.0.0' }], blockedBy: [{ name: 'x', version: '1.0.0', range: '1.0.0' }] }),
    v('d', { route: 'parent', roots: [{ name: 'express', version: '4.0.0' }], blockedBy: [{ name: 'y', version: '1.0.0', range: '1.0.0' }] }),
    v('e', { route: 'nofix', upgradeTo: null }),
    v('exploited-dev', { route: 'direct', dev: true, worstMaturity: 'weaponized', fix: { command: 'npm install exploited-dev@1.0.1' } }),
  ]);
  const kinds = actions.map((a) => a.kind + ':' + (a.package ?? a.packages.map((p) => p.package).join('+')));
  check('refreshes batch into one command per tool', actions.some((a) => a.kind === 'update' && a.command === 'npm update a b' && a.closes.length === 2), JSON.stringify(kinds));
  check('packages a parent pins group under the dependency to upgrade', actions.some((a) => a.kind === 'upgrade-parent' && a.package === 'express@4.0.0' && a.for.length === 2 && /"c"/.test(a.override.text) && /"d"/.test(a.override.text)));
  check('nothing to change for a package with no fix', !kinds.some((k) => k.includes('e@')));
  check('a dev-only change goes last, unless it is exploitable',
    kinds[kinds.length - 1] === 'upgrade:devtool@1.0.0' && kinds.indexOf('upgrade:exploited-dev@1.0.0') < kinds.indexOf('upgrade:devtool@1.0.0'), JSON.stringify(kinds));
}

/* ---------- end to end: a lockfile in, routes and actions out ---------- */
{
  const lock = JSON.stringify({ lockfileVersion: 3, packages: {
    '': { name: 'web', dependencies: { express: '^4.17.0', lodash: '^4.17.0', 'left-pad': '^1.0.0' }, devDependencies: { mocha: '^10' } },
    'node_modules/express': { version: '4.17.1', dependencies: { qs: '^6.10.0', 'path-to-regexp': '0.1.7' } },
    'node_modules/qs': { version: '6.10.0' },
    'node_modules/path-to-regexp': { version: '0.1.7' },
    'node_modules/lodash': { version: '4.17.15' },
    'node_modules/left-pad': { version: '1.3.0' },
    'node_modules/mocha': { version: '10.0.0', dev: true, dependencies: { minimist: '^1.2.0' } },
    'node_modules/minimist': { version: '1.2.5', dev: true },
  } });
  const parsed = parseManifest(lock, { type: 'package-lock.json' });
  const sweep = await sweepDependencies({ packages: parsed.packages, tool: parsed.tool });
  const pkg = (n) => sweep.packages?.find((p) => p.package === n);
  check('the sweep answered', sweep.vulnerablePackages === 5, JSON.stringify(sweep.error ?? sweep.osv));
  check('qs: express allows the fix, so refresh', pkg('qs')?.route === 'refresh' && pkg('qs')?.fix?.command === 'npm update qs' && pkg('qs')?.parents?.[0]?.range === '^6.10.0', JSON.stringify(pkg('qs')));
  check('path-to-regexp: express pins it, so upgrade express or override',
    pkg('path-to-regexp')?.route === 'parent' && pkg('path-to-regexp')?.blockedBy?.[0]?.name === 'express' && pkg('path-to-regexp')?.fix?.override?.file === 'package.json');
  check('lodash: direct', pkg('lodash')?.route === 'direct' && pkg('lodash')?.fix?.command === 'npm install lodash@4.17.21');
  check('left-pad: no fixed version', pkg('left-pad')?.route === 'nofix' && !pkg('left-pad')?.fix);
  check('minimist: dev-only, chain from mocha', pkg('minimist')?.dev === true && pkg('minimist')?.chain?.[0] === 'mocha');
  const kinds = (sweep.actions ?? []).map((a) => a.kind);
  check('actions: refresh batch, a direct upgrade, express to upgrade; dev refresh last',
    kinds.includes('update') && kinds.includes('upgrade') && kinds.includes('upgrade-parent') && sweep.actions.at(-1).dev === true, JSON.stringify(sweep.actions));
  check('upgrades carry the route and command', sweep.upgrades.find((u) => u.package === 'qs@6.10.0')?.command === 'npm update qs');
}
{
  // Packages sent without a lockfile keep today's answer.
  const sweep = await sweepDependencies({ packages: [{ name: 'lodash', ecosystem: 'npm', version: '4.17.15' }] });
  check('a bare coordinate: route unknown, upgrade command as before', sweep.packages[0].route === 'unknown' && sweep.packages[0].fix.command === 'npm install lodash@4.17.21');
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exitCode = 1;
