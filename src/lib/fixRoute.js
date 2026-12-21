/**
 * What a developer changes to fix a vulnerable package, and how.
 *
 * A finding on a transitive package says "qs 6.10.0 is vulnerable, 6.10.3
 * fixes it", but the project does not list qs: something else pulls it in.
 * Whether one command fixes it depends on what that something asks for. If
 * every parent's declared range already admits the fix, the lockfile is only
 * stale and refreshing qs is enough. If a parent pins it below the fix, the
 * parent - or the direct dependency at the top of its chain - has to move,
 * or the version has to be forced with an override.
 *
 * The route for one package:
 *   direct   the project lists it: upgrade it
 *   refresh  every parent admits the fix: update it in the lockfile
 *   parent   a parent's range excludes the fix: upgrade what pulls it in, or override
 *   go       Go's minimal version selection: `go get` on the module always works
 *   nofix    no advisory names a fixed version
 *   unknown  the relation or the ranges could not be read
 *
 * Pure functions, so every rule is tested rather than assumed.
 */
import { satisfies } from './versions.js';

/** The ecosystem each tool manages. */
const TOOL_ECOSYSTEM = {
  npm: 'npm',
  'yarn-classic': 'npm',
  'yarn-berry': 'npm',
  pnpm: 'npm',
  pip: 'PyPI',
  'pip-compile': 'PyPI',
  poetry: 'PyPI',
  pipenv: 'PyPI',
  go: 'Go',
  cargo: 'crates.io',
  bundler: 'RubyGems',
  composer: 'Packagist',
  dotnet: 'NuGet',
};
export const TOOLS = Object.keys(TOOL_ECOSYSTEM);

/** The tool assumed for a package that came without a lockfile. */
const DEFAULT_TOOL = { npm: 'npm', PyPI: 'pip', Go: 'go', 'crates.io': 'cargo', RubyGems: 'bundler', Packagist: 'composer', NuGet: 'dotnet' };

// Lockfiles that record resolved versions between packages, not ranges. Both
// ecosystems default to a caret range, so that is assumed, and said.
const INFER_CARET = new Set(['pnpm', 'cargo']);

/** The tool for one package: the lockfile's, when the lockfile is of its ecosystem. */
export function toolFor(ecosystem, tool) {
  return tool && TOOL_ECOSYSTEM[tool] === ecosystem ? tool : DEFAULT_TOOL[ecosystem] ?? null;
}

/** A word for a shell, quoted unless plainly safe: package names come from lockfiles. */
export const shellWord = (s) => (/^[\w@./:+=^~-]+$/.test(String(s)) ? String(s) : `'${String(s).replace(/'/g, `'\\''`)}'`);

const goVersion = (to) => (String(to).startsWith('v') ? String(to) : `v${to}`);

/**
 * The route for one vulnerable package.
 *
 * @param pkg   { ecosystem, version, direct?, parents?: [{name, version, range?}] }
 * @param plan  planUpgrade's answer: { upgradeTo, unfixed, note? }
 * @returns { route, blockedBy?: [{name, version, range?}], inferred?: true }
 */
export function routeFor(pkg, plan, tool) {
  const to = plan?.upgradeTo;
  if (!to) {
    const unreadable = /cannot be ordered/.test(plan?.note ?? '') || !plan?.unfixed?.length;
    return { route: unreadable ? 'unknown' : 'nofix' };
  }
  if (pkg.ecosystem === 'Go') return { route: pkg.direct === true ? 'direct' : 'go' };
  if (pkg.direct === true) return { route: 'direct' };
  if (pkg.direct !== false || !pkg.parents?.length) return { route: 'unknown' };

  const blockedBy = [];
  let unknown = false;
  let inferred = false;
  for (const parent of pkg.parents) {
    let ok;
    if (parent.range) ok = satisfies(pkg.ecosystem, to, parent.range);
    else if (INFER_CARET.has(tool)) {
      ok = satisfies(pkg.ecosystem, to, `^${pkg.version}`);
      inferred = true;
    } else ok = null;
    if (ok === false) blockedBy.push(parent);
    else if (ok === null) unknown = true;
  }
  const said = inferred ? { inferred: true } : {};
  if (blockedBy.length) return { route: 'parent', blockedBy, ...said };
  if (unknown) return { route: 'unknown' };
  return { route: 'refresh', ...said };
}

/** The command that makes `name` the project's own dependency at `to`. */
export function upgradeCommand(tool, name, to) {
  const n = shellWord(name);
  switch (tool) {
    case 'npm':
      return `npm install ${shellWord(`${name}@${to}`)}`;
    case 'yarn-classic':
    case 'yarn-berry':
      return `yarn add ${shellWord(`${name}@${to}`)}`;
    case 'pnpm':
      return `pnpm add ${shellWord(`${name}@${to}`)}`;
    case 'pip':
      return `pip install ${shellWord(`${name}==${to}`)}`;
    case 'pip-compile':
      return `pip-compile --upgrade-package ${shellWord(`${name}==${to}`)}`;
    case 'poetry':
      return `poetry add ${shellWord(`${name}@^${to}`)}`;
    case 'pipenv':
      return `pipenv install ${shellWord(`${name}==${to}`)}`;
    case 'go':
      return `go get ${shellWord(`${name}@${goVersion(to)}`)}`;
    case 'cargo':
      return `cargo add ${shellWord(`${name}@${to}`)}`;
    case 'bundler':
      return `bundle update --conservative ${n}`;
    case 'composer':
      return `composer require ${shellWord(`${name}:^${to}`)}`;
    case 'dotnet':
      return `dotnet add package ${n} --version ${shellWord(to)}`;
    default:
      return null;
  }
}

/**
 * The command that re-resolves packages inside the ranges already declared,
 * without making any of them the project's own. `to` pins the version where
 * the tool can take one and there is a single package. Null for Yarn 1, which
 * has no such command for a transitive package.
 */
export function refreshCommand(tool, names, to) {
  const list = names.map(shellWord).join(' ');
  switch (tool) {
    case 'npm':
      return `npm update ${list}`;
    case 'yarn-berry':
      return `yarn up -R ${list}`;
    case 'pnpm':
      return `pnpm update --depth Infinity ${list}`;
    case 'pip-compile':
      return `pip-compile ${names.map((n) => `--upgrade-package ${shellWord(names.length === 1 && to ? `${n}==${to}` : n)}`).join(' ')}`;
    case 'poetry':
      return `poetry update ${list}`;
    case 'pipenv':
      return `pipenv update ${list}`;
    case 'cargo':
      return names.length === 1 && to ? `cargo update -p ${list} --precise ${shellWord(to)}` : `cargo update ${names.map((n) => `-p ${shellWord(n)}`).join(' ')}`;
    case 'bundler':
      return `bundle update --conservative ${list}`;
    case 'composer':
      return `composer update ${list}`;
    case 'go':
      return names.length === 1 && to ? `go get ${shellWord(`${names[0]}@${goVersion(to)}`)}` : null;
    default:
      return null;
  }
}

/**
 * Forcing versions the parents do not ask for: the snippet, and the file it
 * goes in. Null where the tool has no such mechanism worth suggesting.
 *
 * @param list [{ name, to }]
 */
export function overrideFor(tool, list) {
  if (!list.length) return null;
  const json = () => JSON.stringify(Object.fromEntries(list.map((x) => [x.name, `^${x.to}`])), null, 2);
  switch (tool) {
    case 'npm':
      return { file: 'package.json', text: `"overrides": ${json()}` };
    case 'yarn-classic':
    case 'yarn-berry':
      return { file: 'package.json', text: `"resolutions": ${json()}` };
    case 'pnpm':
      return { file: 'package.json', text: `"pnpm": { "overrides": ${json()} }` };
    case 'pip-compile':
    case 'pip':
      return { file: 'constraints.txt', text: list.map((x) => `${x.name}>=${x.to}`).join('\n') };
    case 'poetry':
      return { file: 'pyproject.toml', text: list.map((x) => `${x.name} = ">=${x.to}"`).join('\n') };
    case 'pipenv':
      return { file: 'Pipfile', text: list.map((x) => `${x.name} = ">=${x.to}"`).join('\n') };
    case 'bundler':
      return { file: 'Gemfile', text: list.map((x) => `gem ${JSON.stringify(x.name)}, ">= ${x.to}"`).join('\n') };
    case 'composer':
      return { file: 'composer.json', text: `"require": ${json()}` };
    default:
      return null;
  }
}

/**
 * The fix for one package on its route: the command, an override where one
 * may be needed, and a line of explanation where the command alone would
 * mislead.
 */
export function fixOf(pkg, route, tool) {
  const to = pkg.upgradeTo;
  if (!to || route.route === 'nofix') return null;
  const name = pkg.package ?? pkg.name;
  switch (route.route) {
    case 'direct':
    case 'go':
      return { command: upgradeCommand(tool, name, to) };
    case 'refresh': {
      const command = refreshCommand(tool, [name], to);
      return command
        ? { command }
        : { command: null, hint: `Yarn 1 cannot update one transitive package: delete the ${name} entries from yarn.lock and run yarn install, which resolves them again within their ranges.` };
    }
    case 'parent': {
      const b = route.blockedBy[0];
      const top = pkg.roots?.[0]?.name;
      const override = overrideFor(tool, [{ name, to }]);
      return {
        command: null,
        ...(override ? { override } : {}),
        hint:
          `${b.name}@${b.version} asks for ${name} ${b.range ? `"${b.range}"` : 'a version'}, which excludes ${to}${route.inferred ? ' (assumed: this lockfile does not record ranges)' : ''}. ` +
          `Upgrade ${top && top !== b.name ? `${top} (which pulls in ${b.name})` : b.name} to a release that allows it${override ? `, or add the override to ${override.file}` : ''}.`,
      };
    }
    default: {
      // Relation unknown: transitive with unreadable ranges is worth a refresh
      // first, which never makes it a direct dependency; else the upgrade.
      if (pkg.direct === false) {
        const command = refreshCommand(tool, [name], to);
        if (command) return { command, hint: `Could not tell whether its parents allow ${to}; if the next check still finds it, upgrade what pulls it in.` };
      }
      return { command: upgradeCommand(tool, name, to) };
    }
  }
}

/**
 * The fix list: one entry per thing to change, the one closing the most risk
 * first. Refreshes batch per tool into one command (runtime and dev-only
 * apart); packages blocked by a
 * parent group under the direct dependency that pulls them in, since that is
 * the one change that frees them; everything else is an upgrade of its own.
 * A change only dev dependencies need ranks after runtime ones, unless an
 * exploit is known.
 *
 * @param packages the sweep's vulnerable packages, risk order, each with
 *   { package, ecosystem, version, upgradeTo, majorBump?, unfixed?, route,
 *     blockedBy?, roots?, dev?, tool, fix, vulnerabilities, worstMaturity? }
 */
export function buildActions(packages) {
  const actions = [];
  const refresh = new Map();
  const parents = new Map();
  const closes = (p) => p.vulnerabilities.map((v) => v.id).filter((id) => !(p.unfixed ?? []).includes(id));

  packages.forEach((p, rank) => {
    if (!p.upgradeTo || p.route === 'nofix') return;
    const item = { p, rank, ids: closes(p) };
    if (p.route === 'refresh') {
      // Runtime and dev-only refreshes are separate changes, ranked apart.
      const key = `${p.ecosystem}|${p.tool}|${p.dev === true ? 'dev' : 'run'}`;
      if (!refresh.has(key)) refresh.set(key, []);
      refresh.get(key).push(item);
      return;
    }
    if (p.route === 'parent') {
      const top = p.roots?.[0] ?? p.blockedBy?.[0];
      const key = `${p.ecosystem}|${p.tool}|${top?.name}@${top?.version}`;
      if (!parents.has(key)) parents.set(key, { top, items: [] });
      parents.get(key).items.push(item);
      return;
    }
    actions.push({
      rank,
      exploitable: Boolean(p.worstMaturity),
      devOnly: p.dev === true,
      action: {
        kind: 'upgrade',
        ecosystem: p.ecosystem,
        package: `${p.package}@${p.version}`,
        to: p.upgradeTo,
        ...(p.majorBump ? { majorBump: true } : {}),
        route: p.route,
        command: p.fix?.command ?? null,
        ...(p.fix?.hint ? { hint: p.fix.hint } : {}),
        closes: item.ids,
        ...(p.dev ? { dev: true } : {}),
      },
    });
  });

  for (const items of refresh.values()) {
    const { ecosystem, tool } = items[0].p;
    const names = [...new Set(items.map((i) => i.p.package))];
    const command = refreshCommand(tool, names, names.length === 1 ? items[0].p.upgradeTo : undefined);
    const devOnly = items.every((i) => i.p.dev === true);
    actions.push({
      rank: Math.min(...items.map((i) => i.rank)),
      exploitable: items.some((i) => i.p.worstMaturity),
      devOnly,
      action: {
        kind: 'update',
        ecosystem,
        tool,
        packages: items.map((i) => ({ package: `${i.p.package}@${i.p.version}`, to: i.p.upgradeTo, ...(i.p.dev ? { dev: true } : {}) })),
        command,
        ...(command ? {} : { hint: items[0].p.fix?.hint }),
        closes: items.flatMap((i) => i.ids),
        ...(devOnly ? { dev: true } : {}),
      },
    });
  }

  for (const { top, items } of parents.values()) {
    const { ecosystem, tool } = items[0].p;
    const override = overrideFor(tool, items.map((i) => ({ name: i.p.package, to: i.p.upgradeTo })));
    const devOnly = items.every((i) => i.p.dev === true);
    actions.push({
      rank: Math.min(...items.map((i) => i.rank)),
      exploitable: items.some((i) => i.p.worstMaturity),
      devOnly,
      action: {
        kind: 'upgrade-parent',
        ecosystem,
        tool,
        package: top ? `${top.name}@${top.version}` : null,
        for: items.map((i) => ({ package: `${i.p.package}@${i.p.version}`, to: i.p.upgradeTo, blockedBy: i.p.blockedBy, ...(i.p.routeInferred ? { inferred: true } : {}) })),
        command: null,
        ...(override ? { override } : {}),
        closes: items.flatMap((i) => i.ids),
        ...(devOnly ? { dev: true } : {}),
      },
    });
  }

  // Dev-only changes go after runtime ones, unless someone can exploit them.
  const demoted = (a) => (a.devOnly && !a.exploitable ? 1 : 0);
  return actions.sort((a, b) => demoted(a) - demoted(b) || a.rank - b.rank).map((a) => a.action);
}

export default { routeFor, fixOf, buildActions, toolFor, upgradeCommand, refreshCommand, overrideFor, TOOLS };
