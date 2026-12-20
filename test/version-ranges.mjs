/*
 * Whether a parent's declared range admits a version, per ecosystem grammar:
 * the check that tells "a lockfile refresh fixes it" from "the parent pins it".
 *
 *   node test/version-ranges.mjs
 */

process.env.MONGODB_URI = '';
process.env.DISK_CACHE = 'false';

const { satisfies } = await import('../src/lib/versions.js');

const cases = [
  ['npm', '6.10.3', '^6.10.0', true], ['npm', '7.0.0', '^6.10.0', false], ['npm', '6.10.3', '~6.10.0', true], ['npm', '6.11.0', '~6.10.0', false],
  ['npm', '0.2.9', '^0.2.3', true], ['npm', '0.3.0', '^0.2.3', false], ['npm', '0.0.4', '^0.0.3', false], ['npm', '1.5.0', '1.x', true], ['npm', '2.0.0', '1.x', false],
  ['npm', '6.10.0', '6.10.0', true], ['npm', '6.10.3', '6.10.0', false], ['npm', '1.2.5', '>=1.2.0 <1.3.0', true], ['npm', '1.3.0', '>=1.2.0 <1.3.0', false],
  ['npm', '2.5.0', '^1.0.0 || ^2.0.0', true], ['npm', '1.5.0', '1.2 - 1.6', true], ['npm', '1.7.0', '1.2 - 1.6', false], ['npm', '3.0.0', '*', true],
  ['npm', '1.0.0', 'latest', null], ['npm', '1.0.0', 'github:a/b', null], ['npm', '6.1.0', 'npm:qs@^6.0.0', true], ['npm', '1.0.0', 'file:../x', null],
  ['npm', '2.0.0-beta.1', '^1.0.0', false], ['npm', '1.2.4', '~1.2', true], ['npm', '1.3.0', '~1.2', false],
  ['Packagist', '1.9.0', '~1.2', true], ['Packagist', '2.0.0', '~1.2', false], ['Packagist', '1.2.9', '~1.2.3', true], ['Packagist', '1.3.0', '~1.2.3', false],
  ['Packagist', '6.3.0', '^6.2', true], ['Packagist', '7.0.0', '^6.2 || ^7.0', true], ['Packagist', '5.4.0', '^6.2|^7.0', false], ['Packagist', '1.0.5', '1.0.*', true],
  ['Packagist', '6.2.0', '>=6.0, <7.0', true], ['Packagist', '1.0.0', 'dev-main', null],
  ['PyPI', '8.1.0', '>=7.1.2', true], ['PyPI', '2.9.0', '>=2.0,<3.0', true], ['PyPI', '3.0.0', '>=2.0,<3.0', false], ['PyPI', '1.4.5', '~=1.4.2', true], ['PyPI', '1.5.0', '~=1.4.2', false],
  ['PyPI', '1.9', '~=1.4', true], ['PyPI', '2.0', '~=1.4', false], ['PyPI', '1.2.7', '==1.2.*', true], ['PyPI', '1.3.0', '==1.2.*', false], ['PyPI', '2.31.0', '*', true],
  ['PyPI', '1.3.0', '^1.2', true], ['PyPI', '2.0.0', '^1.2', false],
  ['RubyGems', '2.2.9', '~> 2.2.0', true], ['RubyGems', '2.3.0', '~> 2.2.0', false], ['RubyGems', '2.9', '~> 2.2', true], ['RubyGems', '3.0', '~> 2.2', false],
  ['RubyGems', '3.0.0', '>= 2.2.0, < 4', true], ['RubyGems', '4.0.0', '>= 2.2.0, < 4', false],
  ['crates.io', '1.0.9', '^1.0.0', true], ['crates.io', '0.4.0', '^0.3.1', false],
];

let pass = 0;
let fail = 0;
for (const [eco, version, range, want] of cases) {
  const got = satisfies(eco, version, range);
  const ok = got === want;
  ok ? pass++ : fail++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${eco} ${version} in ${JSON.stringify(range)} -> ${got}${ok ? '' : ` (want ${want})`}`);
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exitCode = 1;
