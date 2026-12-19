/*
 * /docs: every page renders, and no link between docs pages, or to an anchor
 * on one, points at something that is not there.
 *
 *   node test/docs.mjs
 */
process.env.MONGODB_URI = '';
process.env.DISK_CACHE = 'false';

const { docsPaths, renderDocs } = await import('../src/pages/docsSite.js');
const { highlight } = await import('../src/pages/docs.js');

let pass = 0;
let fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`);
};

const ctx = { origin: 'https://cve.example.test', mcp: 'https://cve.example.test/mcp', assetVersion: 't' };
const paths = docsPaths(ctx);
const pages = new Map(paths.map((p) => [p, renderDocs(p.replace(/^\/docs\/?/, ''), ctx)]));

check('every page in the contents renders', [...pages.values()].every(Boolean), paths.filter((p) => !pages.get(p)).join(', '));
check('an unknown page is not rendered', renderDocs('no-such-page', ctx) === null);

const idsOf = (html) => new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
const broken = [];
for (const [path, html] of pages) {
  for (const [, href] of html.matchAll(/href="(\/docs[^"]*|#[^"]+)"/g)) {
    const [target, hash] = href.startsWith('#') ? [path, href.slice(1)] : href.split('#');
    const page = pages.get(target);
    if (!page) broken.push(`${path} -> ${href}`);
    else if (hash && !idsOf(page).has(hash)) broken.push(`${path} -> ${href} (no anchor)`);
  }
}
check('every link between docs pages, and every anchor, exists', broken.length === 0, broken.slice(0, 8).join('; '));

const dupes = [];
for (const [path, html] of pages) {
  const ids = [...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
  const seen = new Set();
  for (const id of ids) {
    if (seen.has(id)) dupes.push(`${path}#${id}`);
    seen.add(id);
  }
}
check('no page repeats an id', dupes.length === 0, dupes.slice(0, 8).join(', '));

check('examples use the real service address', pages.get('/docs/api/feed').includes('https://cve.example.test/api/feed'));
check('highlighting escapes what it does not colour',
  highlight('<script>"x"</script>', 'json') === '&lt;script&gt;<span class="tk-str">&quot;x&quot;</span>&lt;/script&gt;', highlight('<script>"x"</script>', 'json'));
const leaks = [...pages].filter(([, h]) => />[^<]*\bundefined\b[^<]*</.test(h) || h.includes('[object Object]')).map(([p]) => p);
check('no undefined or [object Object] leaks into a page', leaks.length === 0, leaks.join(', '));

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exitCode = 1;
