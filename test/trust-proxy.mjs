/**
 * Regression test for GHSA-h7mm-pxmj-65cr: a client must not be able to pick
 * its own rate-limit bucket by sending X-Forwarded-For.
 *
 *   node test/trust-proxy.mjs
 *
 * Each case boots a real app on an ephemeral port, so Express's own
 * `trust proxy` handling is what is under test, not a stub of it.
 */
process.env.MONGODB_URI = '';
process.env.API_RATE_MAX = '3';

let pass = 0;
let fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`);
};

const { parseTrustProxy } = await import('../src/config.js');

// --- parsing ---
check('unset defaults to one hop', parseTrustProxy(undefined) === 1);
check('"true" is refused and means one hop, not every hop', parseTrustProxy('true') === 1);
check('"false" turns it off', parseTrustProxy('false') === false);
check('a number is a hop count', parseTrustProxy('2') === 2);
check(
  'a list is kept as addresses',
  JSON.stringify(parseTrustProxy('10.0.0.1, 192.168.0.0/16')) === JSON.stringify(['10.0.0.1', '192.168.0.0/16']),
);

/** Six requests to a rate-limited route; returns the status codes. */
async function statuses(trustProxy, headerFor) {
  const { default: config } = await import('../src/config.js');
  config.trustProxy = trustProxy;
  const { createApp } = await import('../src/server.js');
  const app = createApp();
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const url = `http://127.0.0.1:${server.address().port}/api/sources`;
  const codes = [];
  try {
    for (let i = 0; i < 6; i++) {
      const res = await fetch(url, { headers: { 'X-Forwarded-For': headerFor(i) } });
      codes.push(res.status);
    }
  } finally {
    server.close();
  }
  return codes;
}

const blockedAfterThree = (codes) =>
  codes.slice(0, 3).every((c) => c === 200) && codes.slice(3).every((c) => c === 429);

// Behind one proxy that appends the real address, as Nginx's
// $proxy_add_x_forwarded_for does: the client controls only what is to its left.
const behindProxy = await statuses(1, (i) => `203.0.113.${i + 1}, 198.51.100.7`);
check('behind one proxy, a spoofed left entry does not reset the limit', blockedAfterThree(behindProxy), behindProxy.join(' '));

// With no proxy, the header must be ignored entirely.
const direct = await statuses(false, (i) => `203.0.113.${i + 1}`);
check('with TRUST_PROXY=false, a rotating header does not reset the limit', blockedAfterThree(direct), direct.join(' '));

console.log(`\n${pass}/${pass + fail} passed`);
process.exit(fail ? 1 : 0);
