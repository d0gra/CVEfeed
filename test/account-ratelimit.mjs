/**
 * Rate limits follow the signed-in account, not the address it comes from.
 *
 *   node test/account-ratelimit.mjs
 *
 * Supabase is replaced by a stub verifier: two known tokens map to two users,
 * anything else is refused.
 */
process.env.MONGODB_URI = '';
import { createLimiter } from '../src/lib/ratelimit.js';
import { accountKey, resetAccountKeyState } from '../src/lib/accountKey.js';

let pass = 0;
let fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  ' + extra : ''}`);
};

const USERS = { 'token-alice': 'alice', 'token-bob': 'bob' };
let verifyCalls = 0;
const verify = async (token) => {
  verifyCalls += 1;
  return USERS[token] ? { ok: true, userId: USERS[token] } : { ok: false, reason: 'bad token' };
};
const keyFor = (req) => accountKey(req, { verify, enabled: () => true });

async function hit(limiter, { ip, token }) {
  const headers = token ? { authorization: `Bearer ${token}` } : {};
  const req = { ip, path: '/api/feed', socket: {}, get: (h) => headers[h.toLowerCase()] };
  let status = 200;
  const res = {
    setHeader() {},
    status(code) {
      status = code;
      return this;
    },
    json() {
      return this;
    },
  };
  const passed = await new Promise((resolve) => {
    limiter(req, res, () => resolve(true));
    // A blocked request never calls next; give the async key a tick to settle.
    setTimeout(() => resolve(false), 20);
  });
  return { passed, status, user: req.user?.userId };
}

const fresh = () => {
  resetAccountKeyState();
  verifyCalls = 0;
  return createLimiter({ windowMs: 60_000, max: 3, keyFor });
};

// --- one account, many addresses: one budget ---
{
  const limiter = fresh();
  const results = [];
  for (let i = 0; i < 5; i++) results.push(await hit(limiter, { ip: `203.0.113.${i + 1}`, token: 'token-alice' }));
  check(
    'an account moving between addresses keeps one budget',
    results.slice(0, 3).every((r) => r.passed) && results.slice(3).every((r) => r.status === 429),
    results.map((r) => r.status).join(' '),
  );
  check('the verified user is handed on as req.user', results[0].user === 'alice');
}

// --- two accounts, one address (shared office NAT): separate budgets ---
{
  const limiter = fresh();
  for (let i = 0; i < 3; i++) await hit(limiter, { ip: '198.51.100.7', token: 'token-alice' });
  const bob = await hit(limiter, { ip: '198.51.100.7', token: 'token-bob' });
  check('a second account behind the same address is not blocked by the first', bob.passed);
  const anon = await hit(limiter, { ip: '198.51.100.7' });
  check('an anonymous caller at that address has its own budget too', anon.passed);
}

// --- made-up tokens cannot buy fresh buckets ---
{
  const limiter = fresh();
  const results = [];
  for (let i = 0; i < 5; i++) results.push(await hit(limiter, { ip: '192.0.2.9', token: `junk-${i}` }));
  check(
    'rotating invalid tokens are counted against the address',
    results.slice(0, 3).every((r) => r.passed) && results.slice(3).every((r) => r.status === 429),
    results.map((r) => r.status).join(' '),
  );
}

// --- junk tokens stop reaching Supabase after the failure budget ---
{
  const limiter = createLimiter({ windowMs: 60_000, max: 1000, keyFor });
  resetAccountKeyState();
  verifyCalls = 0;
  for (let i = 0; i < 30; i++) await hit(limiter, { ip: '192.0.2.10', token: `junk-${i}` });
  check('failed verifications per address are capped at 20', verifyCalls === 20, `calls=${verifyCalls}`);
  const good = await hit(limiter, { ip: '192.0.2.11', token: 'token-alice' });
  check('another address is still verified normally', good.user === 'alice');
}

// --- a verifier that throws still counts the request ---
{
  const limiter = createLimiter({
    windowMs: 60_000,
    max: 1,
    keyFor: () => {
      throw new Error('auth down');
    },
  });
  const first = await hit(limiter, { ip: '192.0.2.20', token: 'token-alice' });
  const second = await hit(limiter, { ip: '192.0.2.20', token: 'token-alice' });
  check('if the key cannot be resolved, the address is used and still limited', first.passed && second.status === 429);
}

console.log(`\n${pass}/${pass + fail} passed`);
process.exit(fail ? 1 : 0);
