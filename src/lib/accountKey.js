/**
 * Which rate-limit bucket a request belongs to: the signed-in account when it
 * carries a valid Supabase access token, otherwise the client address.
 *
 * Only a token Supabase confirms decides the bucket. An unverified or invalid
 * token falls back to the address, so sending made-up tokens cannot buy a
 * fresh bucket per request - the hole GHSA-h7mm-pxmj-65cr opened with
 * X-Forwarded-For, which must not reopen through Authorization.
 *
 * Verifying costs a call to Supabase Auth (cached for a minute per token). So
 * that a spray of junk tokens cannot turn this server into a load generator
 * for Supabase, each address gets a small budget of failed verifications per
 * window; past it, tokens from that address are not checked at all until the
 * window ends.
 */
import config from '../config.js';
import { supabaseConfigured, verifyUser } from './supabaseAdmin.js';

export const ipKey = (req) => `ip:${req.ip || req.socket?.remoteAddress || 'unknown'}`;

const FAILED_VERIFY_MAX = 20;
const failures = new Map(); // ip key -> { count, resetAt }

const sweep = setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of failures) if (entry.resetAt <= now) failures.delete(key);
}, config.rateWindowMs);
sweep.unref();

function failureBudgetLeft(key, now) {
  const entry = failures.get(key);
  return !entry || entry.resetAt <= now || entry.count < FAILED_VERIFY_MAX;
}

function recordFailure(key, now) {
  let entry = failures.get(key);
  if (!entry || entry.resetAt <= now) {
    entry = { count: 0, resetAt: now + config.rateWindowMs };
    failures.set(key, entry);
  }
  entry.count += 1;
}

const bearer = (req) => /^Bearer\s+(\S+)$/i.exec((req.get?.('authorization') ?? '').trim())?.[1];

/**
 * Resolve the bucket key, and hand a verified user on as req.user so a route's
 * own requireUser does not ask Supabase a second time.
 *
 * `verify` is injectable for tests.
 */
export async function accountKey(req, { verify = verifyUser, enabled = supabaseConfigured } = {}) {
  const fallback = ipKey(req);
  const token = bearer(req);
  if (!token || !enabled()) return fallback;
  // An API key is not a session token. Asking Supabase Auth about one would
  // always fail and spend this address's failure budget on a caller doing
  // nothing wrong; the routes that take keys verify them themselves.
  if (token.startsWith('cvf_')) return fallback;

  const now = Date.now();
  if (!failureBudgetLeft(fallback, now)) return fallback;

  const user = await verify(token);
  if (user?.ok && user.userId) {
    req.user = user;
    return `user:${user.userId}`;
  }
  recordFailure(fallback, now);
  return fallback;
}

/** For tests: forget every recorded failure. */
export const resetAccountKeyState = () => failures.clear();
