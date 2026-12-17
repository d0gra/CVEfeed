/**
 * Who is running a dependency check over HTTP, and on whose allowance.
 *
 * The check fans out to OSV.dev and the registers, so it costs someone else's
 * budget and is the one route here that needs to know its caller. Two ways in,
 * resolved exactly as the MCP gateway resolves them so the three surfaces -
 * website, CLI/Action, agent - draw on one allowance:
 *
 *   cvf_live_...   an API key, for the CLI, the GitHub Action, curl
 *   anything else  a Supabase session token, for the website itself
 *
 * A key with an owner is metered as that owner, on the owner's tier. A key an
 * administrator issued with no owner carries its own limit. Either way the
 * dependency budget is the '<principal>:deps' counter the gateway charges.
 *
 * Failure is never silent and never open: no credential is a 401 that says
 * where to get one, a credential that cannot be checked because Supabase is
 * unreachable is a 503, and a run of bad credentials from one address stops
 * being checked for the rest of the window.
 */
import { createHash } from 'node:crypto';
import config from '../config.js';
import {
  authorizeKey as defaultAuthorizeKey,
  supabaseConfigured,
  touchKey as defaultTouchKey,
  userQuota as defaultUserQuota,
  verifyUser as defaultVerifyUser,
} from './supabaseAdmin.js';

// The gateway's numbers, so a limit means the same thing on every surface.
export const ADMIN_DEPS_PER_HOUR = 500;
export const FALLBACK_DEPS_PER_HOUR = 10;

const CACHE_TTL_MS = 60_000; // a revoked key keeps working for at most this long
const TOUCH_EVERY_MS = 5 * 60_000;
const FAILED_MAX = 30;

const keyCache = new Map(); // sha256(key) -> { at, row }
const quotaCache = new Map(); // userId -> { at, row }
const touched = new Map(); // keyId -> at
const failures = new Map(); // ip -> { count, resetAt }

const digest = (text) => createHash('sha256').update(text).digest('hex');
const bounded = (map, max = 1000) => {
  if (map.size > max) map.clear();
};

/** Is the HTTP dependency check gated? On wherever there are accounts to gate it with. */
export const depsAuthRequired = () => config.depsRequireAuth && supabaseConfigured();

export const KEY_HELP = `${(config.siteUrl || 'https://cve.zerocrew.in').replace(/\/+$/, '')}/account/keys`;

function bearer(req) {
  return /^Bearer\s+(\S+)$/i.exec((req.get?.('authorization') ?? '').trim())?.[1] ?? null;
}

function failureBudgetLeft(ip, now) {
  const entry = failures.get(ip);
  return !entry || entry.resetAt <= now || entry.count < FAILED_MAX;
}

function recordFailure(ip, now) {
  let entry = failures.get(ip);
  if (!entry || entry.resetAt <= now) {
    bounded(failures, 5000);
    entry = { count: 0, resetAt: now + config.rateWindowMs };
    failures.set(ip, entry);
  }
  entry.count += 1;
}

async function cachedQuota(userId, email, userQuota) {
  const hit = quotaCache.get(userId);
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.row;
  const row = await userQuota(userId, email);
  bounded(quotaCache);
  quotaCache.set(userId, { at: Date.now(), row });
  return row;
}

/**
 * @returns {Promise<
 *   | { ok: true, principal: { id, kind, owner, keyId, depsLimit, tier } }
 *   | { ok: false, status: number, error: string, code: string }>}
 *
 * Dependencies are injectable for tests.
 */
export async function authenticateDeps(
  req,
  {
    authorizeKey = defaultAuthorizeKey,
    verifyUser = defaultVerifyUser,
    userQuota = defaultUserQuota,
    touchKey = defaultTouchKey,
  } = {},
) {
  const token = bearer(req);
  if (!token) {
    return {
      ok: false,
      status: 401,
      code: 'key_required',
      error: `An API key is required. Create one at ${KEY_HELP} and send it as "Authorization: Bearer cvf_live_...".`,
    };
  }

  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  const now = Date.now();
  if (!failureBudgetLeft(ip, now)) {
    return {
      ok: false,
      status: 429,
      code: 'too_many_bad_credentials',
      error: 'Too many invalid credentials from this address. Wait for the window to reset, then use a valid key.',
    };
  }

  /* ---------- an API key ---------- */

  if (token.startsWith('cvf_')) {
    const hash = digest(token);
    let row;
    const hit = keyCache.get(hash);
    if (hit && now - hit.at < CACHE_TTL_MS) {
      row = hit.row;
    } else {
      try {
        row = await authorizeKey(token);
      } catch (error) {
        console.error(`[cvefeed] key check failed: ${error.message}`);
        return { ok: false, status: 503, code: 'auth_unavailable', error: 'The key could not be checked right now. Try again shortly.' };
      }
      bounded(keyCache);
      keyCache.set(hash, { at: now, row });
    }

    if (!row) {
      recordFailure(ip, now);
      return {
        ok: false,
        status: 401,
        code: 'key_invalid',
        error: `That key is not valid, or has been revoked. Create a new one at ${KEY_HELP}.`,
      };
    }

    // Stamped at most every few minutes per key, never awaited: "last used"
    // is for the owner's eyes and not worth a slower or failed check.
    if (row.keyId && now - (touched.get(row.keyId) ?? 0) > TOUCH_EVERY_MS) {
      bounded(touched);
      touched.set(row.keyId, now);
      Promise.resolve()
        .then(() => touchKey(row.keyId))
        .catch((error) => console.error(`[cvefeed] could not stamp key use: ${error.message}`));
    }

    if (row.owner) {
      let quota = null;
      try {
        quota = await cachedQuota(row.owner, null, userQuota);
      } catch (error) {
        // As the gateway does: a quota hiccup serves at the lowest tier
        // rather than refusing someone whose key is fine.
        console.error(`[cvefeed] quota lookup failed for ${row.owner}: ${error.message}`);
      }
      return {
        ok: true,
        principal: {
          id: `user:${row.owner}`,
          kind: 'key',
          owner: row.owner,
          keyId: row.keyId,
          depsLimit: quota?.tier === 'admin' ? ADMIN_DEPS_PER_HOUR : (quota?.deps_per_hour ?? FALLBACK_DEPS_PER_HOUR),
          tier: quota?.tier ?? 'new',
        },
      };
    }

    return {
      ok: true,
      principal: {
        id: row.principal,
        kind: 'key',
        owner: null,
        keyId: row.keyId,
        depsLimit: Math.max(Math.round((row.ratePerHour ?? 600) / 10), 1),
        tier: 'key',
      },
    };
  }

  /* ---------- a website session ---------- */

  const user = await verifyUser(token);
  if (!user?.ok || !user.userId) {
    const outage = /could not reach|returned \d|not configured/i.test(user?.reason ?? '');
    if (outage) {
      return { ok: false, status: 503, code: 'auth_unavailable', error: 'Your sign-in could not be checked right now. Try again shortly.' };
    }
    recordFailure(ip, now);
    return {
      ok: false,
      status: 401,
      code: 'session_invalid',
      error: user?.reason || 'Your session has ended. Sign in again.',
    };
  }

  let depsLimit = ADMIN_DEPS_PER_HOUR;
  let tier = 'admin';
  if (!user.admin) {
    let quota = null;
    try {
      quota = await cachedQuota(user.userId, user.email ?? null, userQuota);
    } catch (error) {
      console.error(`[cvefeed] quota lookup failed for ${user.userId}: ${error.message}`);
    }
    depsLimit = quota?.deps_per_hour ?? FALLBACK_DEPS_PER_HOUR;
    tier = quota?.tier ?? 'new';
  }
  return {
    ok: true,
    principal: { id: `user:${user.userId}`, kind: 'user', owner: user.userId, keyId: null, depsLimit, tier },
  };
}

/** For tests: forget cached keys, quotas and failures. */
export function resetDepsAuthState() {
  keyCache.clear();
  quotaCache.clear();
  touched.clear();
  failures.clear();
}

export default { authenticateDeps, depsAuthRequired, resetDepsAuthState, KEY_HELP };
