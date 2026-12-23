/**
 * Reading the MCP gateway's own records, from here.
 *
 * The gateway lives on Supabase and keeps its keys, quotas, cache and audit
 * trail in Postgres there. This module is how the admin dashboard on this host
 * reads them: PostgREST over fetch, with the project's secret key, which never
 * leaves the server.
 *
 * Two deliberate choices
 * ----------------------
 * No supabase-js. Everything needed here is a GET or a PATCH against
 * /rest/v1/<view>, which fetch already does; the client library would be a
 * dependency earning nothing.
 *
 * An admin is verified by ASKING Supabase rather than by checking a signature
 * locally. `GET /auth/v1/user` costs one request and answers the question a
 * local JWT check cannot: whether the session is still good. Deleting a user
 * or revoking a session does not invalidate an already-issued access token, so
 * a cryptographically perfect signature check would keep admitting a token
 * whose owner was removed an hour ago. The round trip buys revocation, and at
 * one admin looking at a dashboard it costs nothing worth saving.
 */
import { createHash, randomBytes } from 'node:crypto';
import config from '../config.js';

const configured = () => Boolean(config.supabaseUrl && config.supabaseSecretKey);

export const supabaseConfigured = configured;

/** PostgREST, as the service role. Bypasses RLS, so it stays on the server. */
async function rest(path, { method = 'GET', body, prefer } = {}) {
  if (!configured()) throw new Error('Supabase is not configured.');

  const response = await fetch(`${config.supabaseUrl}/rest/v1/${path}`, {
    method,
    headers: {
      apikey: config.supabaseSecretKey,
      Authorization: `Bearer ${config.supabaseSecretKey}`,
      'Content-Type': 'application/json',
      ...(prefer ? { Prefer: prefer } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(config.requestTimeoutMs),
  });

  const text = await response.text();
  let parsed = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    throw new Error(`Supabase returned ${response.status} with an unreadable body.`);
  }
  if (!response.ok) {
    const error = new Error(parsed?.message || parsed?.hint || `Supabase returned ${response.status}.`);
    // Kept so a caller can tell a unique violation (23505) or a missing table
    // (42P01) from an outage, without parsing the message.
    error.status = response.status;
    error.code = parsed?.code;
    throw error;
  }
  return parsed;
}

const first = (rows) => (Array.isArray(rows) ? rows[0] : rows) ?? null;
const sha256 = (text) => createHash('sha256').update(text).digest('hex');

/* ---------- who is asking ---------- */

// A verified answer is held briefly so a page that fires several requests at
// once does not ask several times. Keyed by a digest, never by the token.
const VERIFY_TTL_MS = 60_000;
const seen = new Map(); // digest -> { at, ok, userId, email, admin, reason }

/**
 * Whose access token is this?
 *
 * Asks Supabase rather than checking a signature locally, so a deleted user or
 * a revoked session is refused straight away - a token stays cryptographically
 * valid until it expires whatever has happened to its owner since.
 *
 * `admin` is read from app_metadata, which only the server can write.
 * user_metadata is editable by the user it describes and must never decide it.
 */
export async function verifyUser(token) {
  if (!configured()) return { ok: false, reason: 'Supabase is not configured.' };
  if (!token) return { ok: false, reason: 'A Supabase access token is required.' };

  const digest = createHash('sha256').update(token).digest('hex');
  const cached = seen.get(digest);
  if (cached && Date.now() - cached.at < VERIFY_TTL_MS) return cached.result;

  let result;
  try {
    const response = await fetch(`${config.supabaseUrl}/auth/v1/user`, {
      headers: { apikey: config.supabaseSecretKey, Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(config.requestTimeoutMs),
    });
    if (response.status === 401 || response.status === 403) {
      result = { ok: false, reason: 'That session is no longer valid. Sign in again.' };
    } else if (!response.ok) {
      // Not cached: an Auth outage should not lock someone out for a minute
      // after it ends.
      return { ok: false, reason: `Supabase Auth returned ${response.status}.` };
    } else {
      const user = await response.json();
      result = {
        ok: Boolean(user?.id),
        userId: user?.id ?? null,
        email: user?.email ?? null,
        admin: user?.app_metadata?.role === 'admin',
        ...(user?.id ? {} : { reason: 'Supabase Auth returned no user.' }),
      };
    }
  } catch (error) {
    return { ok: false, reason: `Could not reach Supabase Auth: ${error.message}` };
  }

  // Bound the map so a spray of tokens cannot grow it without limit.
  if (seen.size > 500) seen.clear();
  seen.set(digest, { at: Date.now(), result });
  return result;
}

/** As verifyUser, and the account must carry the admin claim. */
export async function verifyAdmin(token) {
  const user = await verifyUser(token);
  if (!user.ok) return user;
  return user.admin ? user : { ok: false, reason: 'That account is not an administrator.' };
}

/* ---------- observability ---------- */

/** Everything the dashboard shows, in one round of parallel reads. */
export async function gatewaySnapshot() {
  const [overview, tools, principals, errors, keys] = await Promise.all([
    rest('mcp_overview_24h?select=*').catch((error) => ({ error: error.message })),
    rest('mcp_tool_health_24h?select=*').catch(() => []),
    rest('mcp_top_principals_7d?select=*&limit=15').catch(() => []),
    rest('mcp_recent_errors?select=*&limit=25').catch(() => []),
    rest('mcp_keys_public?select=*&order=created_at.desc').catch(() => []),
  ]);

  return {
    overview: Array.isArray(overview) ? (overview[0] ?? null) : overview,
    tools: Array.isArray(tools) ? tools : [],
    principals: Array.isArray(principals) ? principals : [],
    errors: Array.isArray(errors) ? errors : [],
    keys: Array.isArray(keys) ? keys : [],
  };
}

/* ---------- accounts ---------- */

/**
 * Who has signed up, and on what terms.
 *
 * Sign-up is self-service through GitHub, so this list grows without anyone
 * deciding anything. Everyone starts on the new-account tier; this is where
 * someone is moved off it.
 */
export async function listUsers() {
  return (await rest('mcp_users_public?select=*&order=created_at.desc&limit=200').catch(() => [])) ?? [];
}

/** Raise or lower one account. Passing only a tier applies that tier's numbers. */
export async function setUserTier(userId, { tier, ratePerHour, depsPerHour, note }) {
  const rows = await rest('rpc/mcp_set_user_tier', {
    method: 'POST',
    body: {
      p_user_id: userId,
      p_tier: tier ?? null,
      p_rate: ratePerHour === undefined ? null : Number.parseInt(ratePerHour, 10),
      p_deps: depsPerHour === undefined ? null : Number.parseInt(depsPerHour, 10),
      p_note: note ?? null,
    },
  });
  if (!Array.isArray(rows) || !rows.length) throw new Error('No account with that id.');
  return rows[0];
}

/* ---------- key management ---------- */

const KEY_PREFIX = 'cvf_live_';

/**
 * Mint a key.
 *
 * The plaintext is returned once, here, and never stored: only its sha256 and
 * a displayable head go to the database. There is no path that recovers it,
 * which is the point - a leaked backup of mcp_keys authorises nothing.
 */
export async function issueKey({ label, ratePerHour, owner = null }) {
  const key = `${KEY_PREFIX}${randomBytes(24).toString('hex')}`;
  let rows;
  try {
    rows = await rest('mcp_keys', {
      method: 'POST',
      prefer: 'return=representation',
      body: [
        {
          label: String(label || 'unnamed').slice(0, 80),
          // Long enough that a collision against the unique index is not a
          // practical concern, short enough to be a label rather than a secret.
          key_prefix: key.slice(0, KEY_PREFIX.length + 12),
          key_hash: sha256(key),
          rate_per_hour: Math.min(Math.max(Number.parseInt(ratePerHour, 10) || 600, 1), 100_000),
          // A key a user mints is metered against that user by the gateway, so
          // its own rate_per_hour is informational for owned keys.
          ...(owner ? { owner } : {}),
        },
      ],
    });
  } catch (error) {
    // The active-name index: two people racing past the friendly check, or a
    // name that differs only in case.
    if (error.code === '23505' && /label/i.test(error.message)) {
      const named = new Error('You already have an active key with that name. Pick another.');
      named.code = 'duplicate_label';
      throw named;
    }
    throw error;
  }
  const row = Array.isArray(rows) ? rows[0] : rows;
  // Never echo the hash back, even to its owner.
  if (row) delete row.key_hash;
  return { key, row };
}

/** Revoke, restore, or change the limit on one key. */
export async function updateKey(id, { disabled, ratePerHour }, { owner } = {}) {
  const patch = {};
  if (disabled === true) patch.disabled_at = new Date().toISOString();
  if (disabled === false) patch.disabled_at = null;
  if (ratePerHour !== undefined) {
    patch.rate_per_hour = Math.min(Math.max(Number.parseInt(ratePerHour, 10) || 600, 1), 100_000);
  }
  if (!Object.keys(patch).length) throw new Error('Nothing to change.');

  // With an owner given, the filter itself is the authorisation: a user
  // naming someone else's key id matches no row and changes nothing.
  const scope = owner ? `&owner=eq.${encodeURIComponent(owner)}` : '';
  const rows = await rest(`mcp_keys?id=eq.${encodeURIComponent(id)}${scope}`, {
    method: 'PATCH',
    prefer: 'return=representation',
    body: patch,
  });
  if (!Array.isArray(rows) || !rows.length) throw new Error('No key with that id.');
  // Never echo the hash back, even to an admin.
  const { key_hash: _hash, ...safe } = rows[0];
  return safe;
}

/* ---------- the signed-in account ---------- */

const KEY_LIMIT_PER_USER = 3;
export const keyLimitPerUser = KEY_LIMIT_PER_USER;
// Keys minted per rolling 24 hours, revoked ones included: the cap on churn.
const KEYS_PER_DAY = 10;
export const keysPerDay = KEYS_PER_DAY;

/**
 * Everything the account panel shows for one person, in one round.
 *
 * mcp_user_quota provisions the new-account tier on first sight, so someone
 * who has only signed in to the website - never called the MCP endpoint - still
 * sees real limits rather than an empty panel.
 */
export async function accountSnapshot({ userId, email, admin }) {
  const principal = `user:${userId}`;
  const [tierRows, statusRows, keys, plan] = await Promise.all([
    rest('rpc/mcp_user_quota', { method: 'POST', body: { p_user_id: userId, p_email: email } }),
    rest('rpc/mcp_quota_status', { method: 'POST', body: { p_principal: principal } }),
    rest(`mcp_keys_public?owner=eq.${encodeURIComponent(userId)}&order=created_at.desc`).catch(() => []),
    getPlan(userId).catch(() => 'free'),
  ]);

  const tier = (Array.isArray(tierRows) ? tierRows[0] : tierRows) ?? {};
  // An admin is not held to their quota row: the gateway gives admins their
  // own limits, so the panel must show the numbers that actually apply.
  const limits = admin
    ? { calls: 5000, deps: 500, web: 500 }
    : { calls: tier.rate_per_hour ?? 60, deps: tier.deps_per_hour ?? 10, web: tier.web_per_hour ?? 5 };

  const used = Object.fromEntries((Array.isArray(statusRows) ? statusRows : []).map((row) => [row.bucket, row]));
  const budget = (name) => ({
    limit: limits[name],
    used: used[name]?.used ?? 0,
    remaining: Math.max(limits[name] - (used[name]?.used ?? 0), 0),
    resetAt: used[name]?.reset_at ?? null,
  });

  return {
    email,
    tier: admin ? 'admin' : (tier.tier ?? 'new'),
    plan,
    admin: Boolean(admin),
    budgets: { calls: budget('calls'), deps: budget('deps'), web: budget('web') },
    keys: Array.isArray(keys) ? keys : [],
    keyLimit: KEY_LIMIT_PER_USER,
    keysPerDay: KEYS_PER_DAY,
  };
}

/**
 * This person's active keys, for the per-user cap and the name check.
 *
 * Throws rather than answering "none" when the read fails: a cap that opens
 * whenever Supabase hiccups is not a cap.
 */
export async function activeKeys(userId) {
  const rows = await rest(
    `mcp_keys_public?owner=eq.${encodeURIComponent(userId)}&active=is.true&select=id,label`,
  );
  return Array.isArray(rows) ? rows : [];
}

/** How many live keys this person has, for the per-user cap. */
export async function activeKeyCount(userId) {
  return (await activeKeys(userId)).length;
}

/**
 * How many keys this person has minted since a moment, revoked or not.
 *
 * The active cap alone allowed an endless mint-and-revoke loop; this is the
 * second limit, on churn.
 */
export async function keysCreatedSince(userId, since) {
  const rows = await rest(
    `mcp_keys_public?owner=eq.${encodeURIComponent(userId)}&created_at=gte.${encodeURIComponent(since.toISOString())}&select=id`,
  );
  return Array.isArray(rows) ? rows.length : 0;
}

/* ---------- API keys on the website's own HTTP API ---------- */

/**
 * Resolve a cvf_ key to who it belongs to, exactly as the MCP gateway does:
 * same hash, same function, same answer for a revoked key (none).
 *
 * @returns {{ keyId, principal, owner, ratePerHour } | null}
 */
export async function authorizeKey(key) {
  const row = first(await rest('rpc/mcp_authorize_key', { method: 'POST', body: { p_key_hash: sha256(key) } }));
  if (!row) return null;
  return { keyId: row.key_id, principal: row.principal, owner: row.owner ?? null, ratePerHour: row.rate_per_hour };
}

/** One account's tier and limits, provisioning the new-account tier on first sight. */
export async function userQuota(userId, email = null) {
  return first(await rest('rpc/mcp_user_quota', { method: 'POST', body: { p_user_id: userId, p_email: email } }));
}

/**
 * Spend one unit of a fixed-window budget. The same function, and so the same
 * counters, the MCP gateway charges: a check from the website, the CLI or an
 * agent all come out of one allowance.
 */
export async function consumeQuota(principal, limit) {
  return first(
    await rest('rpc/mcp_consume_quota', {
      method: 'POST',
      body: { p_principal: principal, p_limit: limit, p_window: '1 hour' },
    }),
  );
}

/** Stamp a key as used. Best effort: a missed stamp is not worth a failed request. */
export async function touchKey(keyId) {
  await rest(`mcp_keys?id=eq.${encodeURIComponent(keyId)}`, {
    method: 'PATCH',
    body: { last_used_at: new Date().toISOString() },
  });
}

/* ---------- scan history ---------- */

const SCAN_SUMMARY_COLUMNS =
  'id,source,label,manifest_format,ecosystems,checked,vulnerable,advisories,with_exploit,osv_ok,truncated,created_at,key_id';

/** Record one scan; returns its id. The function trims the owner's history. */
export async function recordScan(scan) {
  const id = await rest('rpc/dep_scan_record', {
    method: 'POST',
    body: {
      p_owner: scan.owner,
      p_key_id: scan.keyId ?? null,
      p_source: scan.source,
      p_label: scan.label ?? null,
      p_manifest_format: scan.manifestFormat ?? null,
      p_ecosystems: scan.ecosystems ?? [],
      p_checked: scan.checked ?? 0,
      p_vulnerable: scan.vulnerable ?? 0,
      p_advisories: scan.advisories ?? 0,
      p_with_exploit: scan.withExploit ?? 0,
      p_osv_ok: scan.osvOk !== false,
      p_truncated: Boolean(scan.truncated),
      p_result: scan.result,
      p_keep: scan.keep ?? 100,
      // Sent only when there is a list to keep, so a database without the
      // inventory migration still records every scan.
      ...(scan.packages ? { p_packages: scan.packages } : {}),
    },
  });
  return typeof id === 'string' ? id : (first(id)?.dep_scan_record ?? null);
}

/** Newest first, summaries only. `before` pages back by creation time. */
export async function listScans(owner, { limit = 20, before } = {}) {
  const n = Math.min(Math.max(Number.parseInt(limit, 10) || 20, 1), 100);
  const page = before ? `&created_at=lt.${encodeURIComponent(before)}` : '';
  const rows = await rest(
    `dep_scans?owner=eq.${encodeURIComponent(owner)}${page}&select=${SCAN_SUMMARY_COLUMNS}&order=created_at.desc&limit=${n}`,
  );
  return Array.isArray(rows) ? rows : [];
}

/**
 * Stored results, newest first, a page at a time: only what findingsIndex
 * reads, so a dashboard can be built without fetching scans one by one.
 */
export async function scanResults(owner, { limit = 25, before } = {}) {
  const n = Math.min(Math.max(Number.parseInt(limit, 10) || 25, 1), 50);
  const page = before ? `&created_at=lt.${encodeURIComponent(before)}` : '';
  const rows = await rest(
    `dep_scans?owner=eq.${encodeURIComponent(owner)}${page}&select=id,created_at,vulnerable,result&order=created_at.desc&limit=${n}`,
  );
  return Array.isArray(rows) ? rows : [];
}

/** The owner's newest scans made by the GitHub App, summaries only, for the repository list. */
export async function appScans(owner, { limit = 100 } = {}) {
  const rows = await rest(
    `dep_scans?owner=eq.${encodeURIComponent(owner)}&source=eq.app&select=id,label,created_at,checked,vulnerable,advisories,with_exploit&order=created_at.desc&limit=${Math.min(Math.max(limit, 1), 100)}`,
  );
  return Array.isArray(rows) ? rows : [];
}

/** One scan in full - only if it is the owner's. Someone else's id finds nothing. */
export async function getScan(owner, id) {
  return first(
    await rest(
      `dep_scans?id=eq.${encodeURIComponent(id)}&owner=eq.${encodeURIComponent(owner)}&select=${SCAN_SUMMARY_COLUMNS},result&limit=1`,
    ),
  );
}

/**
 * Delete one scan, several (an array of ids), or all of them when id is
 * omitted. Owner-scoped either way: someone else's id deletes nothing.
 */
export async function deleteScans(owner, id) {
  if (Array.isArray(id) && !id.length) return 0;
  const one = Array.isArray(id)
    ? `&id=in.(${id.map((v) => encodeURIComponent(v)).join(',')})`
    : id
      ? `&id=eq.${encodeURIComponent(id)}`
      : '';
  const rows = await rest(`dep_scans?owner=eq.${encodeURIComponent(owner)}${one}`, {
    method: 'DELETE',
    prefer: 'return=representation',
  });
  return Array.isArray(rows) ? rows.length : 0;
}

/* ---------- the dependency inventory ---------- */

// A missing table (the migration not yet applied) reads as "off".
const missingTable = (error) => error?.code === '42P01' || error?.code === 'PGRST205' || error?.status === 404;

/** Whether this account keeps a package list with each check. Off unless it said so. */
export async function getDepSettings(owner) {
  try {
    const row = first(await rest(`dep_account_settings?owner=eq.${encodeURIComponent(owner)}&select=keep_inventory&limit=1`));
    return { keepInventory: row?.keep_inventory === true };
  } catch (error) {
    if (missingTable(error)) return { keepInventory: false };
    throw error;
  }
}

/**
 * Turn the inventory on or off. Off also forgets every list already kept:
 * "stop keeping my dependencies" that left them all in place would not be
 * what anyone meant. Returns how many lists were forgotten.
 */
export async function setDepSettings(owner, { keepInventory }) {
  await rest('dep_account_settings?on_conflict=owner', {
    method: 'POST',
    body: [{ owner, keep_inventory: Boolean(keepInventory), updated_at: new Date().toISOString() }],
    prefer: 'resolution=merge-duplicates,return=minimal',
  });
  if (keepInventory) return { keepInventory: true, forgotten: 0 };
  const cleared = await rest(`dep_scans?owner=eq.${encodeURIComponent(owner)}&packages=not.is.null&select=id`, {
    method: 'PATCH',
    body: { packages: null },
    prefer: 'return=representation',
  });
  return { keepInventory: false, forgotten: Array.isArray(cleared) ? cleared.length : 0 };
}

/** The newest scans that kept a package list: which ones, not the lists themselves. */
export async function scansWithPackages(owner, { limit = 100 } = {}) {
  const rows = await rest(
    `dep_scans?owner=eq.${encodeURIComponent(owner)}&packages=not.is.null&select=id,label,manifest_format,source,created_at&order=created_at.desc&limit=${Math.min(Math.max(limit, 1), 100)}`,
  );
  return Array.isArray(rows) ? rows : [];
}

/** These scans' package lists and findings, for building the inventory. */
export async function scanPackages(owner, ids) {
  if (!ids.length) return [];
  const rows = await rest(
    `dep_scans?owner=eq.${encodeURIComponent(owner)}&id=in.(${ids.map((v) => encodeURIComponent(v)).join(',')})&select=id,label,manifest_format,source,created_at,packages,result`,
  );
  return Array.isArray(rows) ? rows : [];
}

/* ---------- triage decisions ---------- */

/** Every decision of an account, newest change first. A missing table reads as none. */
export async function listDecisions(owner, { limit = 5000 } = {}) {
  try {
    const rows = await rest(
      `dep_decisions?owner=eq.${encodeURIComponent(owner)}&select=id,project,advisory,ecosystem,package,status,justification,note,expires_at,updated_at&order=updated_at.desc&limit=${Math.min(Math.max(limit, 1), 5000)}`,
    );
    return Array.isArray(rows) ? rows : [];
  } catch (error) {
    if (missingTable(error)) return [];
    throw error;
  }
}

/** Record (or replace) a decision and its history entry, in one transaction. */
export async function setDecision(owner, d, actor = owner) {
  return first(
    await rest('rpc/dep_decision_set', {
      method: 'POST',
      body: {
        p_owner: owner,
        p_project: d.project,
        p_advisory: d.advisory,
        p_ecosystem: d.ecosystem,
        p_package: d.package,
        p_status: d.status,
        p_justification: d.justification,
        p_note: d.note,
        p_expires_at: d.expiresAt,
        p_actor: actor,
      },
    }),
  );
}

/** Clear one decision; false when it is not the owner's or not there. */
export async function clearDecision(owner, id, actor = owner) {
  return (await rest('rpc/dep_decision_clear', { method: 'POST', body: { p_owner: owner, p_id: id, p_actor: actor } })) === true;
}

/** The history of decisions on one advisory (any package, any project). */
export async function decisionHistory(owner, advisory, { limit = 50 } = {}) {
  const rows = await rest(
    `dep_decision_events?owner=eq.${encodeURIComponent(owner)}&advisory=eq.${encodeURIComponent(String(advisory).toUpperCase())}` +
      `&select=project,ecosystem,package,status,justification,note,expires_at,at&order=at.desc&limit=${Math.min(Math.max(limit, 1), 200)}`,
  );
  return Array.isArray(rows) ? rows : [];
}

/* ---------- plans ---------- */

/** 'enterprise' or 'free'. No row, or no table yet, is Free. */
export async function getPlan(owner) {
  try {
    const row = first(await rest(`account_plans?owner=eq.${encodeURIComponent(owner)}&select=plan&limit=1`));
    return row?.plan === 'enterprise' ? 'enterprise' : 'free';
  } catch (error) {
    if (missingTable(error)) return 'free';
    throw error;
  }
}

export const isEnterprise = async (owner) => (await getPlan(owner)) === 'enterprise';

/** Every account on Enterprise. */
export async function enterpriseOwners() {
  try {
    const rows = await rest('account_plans?plan=eq.enterprise&select=owner&limit=10000');
    return (Array.isArray(rows) ? rows : []).map((r) => r.owner);
  } catch (error) {
    if (missingTable(error)) return [];
    throw error;
  }
}

/** Plans by owner, for the admin page. */
export async function listPlans() {
  const rows = await rest('account_plans?select=owner,plan&limit=10000').catch(() => []);
  return Object.fromEntries((Array.isArray(rows) ? rows : []).map((r) => [r.owner, r.plan]));
}

/**
 * Admin only: move an account between Free and Enterprise. The database
 * function does the work in one transaction: the plan, its history entry,
 * and the account's gateway limits (Enterprise lifts a new account to the
 * raised tier; Free undoes only a lift the plan made).
 */
export async function setPlan(owner, plan, by = null, note = null) {
  if (!['free', 'enterprise'].includes(plan)) throw new Error('plan must be free or enterprise.');
  const row = first(await rest('rpc/set_account_plan', { method: 'POST', body: { p_owner: owner, p_plan: plan, p_note: note, p_by: by } }));
  if (!row) throw new Error('No account with that id.');
  return row;
}

/** Plan changes for one account, newest first. */
export async function planHistory(owner, { limit = 20 } = {}) {
  const rows = await rest(
    `account_plan_events?owner=eq.${encodeURIComponent(owner)}&select=plan,previous,note,changed_by,at&order=at.desc&limit=${Math.min(Math.max(limit, 1), 100)}`,
  ).catch(() => []);
  return Array.isArray(rows) ? rows : [];
}

/* ---------- alert channels ---------- */

const CHANNEL_PUBLIC = 'id,kind,name,url_hint,enabled,signals,failures,last_ok_at,last_error,created_at,updated_at';

/** An account's channels, without their URLs or secrets. */
export async function listChannels(owner) {
  try {
    const rows = await rest(`alert_channels?owner=eq.${encodeURIComponent(owner)}&select=${CHANNEL_PUBLIC}&order=created_at.asc`);
    return Array.isArray(rows) ? rows : [];
  } catch (error) {
    if (missingTable(error)) return [];
    throw error;
  }
}

/** Server-side only: channels with their encrypted URL and secret, for sending. */
export async function channelsForSending(owner, { id } = {}) {
  const rows = await rest(
    `alert_channels?owner=eq.${encodeURIComponent(owner)}${id ? `&id=eq.${encodeURIComponent(id)}` : '&enabled=is.true'}&select=${CHANNEL_PUBLIC},url_enc,secret_enc`,
  );
  return Array.isArray(rows) ? rows : [];
}

export async function countChannels(owner) {
  return (await listChannels(owner)).length;
}

export async function createChannel(owner, ch) {
  return first(
    await rest('alert_channels', {
      method: 'POST',
      prefer: 'return=representation',
      body: [{ owner, ...ch }],
    }),
  );
}

/** Update an account's own channel; null when it is not theirs. */
export async function updateChannel(owner, id, patch) {
  const rows = await rest(`alert_channels?owner=eq.${encodeURIComponent(owner)}&id=eq.${encodeURIComponent(id)}&select=${CHANNEL_PUBLIC}`, {
    method: 'PATCH',
    prefer: 'return=representation',
    body: { ...patch, updated_at: new Date().toISOString() },
  });
  return first(rows);
}

export async function deleteChannel(owner, id) {
  const rows = await rest(`alert_channels?owner=eq.${encodeURIComponent(owner)}&id=eq.${encodeURIComponent(id)}&select=id`, {
    method: 'DELETE',
    prefer: 'return=representation',
  });
  return Array.isArray(rows) && rows.length > 0;
}

/** Record how a send went; a channel that keeps failing is switched off. */
export async function recordDelivery(owner, channel, { ok, status, error, events, attempts, test = false }, { disableAfter = 10 } = {}) {
  const failures = ok ? 0 : (channel.failures ?? 0) + 1;
  await Promise.all([
    rest('alert_deliveries', {
      method: 'POST',
      prefer: 'return=minimal',
      body: [{ channel_id: channel.id, owner, events, test, ok, http_status: status ?? null, error: error ? String(error).slice(0, 500) : null, attempts }],
    }),
    rest(`alert_channels?owner=eq.${encodeURIComponent(owner)}&id=eq.${encodeURIComponent(channel.id)}`, {
      method: 'PATCH',
      prefer: 'return=minimal',
      body: ok
        ? { failures: 0, last_ok_at: new Date().toISOString(), last_error: null }
        : {
            failures,
            last_error: String(error ?? `HTTP ${status}`).slice(0, 500),
            ...(failures >= disableAfter && !test ? { enabled: false } : {}),
          },
    }),
  ]);
}

/** How many alerts went out, and how many failed, since a time. Tests do not count. */
export async function deliveryTotals(owner, since) {
  try {
    const rows = await rest(
      `alert_deliveries?owner=eq.${encodeURIComponent(owner)}&test=is.false&at=gte.${encodeURIComponent(since)}&select=ok&limit=2000`,
    );
    const all = Array.isArray(rows) ? rows : [];
    const failed = all.filter((r) => !r.ok).length;
    return { sent: all.length - failed, failed };
  } catch (error) {
    if (missingTable(error)) return { sent: 0, failed: 0 };
    throw error;
  }
}

export async function listDeliveries(owner, { limit = 30 } = {}) {
  try {
    const rows = await rest(
      `alert_deliveries?owner=eq.${encodeURIComponent(owner)}&select=channel_id,events,test,ok,http_status,error,attempts,at&order=at.desc&limit=${Math.min(Math.max(limit, 1), 100)}`,
    );
    return Array.isArray(rows) ? rows : [];
  } catch (error) {
    if (missingTable(error)) return [];
    throw error;
  }
}

/* ---------- alert rules ---------- */

/** An account's rule rows; signals without one use the defaults. */
export async function listRules(owner) {
  const rows = await rest(`alert_rules?owner=eq.${encodeURIComponent(owner)}&select=*`);
  return Array.isArray(rows) ? rows : [];
}

/** Write one rule. `applied` is left as it is. */
export async function saveRule(owner, row) {
  await rest('alert_rules?on_conflict=owner,signal', {
    method: 'POST',
    prefer: 'resolution=merge-duplicates,return=minimal',
    body: { owner, ...row, updated_at: new Date().toISOString() },
  });
}

/** Whether an account's alerts are paused, and since when. */
export async function alertsPausedAt(owner) {
  return first(await rest(`alert_settings?owner=eq.${encodeURIComponent(owner)}&select=paused_at`))?.paused_at ?? null;
}

export async function setAlertsPaused(owner, paused) {
  const at = new Date().toISOString();
  await rest('alert_settings?on_conflict=owner', {
    method: 'POST',
    prefer: 'resolution=merge-duplicates,return=minimal',
    body: { owner, paused_at: paused ? at : null, updated_at: at },
  });
  return paused ? at : null;
}

/* ---------- alert state ---------- */

const seenKey = (r) => [r.project, r.advisory, r.ecosystem, r.package, r.signal].join('\u0000');

/** Signals already reported for an account, as a Set of keys; null if it has none yet. */
export async function seenSignals(owner) {
  const out = new Set();
  let offset = 0;
  for (;;) {
    const rows = await rest(
      `alert_seen?owner=eq.${encodeURIComponent(owner)}&select=project,advisory,ecosystem,package,signal&order=first_seen.asc&limit=1000&offset=${offset}`,
    );
    for (const r of rows ?? []) out.add(seenKey(r));
    if (!rows || rows.length < 1000) break;
    offset += 1000;
  }
  return out;
}

export { seenKey };

/** Mark signals reported. Duplicates are ignored. */
export async function markSeen(owner, rows) {
  for (let i = 0; i < rows.length; i += 500) {
    await rest('alert_seen?on_conflict=owner,project,advisory,ecosystem,package,signal', {
      method: 'POST',
      prefer: 'resolution=ignore-duplicates,return=minimal',
      body: rows.slice(i, i + 500).map((r) => ({ owner, project: r.project, advisory: r.advisory, ecosystem: r.ecosystem, package: r.package, signal: r.signal })),
    });
  }
}

/**
 * After the EPSS threshold changes: remember exactly the findings over the new
 * one, so a finding that was over the old one but not this one alerts when it
 * gets there. Written before the stale rows go, so a crash in between repeats
 * nothing.
 */
export async function rebaseEpss(owner, rows, applied) {
  const at = new Date().toISOString();
  const mine = `owner=eq.${encodeURIComponent(owner)}&signal=eq.epss_jump`;
  for (let i = 0; i < rows.length; i += 500) {
    await rest('alert_seen?on_conflict=owner,project,advisory,ecosystem,package,signal', {
      method: 'POST',
      prefer: 'resolution=merge-duplicates,return=minimal',
      body: rows.slice(i, i + 500).map((r) => ({ owner, project: r.project, advisory: r.advisory, ecosystem: r.ecosystem, package: r.package, signal: 'epss_jump', first_seen: at })),
    });
  }
  await rest(`alert_seen?${mine}&first_seen=lt.${encodeURIComponent(at)}`, { method: 'DELETE', prefer: 'return=minimal' });
  await rest(`alert_rules?${mine}`, { method: 'PATCH', prefer: 'return=minimal', body: { applied } });
}

/* ---------- the GitHub App ---------- */

const ghId = (n) => {
  const v = Number(n);
  if (!Number.isSafeInteger(v) || v <= 0) throw new Error('Not a GitHub id.');
  return v;
};
const now = () => new Date().toISOString();

/** Record an install, or refresh what GitHub says about it. Never touches the owner. */
export async function upsertInstallation({ installationId, login, type, selection, suspendedAt = null }) {
  await rest('github_installations?on_conflict=installation_id', {
    method: 'POST',
    prefer: 'resolution=merge-duplicates,return=minimal',
    body: {
      installation_id: ghId(installationId),
      account_login: String(login).slice(0, 100),
      account_type: ['User', 'Organization', 'Enterprise'].includes(type) ? type : 'User',
      repo_selection: selection === 'all' ? 'all' : 'selected',
      suspended_at: suspendedAt,
      updated_at: now(),
    },
  });
}

/**
 * Link an install to an account. Only an unlinked install, or one already
 * linked to this owner, is taken: returns false when someone else has it.
 */
export async function claimInstallation(installationId, owner) {
  const id = ghId(installationId);
  const rows = await rest(
    `github_installations?installation_id=eq.${id}&or=(owner.is.null,owner.eq.${encodeURIComponent(owner)})`,
    { method: 'PATCH', prefer: 'return=representation', body: { owner, linked_at: now(), updated_at: now() } },
  );
  return Array.isArray(rows) && rows.length > 0;
}

export async function getInstallation(installationId) {
  return first(await rest(`github_installations?installation_id=eq.${ghId(installationId)}&select=*&limit=1`));
}

export async function deleteInstallation(installationId) {
  await rest(`github_installations?installation_id=eq.${ghId(installationId)}`, { method: 'DELETE', prefer: 'return=minimal' });
}

export async function setInstallationSuspended(installationId, suspendedAt) {
  await rest(`github_installations?installation_id=eq.${ghId(installationId)}`, {
    method: 'PATCH',
    prefer: 'return=minimal',
    body: { suspended_at: suspendedAt, updated_at: now() },
  });
}

/** An owner's installs, oldest first. */
export async function installationsFor(owner) {
  try {
    const rows = await rest(`github_installations?owner=eq.${encodeURIComponent(owner)}&select=*&order=created_at.asc`);
    return Array.isArray(rows) ? rows : [];
  } catch (error) {
    if (missingTable(error)) return [];
    throw error;
  }
}

/** Repositories of the given installs, by name. */
export async function reposOfInstallations(installationIds) {
  const ids = installationIds.map(ghId);
  if (!ids.length) return [];
  const rows = await rest(`github_repos?installation_id=in.(${ids.join(',')})&select=*&order=full_name.asc&limit=5000`);
  return Array.isArray(rows) ? rows : [];
}

/**
 * Add repositories to an install, or refresh their names. New rows get the
 * `enabled` the caller worked out; rows already there keep theirs.
 */
export async function upsertRepos(installationId, repos, { enabledFor = () => true } = {}) {
  const id = ghId(installationId);
  if (!repos.length) return { added: [] };
  const existing = new Set(
    ((await rest(`github_repos?repo_id=in.(${repos.map((r) => ghId(r.id)).join(',')})&select=repo_id`)) ?? []).map((r) => Number(r.repo_id)),
  );
  const shape = (r) => ({
    repo_id: ghId(r.id),
    installation_id: id,
    full_name: String(r.full_name).slice(0, 140),
    private: r.private !== false,
    ...(r.default_branch ? { default_branch: String(r.default_branch).slice(0, 255) } : {}),
    updated_at: now(),
  });
  const fresh = repos.filter((r) => !existing.has(Number(r.id)));
  const known = repos.filter((r) => existing.has(Number(r.id)));
  // One bulk upsert for the rows we have: only the columns sent are merged,
  // so each keeps its on/off switch and scan state. Bulk bodies need one shape.
  // Webhook payloads carry no default branch, so rows without one go in a
  // second batch rather than wiping the branch we know.
  for (const batch of [known.filter((r) => r.default_branch), known.filter((r) => !r.default_branch)]) {
    if (!batch.length) continue;
    await rest('github_repos?on_conflict=repo_id', { method: 'POST', prefer: 'resolution=merge-duplicates,return=minimal', body: batch.map(shape) });
  }
  const added = fresh.map((r) => ({ ...shape(r), enabled: Boolean(enabledFor(r)) }));
  // Bulk inserts need every object to carry the same keys.
  for (const row of added) if (!('default_branch' in row)) row.default_branch = null;
  if (added.length) {
    await rest('github_repos?on_conflict=repo_id', { method: 'POST', prefer: 'resolution=ignore-duplicates,return=minimal', body: added });
  }
  return { added };
}

/** Switch scanning on or off for several repositories in one write. */
export async function setReposEnabled(repoIds, enabled) {
  const ids = repoIds.map(ghId);
  if (!ids.length) return;
  await rest(`github_repos?repo_id=in.(${ids.join(',')})`, {
    method: 'PATCH',
    prefer: 'return=minimal',
    body: { enabled: Boolean(enabled), updated_at: now() },
  });
}

export async function deleteRepos(installationId, repoIds) {
  const ids = repoIds.map(ghId);
  if (!ids.length) return;
  await rest(`github_repos?installation_id=eq.${ghId(installationId)}&repo_id=in.(${ids.join(',')})`, {
    method: 'DELETE',
    prefer: 'return=minimal',
  });
}

/** One repository with the install it belongs to: owner, login, suspension. */
export async function getRepo(repoId) {
  return first(
    await rest(
      `github_repos?repo_id=eq.${ghId(repoId)}&select=*,installation:github_installations(owner,account_login,suspended_at)&limit=1`,
    ),
  );
}

export async function updateRepo(repoId, patch) {
  const allowed = ['full_name', 'default_branch', 'private', 'enabled', 'lockfile_paths', 'last_commit', 'last_scan_at', 'last_error'];
  const body = Object.fromEntries(Object.entries(patch).filter(([k]) => allowed.includes(k)));
  await rest(`github_repos?repo_id=eq.${ghId(repoId)}`, { method: 'PATCH', prefer: 'return=minimal', body: { ...body, updated_at: now() } });
}

/** Key names by id, for labelling history rows "ci runner" rather than a uuid. */
export async function keyLabels(owner) {
  const rows = await rest(`mcp_keys_public?owner=eq.${encodeURIComponent(owner)}&select=id,label`).catch(() => []);
  return Object.fromEntries((Array.isArray(rows) ? rows : []).map((r) => [r.id, r.label]));
}

export default {
  supabaseConfigured,
  verifyUser,
  verifyAdmin,
  accountSnapshot,
  activeKeys,
  scanResults,
  activeKeyCount,
  keysCreatedSince,
  authorizeKey,
  userQuota,
  consumeQuota,
  touchKey,
  recordScan,
  listScans,
  getDepSettings,
  setDepSettings,
  listDecisions,
  getPlan,
  isEnterprise,
  enterpriseOwners,
  listPlans,
  setPlan,
  planHistory,
  listChannels,
  createChannel,
  updateChannel,
  deleteChannel,
  listDeliveries,
  setDecision,
  clearDecision,
  decisionHistory,
  scansWithPackages,
  scanPackages,
  getScan,
  deleteScans,
  appScans,
  setReposEnabled,
  keyLabels,
  gatewaySnapshot,
  listUsers,
  setUserTier,
  issueKey,
  updateKey,
};
