/**
 * The signed-in account: who you are, what you may spend, and your keys.
 *
 * Anyone with a GitHub account can sign up, so this is the page a stranger
 * lands on - which is why it is scoped hard. Every route here acts on the
 * caller's own account and nothing else: the owner filter on a key update is
 * the authorisation, not a check bolted on after it.
 *
 * The /mcp page reads this to decide whether to show the install buttons.
 * That decision is presentation. The gateway refusing unauthenticated MCP calls
 * is the enforcement, and it does not consult this file.
 */
import { Router, json } from 'express';
import config from '../config.js';
import { createLimiter } from '../lib/ratelimit.js';
import { accountKey } from '../lib/accountKey.js';
import {
  accountSnapshot,
  activeKeys,
  deleteScans,
  getDepSettings,
  getScan,
  issueKey,
  keyLabels,
  keyLimitPerUser,
  keysCreatedSince,
  keysPerDay,
  listScans,
  scanResults,
  setDepSettings,
  supabaseConfigured,
  updateKey,
  verifyUser,
} from '../lib/supabaseAdmin.js';
import { normalizeKeyLabel, sameLabel } from '../lib/keyLabel.js';
import { findingsIndex, inventoryIndex, projectName } from '../lib/scanHistory.js';
import { forgetInventorySetting } from '../lib/inventorySetting.js';
import { latestLists, myFeed } from '../lib/myFeed.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** History reads that fail because the table is not there yet say so plainly. */
function historyError(res, error) {
  const missing = error?.code === '42P01' || error?.code === 'PGRST205' || /dep_scans/.test(error?.message ?? '');
  res.status(missing ? 503 : 502).json({
    error: missing ? 'Scan history is not available on this host yet.' : `Your scan history could not be read: ${error.message}`,
    code: missing ? 'history_unavailable' : 'history_error',
  });
}

const router = Router();

// Counted per signed-in account; requests without a valid token, per address.
router.use(createLimiter({ windowMs: config.rateWindowMs, max: config.apiRateMax, keyFor: accountKey }));
// 8kb fits a bulk delete of 100 scan ids; nothing else here is close.
router.use(json({ limit: '8kb' }));

async function requireUser(req, res, next) {
  if (!supabaseConfigured()) {
    return res.status(404).json({ error: 'Accounts are not configured on this host.' });
  }
  const match = /^Bearer\s+(.+)$/i.exec((req.get('authorization') ?? '').trim());
  const user = await verifyUser(match?.[1]?.trim());
  if (!user.ok) {
    // An Auth outage is not a dead session. Every page reads a 401 as "sign
    // in again" and drops the token, so an outage must not look like one.
    const outage = /could not reach|returned \d|not configured/i.test(user.reason ?? '');
    if (outage) {
      return res.status(503).json({ error: 'Your sign-in could not be checked right now. Try again shortly.', code: 'auth_unavailable' });
    }
    return res.status(401).json({ error: user.reason });
  }
  req.user = user;
  return next();
}

/**
 * Is this session still good? The header asks once in a while, so a token
 * the server has stopped honouring stops showing as signed in on pages that
 * make no account call of their own. Verification is cached server-side.
 */
router.get('/api/session', requireUser, (req, res) => {
  res.set('Cache-Control', 'no-store').json({ ok: true });
});

/** Tier, the three budgets with what is left of each, and your keys. */
router.get('/api/me', requireUser, async (req, res) => {
  try {
    res.set('Cache-Control', 'no-store').json(await accountSnapshot(req.user));
  } catch (error) {
    res.status(502).json({ error: `The account could not be read: ${error.message}` });
  }
});

/**
 * Mint a key for CI or an agent with no browser.
 *
 * Capped per person, and metered against the person by the gateway rather than
 * against the key - so a key is a second way in to the same allowance, never
 * a way to multiply it.
 */
router.post('/api/keys', requireUser, async (req, res) => {
  // A name is required: it is the only thing that tells two keys apart.
  const named = normalizeKeyLabel(req.body?.label);
  if (!named.ok) return res.status(400).json({ error: named.error, code: 'label_invalid' });

  try {
    const userId = req.user.userId;
    const [active, recent] = await Promise.all([
      activeKeys(userId),
      keysCreatedSince(userId, new Date(Date.now() - 24 * 3_600_000)),
    ]);
    if (active.length >= keyLimitPerUser) {
      return res.status(409).json({
        error: `You already have ${keyLimitPerUser} active keys. Revoke one you no longer use to create another.`,
        code: 'key_limit',
      });
    }
    // The active cap alone allowed an endless create-and-revoke loop.
    if (recent >= keysPerDay) {
      return res.status(429).json({
        error: `You have created ${keysPerDay} keys in the last 24 hours. Try again tomorrow, or reuse an existing key.`,
        code: 'key_rate',
      });
    }
    if (active.some((k) => sameLabel(k.label, named.label))) {
      return res.status(409).json({
        error: `You already have an active key named "${named.label}". Pick another name.`,
        code: 'duplicate_label',
      });
    }

    const { key, row } = await issueKey({ label: named.label, owner: userId });
    console.log(`[cvefeed] ${req.user.email ?? userId} created key ${row?.key_prefix}`);
    res.status(201).set('Cache-Control', 'no-store').json({
      key,
      prefix: row?.key_prefix,
      id: row?.id,
      label: row?.label ?? named.label,
      note: 'Copy this now. It is not stored and cannot be shown again.',
    });
  } catch (error) {
    if (error.code === 'duplicate_label') return res.status(409).json({ error: error.message, code: 'duplicate_label' });
    res.status(502).json({ error: `The key could not be created: ${error.message}` });
  }
});

/** Revoke or restore one of your own keys. Limits are not yours to set. */
router.patch('/api/keys/:id', requireUser, async (req, res) => {
  if (typeof req.body?.disabled !== 'boolean') {
    return res.status(400).json({ error: 'Send { "disabled": true } to revoke, or false to restore.' });
  }
  try {
    const row = await updateKey(req.params.id, { disabled: req.body.disabled }, { owner: req.user.userId });
    res.set('Cache-Control', 'no-store').json(row);
  } catch (error) {
    // "No key with that id" is also what someone else's key id produces, by
    // design: the answer does not reveal whether the key exists.
    res.status(404).json({ error: error.message });
  }
});

/* ---------- scan history ---------- */

/**
 * Your previous dependency checks, newest first: summaries only, so the list
 * stays small whatever the scans found. ?before=<created_at> pages back.
 */
router.get('/api/scans', requireUser, async (req, res) => {
  const before = typeof req.query.before === 'string' && !Number.isNaN(Date.parse(req.query.before)) ? req.query.before : undefined;
  try {
    const limit = Math.min(Math.max(Number.parseInt(req.query.limit, 10) || 20, 1), 100);
    const [scans, labels] = await Promise.all([
      listScans(req.user.userId, { limit: limit + 1, before }),
      keyLabels(req.user.userId),
    ]);
    const page = scans.slice(0, limit).map((s) => ({ ...s, key_label: s.key_id ? (labels[s.key_id] ?? null) : null }));
    res.set('Cache-Control', 'no-store').json({
      scans: page,
      ...(scans.length > limit ? { next: page[page.length - 1].created_at } : {}),
    });
  } catch (error) {
    historyError(res, error);
  }
});

/**
 * Every finding across the kept history, compactly: which advisories each scan
 * saw, and each advisory once. The dashboard works out what is open, what was
 * fixed and when from this, rather than opening every scan. Read a page at a
 * time so a large history never sits in memory whole.
 */
router.get('/api/scans/findings', requireUser, async (req, res) => {
  try {
    const rows = [];
    let before;
    for (let page = 0; page < 40 && rows.length < config.scanHistoryKeep; page++) {
      const batch = await scanResults(req.user.userId, { limit: 25, before });
      rows.push(...batch);
      if (batch.length < 25) break;
      before = batch[batch.length - 1].created_at;
    }
    res.set('Cache-Control', 'no-store').json(findingsIndex(rows.slice(0, config.scanHistoryKeep)));
  } catch (error) {
    historyError(res, error);
  }
});

/** One scan in full. Someone else's id is "not found", never "forbidden". */
router.get('/api/scans/:id', requireUser, async (req, res) => {
  if (!UUID.test(req.params.id)) return res.status(404).json({ error: 'No scan with that id.' });
  try {
    const scan = await getScan(req.user.userId, req.params.id);
    if (!scan) return res.status(404).json({ error: 'No scan with that id.' });
    const labels = scan.key_id ? await keyLabels(req.user.userId) : {};
    res.set('Cache-Control', 'no-store').json({ ...scan, key_label: scan.key_id ? (labels[scan.key_id] ?? null) : null });
  } catch (error) {
    historyError(res, error);
  }
});

/** Forget one scan. */
router.delete('/api/scans/:id', requireUser, async (req, res) => {
  if (!UUID.test(req.params.id)) return res.status(404).json({ error: 'No scan with that id.' });
  try {
    const deleted = await deleteScans(req.user.userId, req.params.id);
    if (!deleted) return res.status(404).json({ error: 'No scan with that id.' });
    res.set('Cache-Control', 'no-store').json({ deleted });
  } catch (error) {
    historyError(res, error);
  }
});

/**
 * Forget several scans at once: { "ids": [...] }, at most 100. Ids that are
 * not yours, or not there, are skipped rather than reported, as for one.
 */
router.post('/api/scans/delete', requireUser, async (req, res) => {
  const ids = Array.isArray(req.body?.ids) ? req.body.ids : null;
  if (!ids || !ids.length || ids.length > 100 || !ids.every((id) => typeof id === 'string' && UUID.test(id))) {
    return res.status(400).json({ error: 'Send { "ids": [...] } with 1 to 100 scan ids.', code: 'ids_invalid' });
  }
  try {
    res.set('Cache-Control', 'no-store').json({ deleted: await deleteScans(req.user.userId, [...new Set(ids)]) });
  } catch (error) {
    historyError(res, error);
  }
});

/* ---------- the dependency inventory ---------- */

/** Inventory reads that fail because the migration is not applied say so. */
function inventoryError(res, error) {
  const missing = error?.code === '42P01' || error?.code === 'PGRST205' || error?.code === '42703' || /dep_account_settings|packages/.test(error?.message ?? '');
  res.status(missing ? 503 : 502).json({
    error: missing ? 'The dependency inventory is not available on this host yet.' : `Your dependency inventory could not be read: ${error.message}`,
    code: missing ? 'inventory_unavailable' : 'inventory_error',
  });
}

/**
 * Every dependency in use across your projects: the newest kept package list
 * of each, with what that check found. Says whether the inventory is on, and
 * which projects have no list yet, so the page needs one request.
 */
router.get('/api/inventory', requireUser, async (req, res) => {
  const owner = req.user.userId;
  try {
    const [{ keepInventory }, rows, recent] = await Promise.all([
      getDepSettings(owner),
      latestLists(owner),
      listScans(owner, { limit: 100 }),
    ]);
    const index = inventoryIndex(rows);
    const listed = new Set(index.projects.map((p) => p.name));
    const missing = [...new Set(recent.map(projectName))].filter((name) => !listed.has(name));
    res.set('Cache-Control', 'no-store').json({ keepInventory, ...index, missing });
  } catch (error) {
    inventoryError(res, error);
  }
});

/**
 * The feed, narrowed to advisories that affect your own packages - direct and
 * transitive - with the projects each one lands in. Takes the feed's filters,
 * plus project= and rel=direct|transitive.
 */
router.get('/api/feed/mine', requireUser, async (req, res) => {
  try {
    const query = Object.fromEntries(Object.entries(req.query).filter(([, v]) => typeof v === 'string'));
    const answer = await myFeed(req.user.userId, query);
    if (answer.meta?.osvError && !answer.meta.stale && !answer.items.length && answer.meta.totalUnfiltered === 0) {
      return res.status(503).set('Cache-Control', 'no-store').json({
        error: `Your dependencies could not be checked just now: ${answer.meta.osvError}`,
        code: 'osv_unavailable',
      });
    }
    res.set('Cache-Control', 'no-store').json(answer);
  } catch (error) {
    inventoryError(res, error);
  }
});

/**
 * Turn the inventory on or off: { "keepInventory": true | false }. Off also
 * forgets every list already kept, and says how many.
 */
router.put('/api/inventory/settings', requireUser, async (req, res) => {
  const keep = req.body?.keepInventory;
  if (typeof keep !== 'boolean') {
    return res.status(400).json({ error: 'Send { "keepInventory": true } or { "keepInventory": false }.', code: 'setting_invalid' });
  }
  try {
    const done = await setDepSettings(req.user.userId, { keepInventory: keep });
    forgetInventorySetting(req.user.userId);
    res.set('Cache-Control', 'no-store').json(done);
  } catch (error) {
    inventoryError(res, error);
  }
});

/** Forget every scan. The page asks for confirmation; this does not. */
router.delete('/api/scans', requireUser, async (req, res) => {
  try {
    res.set('Cache-Control', 'no-store').json({ deleted: await deleteScans(req.user.userId) });
  } catch (error) {
    historyError(res, error);
  }
});

export default router;
