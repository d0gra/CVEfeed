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
import { githubAppConfigured } from '../lib/github/appAuth.js';
import { linkCookie, startLink } from '../lib/github/link.js';
import { importRepos, repoLimit, rescanRepo, setRepoScanning } from '../lib/github/sync.js';
import { jobStates } from '../lib/github/store.js';
import { getMeta } from '../store/metaStore.js';
import { kick as kickGithubWorker } from '../lib/github/worker.js';
import { createLimiter } from '../lib/ratelimit.js';
import { accountKey } from '../lib/accountKey.js';
import {
  accountSnapshot,
  activeKeys,
  deleteScans,
  appScans,
  getDepSettings,
  getScan,
  issueKey,
  keyLabels,
  keyLimitPerUser,
  keysCreatedSince,
  keysPerDay,
  listScans,
  listDecisions,
  setDecision,
  clearDecision,
  decisionHistory,
  getPlan,
  installationsFor,
  reposOfInstallations,
  scansWithPackages,
  listChannels,
  createChannel,
  updateChannel,
  deleteChannel,
  listDeliveries,
  deliveryTotals,
  listRules,
  saveRule,
  alertsPausedAt,
  setAlertsPaused,
  scanResults,
  setDepSettings,
  supabaseConfigured,
  updateKey,
  verifyUser,
} from '../lib/supabaseAdmin.js';
import { normalizeKeyLabel, sameLabel } from '../lib/keyLabel.js';
import { findingsIndex, inventoryIndex, projectName } from '../lib/scanHistory.js';
import { forgetInventorySetting } from '../lib/inventorySetting.js';
import { latestLists, myFeed, forgetMyFeed } from '../lib/myFeed.js';
import { fromRow, toOpenVex, validateDecision } from '../lib/decisions.js';
import { alertsConfigured, checkChannelUrl, encrypt, newSecret, urlHint } from '../lib/alerts/send.js';
import { preview, sendTest, sendTrial } from '../lib/alerts/run.js';
import { SIGNALS, changeRule, publicRule, rulesFrom, toRow } from '../lib/alerts/rules.js';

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
    const snapshot = await accountSnapshot(req.user);
    // The admin area's secret path goes only to an admin's own session; no
    // page, link or robots rule carries it for anyone else.
    if (req.user.admin && config.adminPath) snapshot.adminUrl = `/${config.adminPath}`;
    res.set('Cache-Control', 'no-store').json(snapshot);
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

/* ---------- triage decisions ---------- */

/** Decision writes that fail because the migration is not applied say so. */
function decisionError(res, error) {
  const missing = error?.code === '42P01' || error?.code === 'PGRST205' || error?.code === 'PGRST202' || /dep_decision/.test(error?.message ?? '');
  const invalid = error?.code === '23514';
  res.status(missing ? 503 : invalid ? 400 : 502).json({
    error: missing
      ? 'Triage decisions are not available on this host yet.'
      : invalid
        ? 'That decision is missing something it needs (a justification, a note or an end date).'
        : `Your decisions could not be saved or read: ${error.message}`,
    code: missing ? 'decisions_unavailable' : invalid ? 'decision_invalid' : 'decisions_error',
  });
}

/** Every decision on your findings. */
router.get('/api/decisions', requireUser, async (req, res) => {
  try {
    const now = new Date();
    res.set('Cache-Control', 'no-store').json({ decisions: (await listDecisions(req.user.userId)).map((r) => fromRow(r, now)) });
  } catch (error) {
    decisionError(res, error);
  }
});

/**
 * Record a decision: { project?, advisory, ecosystem, package, status,
 * justification?, note?, expiresAt? }. No project, or "*", means every
 * project. Sending the same finding again replaces its decision.
 */
router.post('/api/decisions', requireUser, async (req, res) => {
  const checked = validateDecision(req.body);
  if (!checked.ok) return res.status(400).json({ error: checked.error, code: checked.code });
  try {
    const row = await setDecision(req.user.userId, checked.value, req.user.userId);
    forgetMyFeed(req.user.userId);
    res.set('Cache-Control', 'no-store').status(201).json({ decision: fromRow(row) });
  } catch (error) {
    decisionError(res, error);
  }
});

/** Clear a decision: the finding is open again. */
router.delete('/api/decisions/:id', requireUser, async (req, res) => {
  if (!UUID.test(req.params.id)) return res.status(404).json({ error: 'No decision with that id.' });
  try {
    const cleared = await clearDecision(req.user.userId, req.params.id, req.user.userId);
    if (!cleared) return res.status(404).json({ error: 'No decision with that id.' });
    forgetMyFeed(req.user.userId);
    res.set('Cache-Control', 'no-store').json({ cleared: true });
  } catch (error) {
    decisionError(res, error);
  }
});

/** Who decided what about one advisory, and when: ?advisory=CVE-... */
router.get('/api/decisions/history', requireUser, async (req, res) => {
  const advisory = typeof req.query.advisory === 'string' ? req.query.advisory.trim() : '';
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{2,80}$/.test(advisory)) return res.status(400).json({ error: 'Pass ?advisory= with an advisory id.' });
  try {
    res.set('Cache-Control', 'no-store').json({ advisory: advisory.toUpperCase(), events: await decisionHistory(req.user.userId, advisory) });
  } catch (error) {
    decisionError(res, error);
  }
});

/** Your decisions as an OpenVEX 0.2.0 document, for scanners that read VEX. */
router.get('/api/decisions/export', requireUser, async (req, res) => {
  try {
    const now = new Date();
    const decisions = (await listDecisions(req.user.userId)).map((r) => fromRow(r, now));
    const origin = config.siteUrl || `${req.protocol}://${req.get('host')}`;
    const doc = toOpenVex(decisions, { now, id: `${origin}/vex/${req.user.userId}/${now.getTime()}`, author: `${origin} account` });
    res
      .set('Cache-Control', 'no-store')
      .set('Content-Disposition', 'attachment; filename="cvefeed.openvex.json"')
      .type('application/json')
      .send(JSON.stringify(doc, null, 2));
  } catch (error) {
    decisionError(res, error);
  }
});

/* ---------- alerts (Enterprise) ---------- */

const MAX_CHANNELS = 10;
const CHANNEL_KINDS = ['webhook', 'slack', 'teams'];

function alertError(res, error) {
  const missing = error?.code === '42P01' || error?.code === 'PGRST205' || /alert_|account_plans/.test(error?.message ?? '');
  res.status(missing ? 503 : 502).json({
    error: missing ? 'Alerts are not available on this host yet.' : `Your alert settings could not be saved or read: ${error.message}`,
    code: missing ? 'alerts_unavailable' : 'alerts_error',
  });
}

/** Alerts are an Enterprise feature; this says why not, for every write. */
async function requireEnterprise(req, res, next) {
  try {
    if ((await getPlan(req.user.userId)) !== 'enterprise') {
      return res.status(402).json({ error: 'Alerts and the hourly dependency refresh are part of Enterprise.', code: 'enterprise_required', upgrade: '/pricing' });
    }
    if (!alertsConfigured()) return res.status(503).json({ error: 'Alerts are not configured on this host.', code: 'alerts_unconfigured' });
    return next();
  } catch (error) {
    return alertError(res, error);
  }
}

/** Everything the Alerts page shows: plan, rules, channels, and how sending has gone. */
router.get('/api/alerts', requireUser, async (req, res) => {
  try {
    const owner = req.user.userId;
    const weekAgo = new Date(Date.now() - 7 * 86_400_000).toISOString();
    const [plan, channels, deliveries, week, rows, pausedAt] = await Promise.all([
      getPlan(owner),
      listChannels(owner),
      listDeliveries(owner, { limit: 100 }),
      deliveryTotals(owner, weekAgo),
      listRules(owner),
      alertsPausedAt(owner),
    ]);
    const rules = Object.fromEntries(Object.entries(rulesFrom(rows)).map(([signal, rule]) => [signal, publicRule(rule)]));
    res.set('Cache-Control', 'no-store').json({ plan, configured: alertsConfigured(), maxChannels: MAX_CHANNELS, pausedAt, rules, channels, deliveries, week });
  } catch (error) {
    alertError(res, error);
  }
});

/** Pause or resume everything: { paused }. Pausing is allowed on any plan. */
router.put('/api/alerts/paused', requireUser, async (req, res) => {
  const paused = req.body?.paused;
  if (typeof paused !== 'boolean') return res.status(400).json({ error: 'Send { "paused": true } or false.' });
  try {
    res.set('Cache-Control', 'no-store').json({ pausedAt: await setAlertsPaused(req.user.userId, paused) });
  } catch (error) {
    alertError(res, error);
  }
});

/** Change one rule; only the settings given change. See lib/alerts/rules.js. */
router.patch('/api/alerts/rules/:signal', requireUser, requireEnterprise, async (req, res) => {
  const { signal } = req.params;
  if (!SIGNALS.includes(signal)) return res.status(404).json({ error: 'There is no alert rule with that name.' });
  try {
    const owner = req.user.userId;
    const changed = changeRule(signal, rulesFrom(await listRules(owner))[signal], req.body);
    if (!changed.ok) return res.status(400).json({ error: changed.error, code: 'rule_invalid' });
    await saveRule(owner, toRow(signal, changed.rule));
    res.set('Cache-Control', 'no-store').json({ rule: publicRule(changed.rule) });
  } catch (error) {
    alertError(res, error);
  }
});

/** What a channel of each kind would receive for ?signal=, on a sample finding. */
router.get('/api/alerts/preview', requireUser, (req, res) => {
  const signal = SIGNALS.includes(req.query.signal) ? req.query.signal : 'kev_added';
  res.set('Cache-Control', 'no-store').json(preview(req.user.userId, { signal, mention: req.query.mention === '1' }));
});

/** null for every signal, a clean list, or undefined when it is neither. */
function readSignals(value) {
  if (value === null) return null;
  if (!Array.isArray(value) || !value.every((s) => SIGNALS.includes(s))) return undefined;
  const picked = SIGNALS.filter((s) => value.includes(s));
  return picked.length === SIGNALS.length ? null : picked;
}

/**
 * Add a channel: { kind: webhook|slack|teams, name, url, signals? }, signals
 * being the rules sent to it, all of them when left out. A webhook gets a
 * signing secret, returned once, here.
 */
router.post('/api/alerts/channels', requireUser, requireEnterprise, async (req, res) => {
  const b = req.body ?? {};
  const kind = CHANNEL_KINDS.includes(b.kind) ? b.kind : null;
  const name = typeof b.name === 'string' ? b.name.trim().slice(0, 80) : '';
  if (!kind) return res.status(400).json({ error: 'kind must be webhook, slack or teams.', code: 'channel_invalid' });
  if (!name) return res.status(400).json({ error: 'Give the channel a name.', code: 'channel_invalid' });
  const url = typeof b.url === 'string' ? b.url.trim() : '';
  const allowed = checkChannelUrl(kind, url);
  if (!allowed.ok) return res.status(400).json({ error: allowed.error, code: 'channel_url_invalid' });
  const signals = readSignals(b.signals ?? null);
  if (signals === undefined) return res.status(400).json({ error: 'signals must be a list of alert rules.', code: 'channel_invalid' });
  try {
    if ((await listChannels(req.user.userId)).length >= MAX_CHANNELS) {
      return res.status(409).json({ error: `At most ${MAX_CHANNELS} channels per account.`, code: 'channel_limit' });
    }
    const secret = kind === 'webhook' ? newSecret() : null;
    const row = await createChannel(req.user.userId, {
      kind,
      name,
      url_enc: encrypt(url),
      url_hint: urlHint(url),
      secret_enc: secret ? encrypt(secret) : null,
      signals,
    });
    const { url_enc: _u, secret_enc: _s, owner: _o, min_severity: _m, only_exploited: _e, ...shown } = row ?? {};
    res.set('Cache-Control', 'no-store').status(201).json({ channel: shown, ...(secret ? { secret } : {}) });
  } catch (error) {
    alertError(res, error);
  }
});

/** Change a channel: { enabled?, name?, url?, signals? }. */
router.patch('/api/alerts/channels/:id', requireUser, async (req, res) => {
  if (!UUID.test(req.params.id)) return res.status(404).json({ error: 'No channel with that id.' });
  const b = req.body ?? {};
  const owner = req.user.userId;
  const signals = 'signals' in b ? readSignals(b.signals) : undefined;
  if ('signals' in b && signals === undefined) return res.status(400).json({ error: 'signals must be a list of alert rules.', code: 'channel_invalid' });
  const patch = {
    ...(typeof b.enabled === 'boolean' ? { enabled: b.enabled, ...(b.enabled ? { failures: 0 } : {}) } : {}),
    ...(typeof b.name === 'string' && b.name.trim() ? { name: b.name.trim().slice(0, 80) } : {}),
    ...(signals !== undefined ? { signals } : {}),
  };
  const url = typeof b.url === 'string' ? b.url.trim() : '';
  if (!Object.keys(patch).length && !url) return res.status(400).json({ error: 'Nothing to change.' });
  try {
    // Anything that could make a channel receive more is an Enterprise action
    // like adding one. Turning it off or renaming it is not.
    if ((patch.enabled === true || signals !== undefined || url) && (await getPlan(owner)) !== 'enterprise') {
      return res.status(402).json({ error: 'Alerts are part of Enterprise.', code: 'enterprise_required', upgrade: '/pricing' });
    }
    if (url) {
      if (!alertsConfigured()) return res.status(503).json({ error: 'Alerts are not configured on this host.', code: 'alerts_unconfigured' });
      const channel = (await listChannels(owner)).find((c) => c.id === req.params.id);
      if (!channel) return res.status(404).json({ error: 'No channel with that id.' });
      const allowed = checkChannelUrl(channel.kind, url);
      if (!allowed.ok) return res.status(400).json({ error: allowed.error, code: 'channel_url_invalid' });
      Object.assign(patch, { url_enc: encrypt(url), url_hint: urlHint(url), failures: 0, last_error: null });
    }
    const row = await updateChannel(owner, req.params.id, patch);
    if (!row) return res.status(404).json({ error: 'No channel with that id.' });
    res.set('Cache-Control', 'no-store').json({ channel: row });
  } catch (error) {
    alertError(res, error);
  }
});

/** Remove a channel. Allowed on any plan, so a lapsed account can clean up. */
router.delete('/api/alerts/channels/:id', requireUser, async (req, res) => {
  if (!UUID.test(req.params.id)) return res.status(404).json({ error: 'No channel with that id.' });
  try {
    if (!(await deleteChannel(req.user.userId, req.params.id))) return res.status(404).json({ error: 'No channel with that id.' });
    res.set('Cache-Control', 'no-store').json({ deleted: true });
  } catch (error) {
    alertError(res, error);
  }
});

// A test makes this server post somewhere on request, so it is counted apart.
const testLimiter = createLimiter({ windowMs: 60_000, max: 10, keyFor: accountKey });

/**
 * Try a Slack or Teams URL before saving it: { kind, url }. Only those two:
 * their hosts are fixed, and a webhook has no signing secret until it is saved.
 */
router.post('/api/alerts/test', requireUser, requireEnterprise, testLimiter, async (req, res) => {
  const kind = ['slack', 'teams'].includes(req.body?.kind) ? req.body.kind : null;
  if (!kind) return res.status(400).json({ error: 'Save a webhook before testing it.', code: 'channel_invalid' });
  const url = typeof req.body.url === 'string' ? req.body.url.trim() : '';
  const allowed = checkChannelUrl(kind, url);
  if (!allowed.ok) return res.status(400).json({ error: allowed.error, code: 'channel_url_invalid' });
  try {
    res.set('Cache-Control', 'no-store').json(await sendTrial(req.user.userId, { kind, url }));
  } catch (error) {
    alertError(res, error);
  }
});

/** Send one sample finding to a channel, now: { signal? }. */
router.post('/api/alerts/channels/:id/test', requireUser, requireEnterprise, testLimiter, async (req, res) => {
  if (!UUID.test(req.params.id)) return res.status(404).json({ error: 'No channel with that id.' });
  const signal = SIGNALS.includes(req.body?.signal) ? req.body.signal : undefined;
  try {
    const result = await sendTest(req.user.userId, req.params.id, { signal });
    if (!result) return res.status(404).json({ error: 'No channel with that id.' });
    res.set('Cache-Control', 'no-store').json(result);
  } catch (error) {
    alertError(res, error);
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

/* ---------- the GitHub App ---------- */

const INSTALL_ID = /^\d{1,20}$/;

/** Where on GitHub an install's repository choice is changed. */
const manageUrl = (i) =>
  i.account_type === 'Organization'
    ? `${config.githubWebUrl}/organizations/${encodeURIComponent(i.account_login)}/settings/installations/${i.installation_id}`
    : `${config.githubWebUrl}/settings/installations/${i.installation_id}`;

/** Your linked installs and their repositories: what the app scans, and what it found last. */
router.get('/api/github', requireUser, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!githubAppConfigured()) return res.json({ configured: false });
  try {
    const owner = req.user.userId;
    const installs = await installationsFor(owner);
    const [repos, limit, scans] = await Promise.all([
      reposOfInstallations(installs.map((i) => i.installation_id)),
      repoLimit(owner),
      appScans(owner).catch(() => []),
    ]);
    // Queued and running scans, with the stage each has reached. A queue that
    // cannot be read leaves the rows as they are rather than failing the page.
    const jobs = await jobStates(repos.filter((r) => r.enabled).map((r) => r.repo_id)).catch(() => new Map());
    // Each repository's projects: the newest scan of every lockfile still in history.
    const projectsOf = (fullName) => {
      const prefix = `${fullName}/`.toLowerCase();
      const seen = new Map();
      for (const s of scans) {
        const label = String(s.label ?? '');
        if (!label.toLowerCase().startsWith(prefix) || seen.has(label)) continue;
        seen.set(label, { scanId: s.id, path: label.slice(prefix.length), at: s.created_at, vulnerable: s.vulnerable, advisories: s.advisories, withExploit: s.with_exploit });
      }
      return [...seen.values()];
    };
    res.json({
      configured: true,
      limit: Number.isFinite(limit) ? limit : null,
      enabled: repos.filter((r) => r.enabled).length,
      installations: installs.map((i) => ({
        id: Number(i.installation_id),
        account: i.account_login,
        type: i.account_type,
        selection: i.repo_selection,
        suspended: Boolean(i.suspended_at),
        manageUrl: manageUrl(i),
        repos: repos
          .filter((r) => Number(r.installation_id) === Number(i.installation_id))
          .map((r) => ({
            id: Number(r.repo_id),
            name: r.full_name,
            private: r.private,
            enabled: r.enabled,
            lockfiles: r.lockfile_paths ?? [],
            lastScanAt: r.last_scan_at,
            lastError: r.last_error,
            defaultBranch: r.default_branch ?? null,
            projects: projectsOf(r.full_name),
            ...(jobs.has(Number(r.repo_id)) ? { job: jobs.get(Number(r.repo_id)) } : {}),
          })),
      })),
    });
  } catch (error) {
    const missing = error?.code === '42P01' || error?.code === 'PGRST205';
    res.status(missing ? 503 : 502).json({ error: missing ? 'The GitHub App is not set up on this host yet.' : `Your GitHub installs could not be read: ${error.message}` });
  }
});

const REPO_ID = /^\d{1,20}$/;

/** Switch scanning on or off for one of your repositories. On is held to the plan's limit. */
router.post('/api/github/repos/:id', requireUser, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!githubAppConfigured()) return res.status(404).json({ error: 'The GitHub App is not configured on this host.' });
  if (!REPO_ID.test(req.params.id)) return res.status(400).json({ error: 'Unknown repository.' });
  if (typeof req.body?.enabled !== 'boolean') return res.status(400).json({ error: 'enabled must be true or false.' });
  try {
    const done = await setRepoScanning(req.user.userId, Number(req.params.id), req.body.enabled);
    if (!done.ok) return res.status(done.status).json({ error: done.error, code: done.code });
    if (done.queued) kickGithubWorker();
    res.json({ ok: true, queued: Boolean(done.queued) });
  } catch (error) {
    res.status(502).json({ error: `The repository could not be changed: ${error.message}` });
  }
});

/** The import screen: start scanning several repositories at once. */
router.post('/api/github/import', requireUser, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!githubAppConfigured()) return res.status(404).json({ error: 'The GitHub App is not configured on this host.' });
  const ids = req.body?.repoIds;
  if (!Array.isArray(ids) || !ids.every((id) => REPO_ID.test(String(id)))) return res.status(400).json({ error: 'repoIds must be a list of repository ids.' });
  try {
    const done = await importRepos(req.user.userId, ids.map(Number));
    if (!done.ok) return res.status(done.status).json({ error: done.error, code: done.code });
    if (done.queued.length) kickGithubWorker();
    res.status(202).json({ ok: true, queued: done.queued });
  } catch (error) {
    res.status(502).json({ error: `The repositories could not be imported: ${error.message}` });
  }
});

/** Scan one of your repositories again now. */
router.post('/api/github/repos/:id/scan', requireUser, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!githubAppConfigured()) return res.status(404).json({ error: 'The GitHub App is not configured on this host.' });
  if (!REPO_ID.test(req.params.id)) return res.status(400).json({ error: 'Unknown repository.' });
  try {
    const done = await rescanRepo(req.user.userId, Number(req.params.id));
    if (!done.ok) return res.status(done.status).json({ error: done.error, code: done.code });
    kickGithubWorker();
    res.status(202).json({ ok: true, queued: true });
  } catch (error) {
    res.status(502).json({ error: `The scan could not be started: ${error.message}` });
  }
});

/**
 * Start linking: a one-time state for this account and a nonce cookie for
 * this browser, then GitHub. With an installation id, the app is already
 * installed and the user only authorises.
 */
router.post('/api/github/connect', requireUser, async (req, res) => {
  if (!githubAppConfigured()) return res.status(404).json({ error: 'The GitHub App is not configured on this host.' });
  const given = req.body?.installationId;
  const installationId = given == null || given === '' ? null : String(given);
  if (installationId && !INSTALL_ID.test(installationId)) return res.status(400).json({ error: 'installationId must be a number.' });
  try {
    const { url, nonce } = await startLink({ owner: req.user.userId, installationId });
    const secure = config.siteUrl.startsWith('https://') || req.secure;
    res.set('Cache-Control', 'no-store').set('Set-Cookie', linkCookie(nonce, { secure })).json({ url });
  } catch (error) {
    res.status(502).json({ error: `Could not start linking: ${error.message}` });
  }
});

/**
 * What keeps watching this account's projects without anyone opening them:
 * the hourly advisory match (Enterprise, with the inventory kept), rescans on
 * push for GitHub repositories, and alert channels. Every field says what is
 * true now, so the pages never claim watching that is not happening.
 */
router.get('/api/watch', requireUser, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  const owner = req.user.userId;
  try {
    const [plan, settings, channels, last, installs] = await Promise.all([
      getPlan(owner),
      getDepSettings(owner).catch(() => ({ keepInventory: false })),
      listChannels(owner).catch(() => []),
      getMeta(`refresh-deps:${owner}`).catch(() => null),
      githubAppConfigured() ? installationsFor(owner).catch(() => []) : [],
    ]);
    const repos = installs.length ? await reposOfInstallations(installs.map((i) => i.installation_id)).catch(() => []) : [];
    const enterprise = plan === 'enterprise';
    // The hourly match covers only projects with a kept package list.
    const listed = enterprise && settings.keepInventory ? await scansWithPackages(owner, { limit: 100 }).catch(() => []) : [];
    const lastAt = last?.at ?? null;
    // Cron runs it hourly; a last run more than two hours old means it is not running.
    const fresh = lastAt && Date.now() - Date.parse(lastAt) < 2 * 3600_000;
    res.json({
      plan: enterprise ? 'enterprise' : 'free',
      hourly: {
        on: enterprise && Boolean(settings.keepInventory),
        enterprise,
        inventory: Boolean(settings.keepInventory),
        projects: [...new Set(listed.map((r) => r.label || r.manifest_format || 'Pasted manifest'))],
        lastAt,
        nextAt: fresh ? new Date(Date.parse(lastAt) + 3600_000).toISOString() : null,
        ...(last?.skipped ? { skipped: last.skipped } : {}),
      },
      push: {
        configured: githubAppConfigured(),
        repos: repos.filter((r) => r.enabled).map((r) => r.full_name),
        suspended: installs.some((i) => i.suspended_at),
      },
      alerts: { channels: channels.filter((c) => c.enabled).length },
    });
  } catch (error) {
    res.status(502).json({ error: `Monitoring could not be read: ${error.message}` });
  }
});

export default router;
