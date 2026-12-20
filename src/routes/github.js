/**
 * The GitHub App's two public doors:
 *
 *   POST /github/webhook   deliveries from GitHub, signed with the webhook
 *                          secret. Read as raw bytes so the signature is
 *                          checked on exactly what was sent.
 *   GET  /github/callback  where GitHub sends the browser after an install or
 *                          an authorisation. Links the install (see
 *                          lib/github/link.js) and lands on /scans/github.
 *
 * Both are off, as 404, until the app is configured.
 */
import { Router, raw } from 'express';
import config from '../config.js';
import { createLimiter } from '../lib/ratelimit.js';
import { supabaseConfigured } from '../lib/supabaseAdmin.js';
import { githubAppConfigured } from '../lib/github/appAuth.js';
import { planEvent, verifySignature } from '../lib/github/webhook.js';
import { applyPlan } from '../lib/github/sync.js';
import { deliverySeen, markDelivery } from '../lib/github/store.js';
import { LINK_COOKIE, finishLink, linkCookie, readCookie } from '../lib/github/link.js';
import { kick } from '../lib/github/worker.js';

const router = Router();

// GitHub caps a delivery at 25 MB; ours are installs listing repositories,
// far below this.
const webhookBody = raw({ type: () => true, limit: '5mb' });

router.post('/webhook', webhookBody, async (req, res) => {
  if (!githubAppConfigured()) return res.status(404).json({ error: 'Not found' });
  const body = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  if (!verifySignature(body, req.get('x-hub-signature-256'), config.githubWebhookSecret)) {
    return res.status(401).json({ error: 'Bad signature.' });
  }

  const event = String(req.get('x-github-event') ?? '');
  const delivery = String(req.get('x-github-delivery') ?? '').slice(0, 100);
  if (event === 'ping') return res.json({ ok: true });

  let payload;
  try {
    payload = JSON.parse(body.toString('utf8'));
  } catch {
    return res.status(400).json({ error: 'Body is not JSON.' });
  }

  try {
    if (await deliverySeen(delivery)) return res.json({ ok: true, duplicate: true });
    const steps = planEvent(event, payload);
    if (!steps.length) {
      await markDelivery(delivery);
      return res.status(202).json({ ok: true, ignored: true });
    }
    if (!supabaseConfigured()) return res.status(503).json({ error: 'Accounts are not configured on this host.' });
    const { queued } = await applyPlan(steps);
    // Marked only once handled, so a redelivery of a failed one runs again.
    await markDelivery(delivery);
    if (queued) kick();
    return res.status(202).json({ ok: true, steps: steps.length, queued });
  } catch (error) {
    // Ids only in the log: a payload names private repositories.
    console.error(`[cvefeed] github webhook ${event} ${delivery} failed: ${error.message}`);
    return res.status(500).json({ error: 'Could not handle the delivery.' });
  }
});

// A person comes through here once per install; this only stops a loop.
const callbackLimiter = createLimiter({ windowMs: 600_000, max: 30, name: 'github-callback' });

const ID = /^\d{1,20}$/;
const landing = (params) => `/scans/github?${new URLSearchParams(params).toString()}`;

router.get('/callback', callbackLimiter, async (req, res) => {
  if (!githubAppConfigured() || !supabaseConfigured()) return res.status(404).type('text').send('Not found');
  res.set('Cache-Control', 'no-store');
  const q = req.query;
  const one = (v) => (typeof v === 'string' ? v : '');
  const installationId = ID.test(one(q.installation_id)) ? one(q.installation_id) : '';
  const secure = config.siteUrl.startsWith('https://') || req.secure;

  let outcome;
  try {
    outcome = await finishLink({
      code: one(q.code).slice(0, 100),
      state: one(q.state).slice(0, 100),
      installationId,
      setupAction: one(q.setup_action),
      cookieNonce: readCookie(req.get('cookie'), LINK_COOKIE),
    });
  } catch (error) {
    console.error(`[cvefeed] github link failed: ${error.message}`);
    outcome = { status: 'error' };
  }
  // The nonce is spent whatever happened.
  if (outcome.status !== 'finish') res.set('Set-Cookie', linkCookie(null, { secure }));
  if (outcome.status === 'linked') kick();

  const params = { github: outcome.status };
  if (outcome.installationId) params.installation = String(outcome.installationId);
  for (const k of ['repos', 'enabled', 'queued']) if (Number.isFinite(outcome[k])) params[k] = String(outcome[k]);
  if (Number.isFinite(outcome.limit)) params.limit = String(outcome.limit);
  if (outcome.choose) params.choose = '1';
  res.redirect(303, landing(params));
});

export default router;
