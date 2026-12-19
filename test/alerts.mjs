/**
 * Alerts: which signals fire, seeding, batching per channel, retries, the
 * URL rules that keep a channel from reaching inside the network, signing,
 * and the Enterprise gate. No network, no database.
 *
 *   node test/alerts.mjs
 */
process.env.MONGODB_URI = '';
process.env.SUPABASE_URL = '';
process.env.SUPABASE_SECRET_KEY = '';
process.env.ALERT_SECRET_KEY = 'a'.repeat(64);
process.env.SITE_URL = 'https://cvefeed.test';
process.env.DISK_CACHE_DIR = (await import('node:fs')).mkdtempSync(
  (await import('node:path')).join((await import('node:os')).tmpdir(), 'cvefeed-alerts-'),
);

import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';

const { diffSignals, forChannel, signalsFor } = await import('../src/lib/alerts/signals.js');
const { slackPayload, teamsPayload, webhookPayload, MAX_ITEMS } = await import('../src/lib/alerts/format.js');
const send = await import('../src/lib/alerts/send.js');
const { runForOwner } = await import('../src/lib/alerts/run.js');
const { seenKey } = await import('../src/lib/supabaseAdmin.js');

let pass = 0;
let fail = 0;
const check = async (name, fn) => {
  try {
    await fn();
    pass++;
    console.log(`PASS  ${name}`);
  } catch (error) {
    fail++;
    console.log(`FAIL  ${name}  ${error.message}`);
  }
};

const now = new Date('2026-12-19T12:00:00Z');
const affect = (over = {}) => ({ project: 'api', ecosystem: 'npm', package: 'lodash', version: '4.17.15', rel: 'direct', fixedBy: '4.17.21', ...over });
const item = (over = {}) => ({
  id: 'CVE-2020-8203',
  cveId: 'CVE-2020-8203',
  title: 'Prototype pollution in lodash',
  severity: 'high',
  score: 7.4,
  epss: 2,
  exploited: false,
  affects: [affect()],
  ...over,
});
const seenOf = (rows) => new Set(rows.map(seenKey));
const known = seenOf([{ project: 'api', advisory: 'OLD', ecosystem: 'npm', package: 'x', signal: 'new_match' }]);

/* ---------- signals ---------- */

await check('a plain new match raises new_match only', () => {
  assert.deepEqual(signalsFor(item(), affect(), now), ['new_match']);
});
await check('KEV, exploit, EPSS and SSVC each raise their signal', () => {
  const s = signalsFor(item({ exploited: true, exploitation: { maturity: 'weaponized', weaponized: true }, epssPercentile: 97, ssvc: { exploitation: 'active' } }), affect(), now);
  assert.deepEqual(s.sort(), ['epss_jump', 'exploit_published', 'kev_added', 'new_match', 'ssvc_active']);
});
await check('a finding decided "not affected" raises nothing, even on KEV', () => {
  const a = affect({ decision: { status: 'not_affected', justification: 'component_not_present' } });
  assert.deepEqual(signalsFor(item({ exploited: true }), a, now), []);
});
await check('KEV on an accepted risk does alert', () => {
  const a = affect({ decision: { status: 'risk_accepted', expiresAt: '2027-06-01T00:00:00Z' } });
  assert.deepEqual(signalsFor(item({ exploited: true }), a, now), ['kev_added']);
});
await check('an accepted risk ending within 7 days alerts', () => {
  const a = affect({ decision: { status: 'risk_accepted', expiresAt: '2026-12-22T00:00:00Z' } });
  assert.deepEqual(signalsFor(item(), a, now), ['decision_expiring']);
});
await check('an expired accepted risk is open again', () => {
  const a = affect({ decision: { status: 'risk_accepted', expiresAt: '2026-12-01T00:00:00Z', expired: true } });
  assert.deepEqual(signalsFor(item(), a, now), ['new_match']);
});

/* ---------- seeding and diffing ---------- */

await check('first sight of a project seeds silently', () => {
  const { events, seed, mark } = diffSignals([item()], new Set(), now);
  assert.equal(events.length, 0);
  assert.equal(seed.length, 1);
  assert.equal(mark.length, 1);
});
await check('a new finding in a known project is an event, once', () => {
  const first = diffSignals([item()], known, now);
  assert.equal(first.events.length, 1);
  assert.deepEqual(first.events[0].signals, ['new_match']);
  const again = diffSignals([item()], new Set([...known, ...first.mark.map(seenKey)]), now);
  assert.equal(again.events.length, 0);
});
await check('a finding that later reaches KEV fires kev_added alone', () => {
  const told = new Set([...known, seenKey({ project: 'api', advisory: 'CVE-2020-8203', ecosystem: 'npm', package: 'lodash', signal: 'new_match' })]);
  const { events } = diffSignals([item({ exploited: true })], told, now);
  assert.deepEqual(events[0].signals, ['kev_added']);
});

/* ---------- per-channel filters ---------- */

await check('a channel gets what clears its floor, and anything exploited', () => {
  const low = { severity: 'low', signals: ['new_match'] };
  const kev = { severity: 'low', signals: ['kev_added'], kev: true };
  const high = { severity: 'high', signals: ['new_match'] };
  assert.deepEqual(forChannel([low, kev, high], { min_severity: 'high' }), [kev, high]);
  assert.deepEqual(forChannel([low, kev, high], { min_severity: 'none', only_exploited: true }), [kev]);
});

/* ---------- formats ---------- */

const ev = (n, over = {}) => ({ project: 'api', advisory: `CVE-2024-${1000 + n}`, ecosystem: 'npm', package: 'p', version: '1.0.0', signals: ['new_match'], title: 't', severity: 'high', kev: false, maturity: 'none', ...over });

await check('Slack: escapes titles, caps the list, links to the feed', () => {
  const evil = ev(0, { title: '<!channel> <https://evil.example|click> & more', signals: ['kev_added'], kev: true });
  const p = slackPayload([evil, ...Array.from({ length: 25 }, (_, i) => ev(i + 1))], { origin: 'https://cvefeed.test' });
  const text = JSON.stringify(p);
  assert.ok(!text.includes('<!channel>'), 'no channel mention');
  assert.ok(!text.includes('<https://evil.example'), 'no injected link');
  assert.equal(p.blocks.filter((b) => b.type === 'section').length, MAX_ITEMS);
  assert.match(p.blocks.at(-1).elements[0].text, /\+6 more/);
  assert.match(p.blocks[1].text.text, /^\*<https:\/\/cvefeed\.test\/cve\/CVE-2024-1000\|/, 'the KEV finding is first');
});
await check('Teams: an Adaptive Card message', () => {
  const p = teamsPayload([ev(1, { title: '[x](https://evil.example)' })], { origin: 'https://cvefeed.test' });
  assert.equal(p.attachments[0].contentType, 'application/vnd.microsoft.card.adaptive');
  assert.equal(p.attachments[0].content.type, 'AdaptiveCard');
  assert.ok(!JSON.stringify(p).includes('[x](https://evil.example)'), 'markdown link escaped');
});
await check('Webhook: findings carry the advisory link and signals', () => {
  const p = webhookPayload([ev(1)], { origin: 'https://cvefeed.test', account: 'u1', now });
  assert.equal(p.type, 'cvefeed.alert');
  assert.equal(p.findings[0].url, 'https://cvefeed.test/cve/CVE-2024-1001');
});

/* ---------- where a channel may point ---------- */

await check('Slack and Teams URLs must be on their own hosts', () => {
  assert.equal(send.checkChannelUrl('slack', 'https://hooks.slack.com/services/T0/B0/x').ok, true);
  assert.equal(send.checkChannelUrl('slack', 'https://evil.example/services/x').ok, false);
  assert.equal(send.checkChannelUrl('slack', 'http://hooks.slack.com/services/x').ok, false);
  assert.equal(send.checkChannelUrl('teams', 'https://prod-12.westus.logic.azure.com:443/workflows/abc').ok, true);
  assert.equal(send.checkChannelUrl('teams', 'https://hooks.slack.com/services/x').ok, false);
});
await check('webhooks: no IPs, no internal names, no odd ports, no credentials', () => {
  for (const url of [
    'https://169.254.169.254/latest/meta-data',
    'https://10.0.0.5/hook',
    'https://[::1]/hook',
    'https://localhost/hook',
    'https://db.internal/hook',
    'https://example.com:8443/hook',
    'https://user:pw@example.com/hook',
    'http://example.com/hook',
  ]) {
    assert.equal(send.checkChannelUrl('webhook', url).ok, false, url);
  }
  assert.equal(send.checkChannelUrl('webhook', 'https://example.com/hook').ok, true);
});
await check('private and reserved addresses are refused', () => {
  for (const ip of ['10.1.2.3', '127.0.0.1', '169.254.169.254', '172.20.0.1', '192.168.1.1', '100.64.0.1', '0.0.0.0', '::1', 'fd00::1', 'fe80::1', '::ffff:10.0.0.1']) {
    assert.equal(send.isPrivateAddress(ip), true, ip);
  }
  for (const ip of ['93.184.216.34', '2606:4700::1111']) assert.equal(send.isPrivateAddress(ip), false, ip);
});
await check('a webhook host resolving anywhere private is refused at send time', async () => {
  const channel = { kind: 'webhook', url_enc: send.encrypt('https://rebind.example/hook'), secret_enc: send.encrypt('whsec_x') };
  let sent = false;
  const r = await send.deliver(channel, { a: 1 }, {
    resolve: async () => [{ address: '93.184.216.34', family: 4 }, { address: '10.0.0.7', family: 4 }],
    send: async () => { sent = true; return { status: 200 }; },
  });
  assert.equal(r.ok, false);
  assert.equal(sent, false);
});

/* ---------- signing and sending ---------- */

await check('URLs and secrets round-trip through encryption, and are not stored plain', () => {
  const sealed = send.encrypt('https://hooks.slack.com/services/T0/B0/secret');
  assert.ok(!sealed.includes('secret'));
  assert.equal(send.decrypt(sealed), 'https://hooks.slack.com/services/T0/B0/secret');
});
await check('webhooks are signed: HMAC-SHA256 of "<t>.<body>"', async () => {
  const channel = { kind: 'webhook', url_enc: send.encrypt('https://example.com/hook'), secret_enc: send.encrypt('whsec_test') };
  let seen;
  const r = await send.deliver(channel, { hello: 'world' }, {
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    send: async (url, body, headers, pin) => { seen = { url, body, headers, pin }; return { status: 204 }; },
  });
  assert.equal(r.ok, true);
  assert.equal(seen.pin.address, '93.184.216.34', 'the connection is pinned to the checked address');
  const [, t, v1] = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(seen.headers['X-CVEfeed-Signature']);
  assert.equal(v1, createHmac('sha256', 'whsec_test').update(`${t}.${seen.body}`).digest('hex'));
});
await check('5xx is retried, 4xx is not', async () => {
  const channel = { kind: 'slack', url_enc: send.encrypt('https://hooks.slack.com/services/T0/B0/x') };
  let calls = 0;
  const flaky = await send.deliver(channel, {}, { backoffMs: 1, send: async () => (++calls < 3 ? { status: 503 } : { status: 200 }) });
  assert.equal(flaky.ok, true);
  assert.equal(flaky.attempts, 3);
  calls = 0;
  const gone = await send.deliver(channel, {}, { backoffMs: 1, send: async () => { calls++; return { status: 404 }; } });
  assert.equal(gone.ok, false);
  assert.equal(calls, 1);
});

/* ---------- one run for one account ---------- */

const harness = ({ items, seen = new Set(), channels, result = { ok: true, status: 200, attempts: 1 } }) => {
  const sent = [];
  const marked = [];
  return {
    sent,
    marked,
    deps: {
      now,
      matched: async () => ({ items, osv: { ok: true } }),
      channels: async () => channels,
      seen: async () => seen,
      mark: async (_o, rows) => marked.push(...rows),
      send: async (channel, payload) => { sent.push({ channel, payload }); return result; },
      record: async () => {},
    },
  };
};
const slack = { id: 's', kind: 'slack', min_severity: 'high', only_exploited: false };
const hook = { id: 'w', kind: 'webhook', min_severity: 'none', only_exploited: false };

await check('seed run: nothing is sent', async () => {
  const h = harness({ items: [item()], channels: [slack] });
  const r = await runForOwner('u1', h.deps);
  assert.equal(h.sent.length, 0);
  assert.equal(r.seeded, 1);
  assert.equal(h.marked.length, 1);
});
await check('one new finding: one batched message per channel', async () => {
  const h = harness({ items: [item(), item({ id: 'CVE-2021-23337', cveId: 'CVE-2021-23337' })], seen: known, channels: [slack, hook] });
  const r = await runForOwner('u1', h.deps);
  assert.equal(h.sent.length, 2);
  assert.equal(r.sent, 2);
  assert.equal(h.sent[1].payload.findings.length, 2, 'both findings in one webhook message');
});
await check('decided findings do not alert', async () => {
  const decided = item({ affects: [affect({ decision: { status: 'not_affected', justification: 'component_not_present' } })] });
  const h = harness({ items: [decided], seen: known, channels: [hook] });
  await runForOwner('u1', h.deps);
  assert.equal(h.sent.length, 0);
});
await check('when every channel fails, the findings stay unseen for the next run', async () => {
  const h = harness({ items: [item()], seen: known, channels: [hook], result: { ok: false, status: 500, attempts: 3 } });
  await runForOwner('u1', h.deps);
  assert.equal(h.sent.length, 1);
  assert.equal(h.marked.length, 0);
});
await check('an account with no inventory is skipped', async () => {
  const h = harness({ items: [], channels: [hook] });
  h.deps.matched = async () => null;
  assert.equal((await runForOwner('u1', h.deps)).skipped, 'no inventory');
});

/* ---------- Enterprise gate ---------- */

await check('the refresher only runs for Enterprise accounts', async () => {
  const src = (await import('node:fs')).readFileSync(new URL('../scripts/refresh-deps.js', import.meta.url), 'utf8');
  assert.match(src, /enterpriseOwners\(\)/);
  assert.ok(!/listUsers|all accounts/i.test(src.replace(/Free accounts are never touched/, '')));
});

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
