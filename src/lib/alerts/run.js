/**
 * One alert run for one account: match its packages, work out what is new,
 * put it through the account's rules, send each channel its share, and
 * remember what was told.
 *
 * Enterprise only; the caller checks. Each dependency is injectable so the
 * whole run can be tested without OSV.dev, Supabase or a network.
 */
import config from '../../config.js';
import { matchedForOwner } from '../myFeed.js';
import {
  alertsPausedAt, channelsForSending, listRules, markSeen, rebaseEpss, recordDelivery, seenKey, seenSignals,
} from '../supabaseAdmin.js';
import { rulesFrom } from './rules.js';
import { diffSignals, epssMoved, route } from './signals.js';
import { payloadFor, sampleEvent } from './format.js';
import { deliver, encrypt } from './send.js';

const origin = () => config.siteUrl || 'https://cvefeed.dev';

export async function runForOwner(owner, deps = {}) {
  const {
    matched = matchedForOwner,
    channels = channelsForSending,
    ruleRows = listRules,
    pausedAt = alertsPausedAt,
    seen = seenSignals,
    mark = markSeen,
    rebase = rebaseEpss,
    send = deliver,
    record = recordDelivery,
    now = new Date(),
  } = deps;

  const found = await matched(owner);
  if (!found) return { owner, skipped: 'no inventory' };
  if (found.osv && found.osv.ok === false) return { owner, skipped: `OSV.dev unavailable: ${found.osv.error}` };

  const [on, rows, paused, told] = await Promise.all([channels(owner), ruleRows(owner), pausedAt(owner), seen(owner)]);
  const enabled = paused ? [] : on;
  const rules = rulesFrom(rows);
  const { events, seed, epssOver } = diffSignals(found.items, told, now, { rules, projects: (found.projects ?? []).map((p) => p.name) });

  // Nobody to tell, or paused: the findings are not recorded, so they are
  // still news when a channel is added or alerts resume. Seeds are, so that
  // moment does not also bring everything that was there before.
  const remember = [...seed];
  let delivered = 0;
  if (enabled.length) {
    const { byChannel, rows: outcomes } = route(events, rules, enabled);
    const reached = new Set();
    for (const channel of enabled) {
      const { events: wanted, mention } = byChannel.get(channel.id);
      if (!wanted.length) continue;
      const payload = payloadFor(channel.kind, wanted, { origin: origin(), account: owner, now, mention });
      const result = await send(channel, payload);
      await record(owner, channel, { ...result, events: wanted.length });
      if (result.ok) {
        reached.add(channel.id);
        delivered += 1;
      }
    }
    // Told, or not worth telling. What every one of its channels failed to
    // take, or a rule is still holding, comes round again next run.
    for (const { row, to, held } of outcomes) {
      if (!held && (!to.length || to.some((id) => reached.has(id)))) remember.push(row);
    }
  }
  await mark(owner, remember);

  if (epssMoved(rules.epss_jump)) {
    const known = new Set([...told, ...remember.map(seenKey)]);
    await rebase(owner, epssOver.filter((row) => known.has(seenKey(row))), { epssMin: rules.epss_jump.epssMin, epssTop: rules.epss_jump.epssTop });
  }
  return { owner, events: events.length, seeded: seed.length, sent: delivered, channels: enabled.length, ...(paused ? { paused: true } : {}) };
}

/** "Send test" from the page: one sample finding to one channel. */
export async function sendTest(owner, channelId, deps = {}) {
  const { channels = channelsForSending, send = deliver, record = recordDelivery, signal } = deps;
  const [channel] = await channels(owner, { id: channelId });
  if (!channel) return null;
  const payload = payloadFor(channel.kind, [sampleEvent(signal)], { origin: origin(), account: owner, test: true });
  const result = await send(channel, payload);
  await record(owner, channel, { ...result, events: 1, test: true });
  return result;
}

/** A test to a Slack or Teams URL that has not been saved. Nothing is recorded. */
export async function sendTrial(owner, { kind, url }, { send = deliver } = {}) {
  return send({ kind, url_enc: encrypt(url) }, payloadFor(kind, [sampleEvent()], { origin: origin(), account: owner, test: true }));
}

/** What each kind of channel would receive for one signal, for the page. */
export function preview(owner, { signal, mention = false } = {}) {
  const events = [sampleEvent(signal)];
  const options = { origin: origin(), account: owner, mention };
  return { slack: payloadFor('slack', events, options), teams: payloadFor('teams', events, options), webhook: payloadFor('webhook', events, options) };
}

export default { runForOwner, sendTest, sendTrial, preview };
