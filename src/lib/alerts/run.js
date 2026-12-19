/**
 * One alert run for one account: match its packages, work out what is new,
 * send it to each channel that wants it, and remember what was told.
 *
 * Enterprise only; the caller checks. Each dependency is injectable so the
 * whole run can be tested without OSV.dev, Supabase or a network.
 */
import config from '../../config.js';
import { matchedForOwner } from '../myFeed.js';
import {
  channelsForSending, markSeen, recordDelivery, seenSignals,
} from '../supabaseAdmin.js';
import { diffSignals, forChannel } from './signals.js';
import { payloadFor, sampleEvent } from './format.js';
import { deliver } from './send.js';

const origin = () => config.siteUrl || 'https://cvefeed.dev';

export async function runForOwner(owner, deps = {}) {
  const {
    matched = matchedForOwner,
    channels = channelsForSending,
    seen = seenSignals,
    mark = markSeen,
    send = deliver,
    record = recordDelivery,
    now = new Date(),
  } = deps;

  const found = await matched(owner);
  if (!found) return { owner, skipped: 'no inventory' };
  if (found.osv && found.osv.ok === false) return { owner, skipped: `OSV.dev unavailable: ${found.osv.error}` };

  const enabled = await channels(owner);
  const told = await seen(owner);
  const { events, seed, mark: rows } = diffSignals(found.items, told, now);

  // Nobody to tell: remember nothing, so the findings are still news when a
  // channel is added - except projects seen for the first time, which are
  // recorded so adding a channel later does not flood it.
  if (!enabled.length) {
    if (seed.length) await mark(owner, seed);
    return { owner, events: events.length, seeded: seed.length, sent: 0, channels: 0 };
  }

  let delivered = 0;
  let anyOk = !events.length;
  for (const channel of enabled) {
    const wanted = forChannel(events, channel);
    if (!wanted.length) {
      anyOk = true;
      continue;
    }
    const payload = payloadFor(channel.kind, wanted, { origin: origin(), account: owner, now });
    const result = await send(channel, payload);
    await record(owner, channel, { ...result, events: wanted.length });
    if (result.ok) {
      anyOk = true;
      delivered += 1;
    }
  }

  // If every channel failed, the events are kept unseen and retried next run.
  await mark(owner, anyOk ? rows : seed);
  return { owner, events: events.length, seeded: seed.length, sent: delivered, channels: enabled.length };
}

/** "Send test" from the page: one sample finding to one channel. */
export async function sendTest(owner, channelId, deps = {}) {
  const { channels = channelsForSending, send = deliver, record = recordDelivery } = deps;
  const [channel] = await channels(owner, { id: channelId });
  if (!channel) return null;
  const payload = payloadFor(channel.kind, [sampleEvent()], { origin: origin(), account: owner, test: true });
  const result = await send(channel, payload);
  await record(owner, channel, { ...result, events: 1, test: true });
  return result;
}

export default { runForOwner, sendTest };
