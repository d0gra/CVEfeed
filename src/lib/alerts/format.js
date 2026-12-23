/**
 * One batch of alert events, as each kind of channel wants it.
 *
 * One message per account per run, worst first, at most 20 findings; the
 * rest are a count and a link to My dependencies. Advisory titles come from
 * third parties, so they are escaped for each format and never allowed to
 * add links or mentions.
 */
import { severityRank } from '../severity.js';

export const MAX_ITEMS = 20;

const SIGNAL_TEXT = {
  new_match: 'New finding',
  kev_added: 'Exploited in the wild (CISA KEV)',
  exploit_published: 'Public exploit available',
  epss_jump: 'EPSS jumped',
  ssvc_active: 'CISA SSVC: active exploitation',
  decision_expiring: 'Accepted risk ends soon',
};

const URGENCY = { kev_added: 5, ssvc_active: 4, exploit_published: 3, decision_expiring: 2, epss_jump: 1, new_match: 0 };
const urgency = (e) => Math.max(...e.signals.map((s) => URGENCY[s] ?? 0));

export function ordered(events) {
  return [...events].sort((a, b) => urgency(b) - urgency(a) || severityRank(b.severity) - severityRank(a.severity) || (b.epss ?? 0) - (a.epss ?? 0));
}

const advisoryUrl = (origin, id) => `${origin}/cve/${encodeURIComponent(id)}`;
const clip = (text, n) => (String(text ?? '').length > n ? `${String(text).slice(0, n - 1)}…` : String(text ?? ''));

/** The first line: how many, and how many of them are being exploited. */
function headingFor(list, test) {
  if (test) return 'CVEfeed test alert: this channel is set up.';
  const n = list.length;
  const exploited = list.filter((e) => e.signals.includes('kev_added') || e.signals.includes('ssvc_active')).length;
  if (exploited === n) return `Exploited in the wild: ${n} of your findings`;
  const all = `${n} finding${n === 1 ? '' : 's'} need${n === 1 ? 's' : ''} a look`;
  return exploited ? `${all}, ${exploited} exploited in the wild` : all;
}

function facts(e) {
  return [
    e.severity && e.severity !== 'none' ? `${e.severity}${e.cvss != null ? ` ${Number(e.cvss).toFixed(1)}` : ''}` : null,
    e.kev ? `KEV${e.kevDue ? `, due ${String(e.kevDue).slice(0, 10)}` : ''}` : null,
    e.epss != null ? `EPSS ${e.epss}%` : null,
    e.ssvc?.exploitation ? `SSVC ${e.ssvc.exploitation}` : null,
    e.fixedBy ? `fix: ${e.fixedBy}` : 'no fix version',
  ].filter(Boolean);
}

/* ---------- generic webhook ---------- */

export function webhookPayload(events, { origin, account, test = false, now = new Date() }) {
  return {
    type: test ? 'cvefeed.test' : 'cvefeed.alert',
    sentAt: now.toISOString(),
    account,
    count: events.length,
    findings: ordered(events).map((e) => ({
      signals: e.signals,
      project: e.project,
      advisory: e.advisory,
      ecosystem: e.ecosystem,
      package: e.package,
      version: e.version,
      relationship: e.rel ?? undefined,
      fixedBy: e.fixedBy ?? undefined,
      title: clip(e.title, 300),
      severity: e.severity,
      cvss: e.cvss ?? undefined,
      epss: e.epss ?? undefined,
      epssPercentile: e.epssPercentile ?? undefined,
      kev: e.kev,
      kevDue: e.kevDue ?? undefined,
      ssvc: e.ssvc ?? undefined,
      decision: e.decision ?? undefined,
      url: advisoryUrl(origin, e.advisory),
    })),
    more: `${origin}/feed?mine=1`,
  };
}

/* ---------- Slack ---------- */

// Slack mrkdwn: & < > are the only characters that must be escaped, and
// escaping them also stops <!channel>, <@user> and <url|text> injection.
const slackEscape = (text) => String(text ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

export function slackPayload(events, { origin, test = false, mention = false }) {
  const list = ordered(events);
  const shown = list.slice(0, MAX_ITEMS);
  const heading = headingFor(list, test);
  const blocks = [{ type: 'header', text: { type: 'plain_text', text: clip(heading, 150), emoji: false } }];
  // The one mention this ever sends, and only where a rule asks for it.
  if (mention) blocks.push({ type: 'section', text: { type: 'mrkdwn', text: '<!here>' } });
  for (const e of shown) {
    blocks.push({
      type: 'section',
      text: {
        type: 'mrkdwn',
        text: clip(
          `*<${advisoryUrl(origin, e.advisory)}|${slackEscape(e.advisory)}>* · ${slackEscape(e.signals.map((s) => SIGNAL_TEXT[s]).join(', '))}\n` +
            `\`${slackEscape(`${e.package}@${e.version}`)}\` in *${slackEscape(e.project)}* · ${slackEscape(facts(e).join(' · '))}\n` +
            `${slackEscape(clip(e.title, 200))}`,
          2900,
        ),
      },
    });
  }
  if (list.length > shown.length || !test) {
    blocks.push({
      type: 'context',
      elements: [{ type: 'mrkdwn', text: `${list.length > shown.length ? `+${list.length - shown.length} more. ` : ''}<${origin}/feed?mine=1|Open My dependencies>` }],
    });
  }
  return { text: heading, blocks, unfurl_links: false, unfurl_media: false };
}

/* ---------- Microsoft Teams (Workflows webhook, Adaptive Card) ---------- */

// Adaptive Card TextBlocks render a subset of Markdown; brackets and stars in
// a third-party title must not become links or emphasis.
const teamsEscape = (text) => String(text ?? '').replace(/([\\[\]()*_`>#])/g, '\\$1');

export function teamsPayload(events, { origin, test = false }) {
  const list = ordered(events);
  const shown = list.slice(0, MAX_ITEMS);
  const heading = headingFor(list, test);
  const body = [{ type: 'TextBlock', text: heading, weight: 'Bolder', size: 'Medium', wrap: true }];
  for (const e of shown) {
    body.push({
      type: 'Container',
      separator: true,
      items: [
        { type: 'TextBlock', text: `[${teamsEscape(e.advisory)}](${advisoryUrl(origin, e.advisory)}) · ${teamsEscape(e.signals.map((s) => SIGNAL_TEXT[s]).join(', '))}`, wrap: true, weight: 'Bolder' },
        { type: 'TextBlock', text: `${teamsEscape(`${e.package}@${e.version}`)} in ${teamsEscape(e.project)} · ${teamsEscape(facts(e).join(' · '))}`, wrap: true, isSubtle: true, spacing: 'None' },
        { type: 'TextBlock', text: teamsEscape(clip(e.title, 200)), wrap: true, spacing: 'None' },
      ],
    });
  }
  if (list.length > shown.length) body.push({ type: 'TextBlock', text: `+${list.length - shown.length} more`, isSubtle: true });
  return {
    type: 'message',
    attachments: [
      {
        contentType: 'application/vnd.microsoft.card.adaptive',
        content: {
          $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
          type: 'AdaptiveCard',
          version: '1.4',
          body,
          actions: [{ type: 'Action.OpenUrl', title: 'Open My dependencies', url: `${origin}/feed?mine=1` }],
        },
      },
    ],
  };
}

export function payloadFor(kind, events, options) {
  if (kind === 'slack') return slackPayload(events, options);
  if (kind === 'teams') return teamsPayload(events, options);
  return webhookPayload(events, options);
}

/** A believable event for "Send test" and the preview, raised by one signal. */
export const sampleEvent = (signal = 'kev_added') => ({
  project: 'example-project',
  advisory: 'CVE-2021-44228',
  ecosystem: 'Maven',
  package: 'org.apache.logging.log4j:log4j-core',
  version: '2.14.1',
  rel: 'direct',
  fixedBy: '2.17.1',
  signals: [signal],
  title: 'Apache Log4j2 JNDI features do not protect against attacker controlled LDAP endpoints',
  severity: 'critical',
  cvss: 10,
  epss: 94.358,
  epssPercentile: 99.957,
  kev: true,
  ssvc: { exploitation: 'active', automatable: 'yes', technicalImpact: 'total' },
  maturity: 'weaponized',
  ...(signal === 'decision_expiring' ? { decision: { status: 'risk_accepted', expiresAt: new Date(Date.now() + 5 * 86_400_000).toISOString() } } : {}),
});

export default { payloadFor, slackPayload, teamsPayload, webhookPayload, ordered, sampleEvent, MAX_ITEMS };
