/**
 * What is worth telling an account about, and what it has already been told.
 *
 * A signal is one fact about one finding (an advisory on a package in a
 * project). Each fires once per finding:
 *
 *   new_match          a known advisory now matches one of your packages
 *   kev_added          it is in CISA KEV (exploited in the wild)
 *   exploit_published  a public exploit or Metasploit module exists
 *   epss_jump          EPSS crossed the account's threshold (10%, or the top
 *                      5% of all CVEs, unless changed)
 *   ssvc_active        CISA's SSVC says exploitation is active
 *   decision_expiring  your accepted risk on it ends soon (7 days, unless changed)
 *
 * Findings closed by a decision raise nothing - with one exception: KEV on a
 * finding whose risk was accepted. That is exactly when an acceptance should
 * be looked at again.
 *
 * Seeding: a project the account has never been alerted about is recorded
 * silently on first sight. Turning alerts on, or adding a project, never
 * floods a channel with findings that were already there. A project with
 * nothing wrong is recorded too, or its first real finding would be taken for
 * one that was always there.
 */
import { closes } from '../decisions.js';
import { DEFAULTS, overEpss, verdict } from './rules.js';

const DAY_MS = 86_400_000;

const key = (r) => [r.project, r.advisory, r.ecosystem, r.package, r.signal].join('\u0000');
/** The row that says a project has been looked at, whatever was found in it. */
const markerFor = (project) => ({ project, advisory: '-', ecosystem: '-', package: '-', signal: 'new_match' });
const advisoryOf = (item) => String(item.cveId ?? item.ghsaId ?? item.advisoryId ?? item.id).toUpperCase();

/** The signals one place an advisory lands currently raises. */
export function signalsFor(item, affect, now = new Date(), rules = DEFAULTS) {
  const d = affect.decision;
  const closed = closes(d);
  const out = [];
  if (!closed) {
    out.push('new_match');
    const maturity = item.exploitation?.maturity;
    if (item.exploitation?.weaponized || item.exploitation?.publicExploit || maturity === 'weaponized' || maturity === 'public-exploit') {
      out.push('exploit_published');
    }
    if (overEpss(item, rules.epss_jump)) out.push('epss_jump');
    if (item.ssvc?.exploitation === 'active') out.push('ssvc_active');
  }
  if (item.exploited && (!closed || d?.status === 'risk_accepted')) out.push('kev_added');
  if (d?.status === 'risk_accepted' && !d.expired && d.expiresAt) {
    const left = Date.parse(d.expiresAt) - now.getTime();
    if (left > 0 && left <= rules.decision_expiring.daysBefore * DAY_MS) out.push('decision_expiring');
  }
  return out;
}

/** Whether the EPSS threshold differs from the one the last run used. */
export function epssMoved(rule) {
  const last = rule.applied ?? DEFAULTS.epss_jump;
  return last.epssMin !== rule.epssMin || last.epssTop !== rule.epssTop;
}

/**
 * Compare an account's current findings with what it has been told.
 *
 * @param items rows from matchedForOwner (decisions applied)
 * @param seen Set of keys already reported (see supabaseAdmin.seenKey)
 * @param options.rules the account's rules (rulesFrom)
 * @param options.projects names of every project checked, found in or not
 * @returns {{ events: object[], seed: object[], mark: object[], epssOver: object[] }}
 *   events: one per finding with at least one new signal, to send;
 *   seed: rows recorded silently (projects seen for the first time, and
 *     findings only a changed EPSS threshold brings in);
 *   mark: every row to record as seen (seed and events);
 *   epssOver: every finding over the EPSS threshold now, new or not.
 */
export function diffSignals(items, seen, now = new Date(), { rules = DEFAULTS, projects = [] } = {}) {
  const knownProjects = new Set([...seen].map((k) => k.split('\u0000')[0]));
  const moved = epssMoved(rules.epss_jump);
  const lastEpss = rules.epss_jump.applied ?? DEFAULTS.epss_jump;
  const events = [];
  const seed = [];
  const mark = [];
  const epssOver = [];

  for (const project of new Set(projects)) {
    if (knownProjects.has(project)) continue;
    seed.push(markerFor(project));
    mark.push(markerFor(project));
  }

  for (const item of items) {
    const advisory = advisoryOf(item);
    for (const affect of item.affects ?? []) {
      const base = { project: affect.project, advisory, ecosystem: affect.ecosystem, package: affect.package };
      const raised = signalsFor(item, affect, now, rules).map((signal) => ({ ...base, signal }));
      epssOver.push(...raised.filter((row) => row.signal === 'epss_jump'));
      const fresh = raised.filter((row) => !seen.has(key(row)));
      if (!fresh.length) continue;
      mark.push(...fresh);
      if (!knownProjects.has(affect.project)) {
        seed.push(...fresh);
        continue;
      }
      // Over the new threshold but not the old one: the setting changed, the
      // finding did not.
      const quiet = fresh.filter((row) => row.signal === 'epss_jump' && moved && !overEpss(item, lastEpss));
      seed.push(...quiet);
      const news = fresh.filter((row) => !quiet.includes(row));
      if (!news.length) continue;
      events.push({
        ...base,
        version: affect.version,
        rel: affect.rel,
        ...(affect.fixedBy ? { fixedBy: affect.fixedBy } : {}),
        signals: news.map((r) => r.signal),
        title: item.title ?? '',
        severity: item.severity ?? 'none',
        cvss: item.score ?? null,
        epss: item.epss ?? null,
        epssPercentile: item.epssPercentile ?? null,
        kev: Boolean(item.exploited),
        ...(item.kev?.dueDate ? { kevDue: item.kev.dueDate } : {}),
        ...(item.ssvc ? { ssvc: item.ssvc } : {}),
        maturity: item.exploitation?.maturity ?? 'none',
        ...(affect.decision ? { decision: affect.decision } : {}),
      });
    }
  }
  return { events, seed, mark, epssOver };
}

/** Whether a channel is sent a signal. No list means every signal. */
export const takes = (channel, signal) => !channel.signals || channel.signals.includes(signal);

/**
 * Put each event through its rules and out to the channels that take it.
 *
 * @returns {{ byChannel: Map<string, { events: object[], mention: boolean }>, rows: { row: object, to: string[], held: boolean }[] }}
 *   byChannel: what to send, each event carrying only the signals that
 *     channel takes, and whether any of them asks for a mention;
 *   rows: every signal in `events`, where it goes, and whether its rule is
 *     still waiting for a fix or a score.
 */
export function route(events, rules, channels) {
  const byChannel = new Map(channels.map((c) => [c.id, { events: [], mention: false }]));
  const rows = [];
  for (const event of events) {
    const bySignal = event.signals.map((signal) => ({ signal, what: verdict(rules[signal], event) }));
    for (const { signal, what } of bySignal) {
      const to = what === 'send' ? channels.filter((c) => takes(c, signal)).map((c) => c.id) : [];
      const { project, advisory, ecosystem, package: name } = event;
      rows.push({ row: { project, advisory, ecosystem, package: name, signal }, to, held: what === 'hold' });
    }
    for (const channel of channels) {
      const signals = bySignal.filter((s) => s.what === 'send' && takes(channel, s.signal)).map((s) => s.signal);
      if (!signals.length) continue;
      const out = byChannel.get(channel.id);
      out.events.push({ ...event, signals });
      if (signals.some((s) => rules[s].mention)) out.mention = true;
    }
  }
  return { byChannel, rows };
}

export default { signalsFor, epssMoved, diffSignals, route, takes };
