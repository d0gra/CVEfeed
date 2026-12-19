/**
 * What is worth telling an account about, and what it has already been told.
 *
 * A signal is one fact about one finding (an advisory on a package in a
 * project). Each fires once per finding:
 *
 *   new_match          a known advisory now matches one of your packages
 *   kev_added          it is in CISA KEV (exploited in the wild)
 *   exploit_published  a public exploit or Metasploit module exists
 *   epss_jump          EPSS reached 10%, or the top 5% of all CVEs
 *   ssvc_active        CISA's SSVC says exploitation is active
 *   decision_expiring  your accepted risk on it ends within 7 days
 *
 * Findings closed by a decision raise nothing - with one exception: KEV on a
 * finding whose risk was accepted. That is exactly when an acceptance should
 * be looked at again.
 *
 * Seeding: a project the account has never been alerted about is recorded
 * silently on first sight. Turning alerts on, or adding a project, never
 * floods a channel with findings that were already there.
 */
import { closes } from '../decisions.js';
import { severityRank } from '../severity.js';

export const SIGNALS = ['new_match', 'kev_added', 'exploit_published', 'epss_jump', 'ssvc_active', 'decision_expiring'];
export const EPSS_ALERT = 10; // percent
export const EPSS_PERCENTILE_ALERT = 95;
const EXPIRING_MS = 7 * 86_400_000;

const key = (r) => [r.project, r.advisory, r.ecosystem, r.package, r.signal].join('\u0000');
const advisoryOf = (item) => String(item.cveId ?? item.ghsaId ?? item.advisoryId ?? item.id).toUpperCase();

/** The signals one place an advisory lands currently raises. */
export function signalsFor(item, affect, now = new Date()) {
  const d = affect.decision;
  const closed = closes(d);
  const out = [];
  if (!closed) {
    out.push('new_match');
    const maturity = item.exploitation?.maturity;
    if (item.exploitation?.weaponized || item.exploitation?.publicExploit || maturity === 'weaponized' || maturity === 'public-exploit') {
      out.push('exploit_published');
    }
    if ((item.epss ?? 0) >= EPSS_ALERT || (item.epssPercentile ?? 0) >= EPSS_PERCENTILE_ALERT) out.push('epss_jump');
    if (item.ssvc?.exploitation === 'active') out.push('ssvc_active');
  }
  if (item.exploited && (!closed || d?.status === 'risk_accepted')) out.push('kev_added');
  if (d?.status === 'risk_accepted' && !d.expired && d.expiresAt) {
    const left = Date.parse(d.expiresAt) - now.getTime();
    if (left > 0 && left <= EXPIRING_MS) out.push('decision_expiring');
  }
  return out;
}

/**
 * Compare an account's current findings with what it has been told.
 *
 * @param items rows from matchedForOwner (decisions applied)
 * @param seen Set of keys already reported (see supabaseAdmin.seenKey)
 * @returns {{ events: object[], seed: object[], mark: object[] }}
 *   events: one per finding with at least one new signal, to send;
 *   seed: rows recorded silently (projects seen for the first time);
 *   mark: every row to record as seen (seed and events).
 */
export function diffSignals(items, seen, now = new Date()) {
  const knownProjects = new Set([...seen].map((k) => k.split('\u0000')[0]));
  const events = [];
  const seed = [];
  const mark = [];

  for (const item of items) {
    const advisory = advisoryOf(item);
    for (const affect of item.affects ?? []) {
      const base = { project: affect.project, advisory, ecosystem: affect.ecosystem, package: affect.package };
      const fresh = signalsFor(item, affect, now)
        .map((signal) => ({ ...base, signal }))
        .filter((row) => !seen.has(key(row)));
      if (!fresh.length) continue;
      mark.push(...fresh);
      if (!knownProjects.has(affect.project)) {
        seed.push(...fresh);
        continue;
      }
      events.push({
        ...base,
        version: affect.version,
        rel: affect.rel,
        ...(affect.fixedBy ? { fixedBy: affect.fixedBy } : {}),
        signals: fresh.map((r) => r.signal),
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
  return { events, seed, mark };
}

/** The events one channel wants, by its severity floor and exploited-only switch. */
export function forChannel(events, channel) {
  const floor = severityRank(channel.min_severity ?? 'none');
  return events.filter((e) => {
    // Exploitation and an expiring acceptance matter whatever the score.
    const urgent = e.signals.some((s) => ['kev_added', 'ssvc_active', 'decision_expiring'].includes(s));
    if (channel.only_exploited && !(e.kev || e.maturity === 'weaponized' || e.maturity === 'public-exploit' || urgent)) return false;
    return urgent || severityRank(e.severity) >= floor;
  });
}

export default { SIGNALS, signalsFor, diffSignals, forChannel };
