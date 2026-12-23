/**
 * Alert rules: how each signal behaves for one account.
 *
 * Every signal has a rule. An account that never opened the page has no rows,
 * and gets the defaults here. A rule says whether the signal is worth sending
 * at all, for which findings, and whether Slack is mentioned; which channels
 * get it is kept on each channel (alert_channels.signals), so removing a
 * channel never leaves a rule pointing at nothing.
 */
import { severityRank } from '../severity.js';

export const SIGNALS = ['kev_added', 'ssvc_active', 'exploit_published', 'epss_jump', 'new_match', 'decision_expiring'];
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'none'];
const MAX_PROJECTS = 100;

const base = { enabled: true, projects: null, directOnly: false, fixOnly: false, minSeverity: 'none', mention: false };
export const DEFAULTS = {
  kev_added: { ...base, mention: true },
  ssvc_active: { ...base },
  exploit_published: { ...base, minSeverity: 'medium' },
  epss_jump: { ...base, epssMin: 10, epssTop: 5 },
  new_match: { ...base, minSeverity: 'high' },
  decision_expiring: { ...base, daysBefore: 7 },
};

// What can be set on each. Exploitation matters whatever the score, so KEV
// and SSVC take no severity floor; an ending acceptance is about a decision,
// not about how the package got there.
const FINDING = ['enabled', 'projects', 'directOnly', 'fixOnly', 'mention'];
export const FIELDS = {
  kev_added: FINDING,
  ssvc_active: FINDING,
  exploit_published: [...FINDING, 'minSeverity'],
  epss_jump: [...FINDING, 'minSeverity', 'epssMin', 'epssTop'],
  new_match: [...FINDING, 'minSeverity'],
  decision_expiring: ['enabled', 'projects', 'mention', 'daysBefore'],
};

const num = (v) => (v == null ? null : Number(v));

/** Every rule for an account, from its rows; defaults where it has none. */
export function rulesFrom(rows = []) {
  const bySignal = new Map(rows.map((r) => [r.signal, r]));
  return Object.fromEntries(
    SIGNALS.map((signal) => {
      const r = bySignal.get(signal);
      if (!r) return [signal, { ...DEFAULTS[signal] }];
      return [
        signal,
        {
          enabled: r.enabled,
          projects: r.projects ?? null,
          directOnly: r.direct_only,
          fixOnly: r.fix_only,
          minSeverity: r.min_severity,
          mention: r.mention,
          ...(signal === 'epss_jump' ? { epssMin: num(r.epss_min), epssTop: num(r.epss_top), applied: r.applied ?? null } : {}),
          ...(signal === 'decision_expiring' ? { daysBefore: r.days_before ?? DEFAULTS.decision_expiring.daysBefore } : {}),
        },
      ];
    }),
  );
}

/** A rule as its database row, without `applied`, which only the run writes. */
export const toRow = (signal, rule) => ({
  signal,
  enabled: rule.enabled,
  projects: rule.projects,
  direct_only: rule.directOnly,
  fix_only: rule.fixOnly,
  min_severity: rule.minSeverity,
  mention: rule.mention,
  epss_min: rule.epssMin ?? null,
  epss_top: rule.epssTop ?? null,
  days_before: rule.daysBefore ?? null,
});

/** The part of a rule the page sees. */
export const publicRule = ({ applied: _a, ...rule }) => rule;

/** Apply a change to a rule. Returns `{ ok, rule }` or `{ ok: false, error }`. */
export function changeRule(signal, current, patch) {
  const fields = FIELDS[signal];
  if (!fields) return { ok: false, error: 'There is no alert rule with that name.' };
  const given = Object.keys(patch ?? {});
  if (!given.length) return { ok: false, error: 'Nothing to change.' };
  const unknown = given.find((k) => !fields.includes(k));
  if (unknown) return { ok: false, error: `This rule has no setting called ${String(unknown).slice(0, 40)}.` };

  const rule = { ...current };
  for (const [k, v] of Object.entries(patch)) {
    if (['enabled', 'directOnly', 'fixOnly', 'mention'].includes(k)) {
      if (typeof v !== 'boolean') return { ok: false, error: `${k} must be true or false.` };
      rule[k] = v;
    } else if (k === 'minSeverity') {
      if (!SEVERITIES.includes(v)) return { ok: false, error: 'minSeverity must be critical, high, medium, low or none.' };
      rule[k] = v;
    } else if (k === 'projects') {
      if (v !== null && !Array.isArray(v)) return { ok: false, error: 'projects must be a list of names, or null for all.' };
      if (v && !v.every((p) => typeof p === 'string' && p.length >= 1 && p.length <= 300)) return { ok: false, error: 'projects must be a list of names.' };
      const names = v ? [...new Set(v)] : null;
      if (names && !names.length) return { ok: false, error: 'Pick at least one project, or all of them.' };
      if (names && names.length > MAX_PROJECTS) return { ok: false, error: `Pick at most ${MAX_PROJECTS} projects, or all of them.` };
      rule[k] = names;
    } else if (k === 'epssMin' || k === 'epssTop') {
      if (v !== null && !(typeof v === 'number' && v >= 0.01 && v <= 100)) return { ok: false, error: 'EPSS thresholds are percentages from 0.01 to 100.' };
      rule[k] = v === null ? null : Math.round(v * 100) / 100;
    } else if (k === 'daysBefore') {
      if (!(Number.isInteger(v) && v >= 1 && v <= 90)) return { ok: false, error: 'daysBefore must be a whole number from 1 to 90.' };
      rule[k] = v;
    }
  }
  if (signal === 'epss_jump' && rule.epssMin == null && rule.epssTop == null) return { ok: false, error: 'Set at least one EPSS threshold, or turn the rule off.' };
  return { ok: true, rule };
}

/** Whether a finding's EPSS is over a threshold. */
export const overEpss = (item, { epssMin, epssTop }) =>
  (epssMin != null && item.epss != null && item.epss >= epssMin) ||
  (epssTop != null && item.epssPercentile != null && item.epssPercentile >= 100 - epssTop);

/**
 * What a rule makes of one event: 'send', 'skip' (never worth sending), or
 * 'hold' - not yet, but it would be if the finding gained the fix or the
 * score the rule is waiting for, so it must not be recorded as told.
 */
export function verdict(rule, event) {
  if (!rule.enabled) return 'skip';
  if (rule.projects && !rule.projects.includes(event.project)) return 'skip';
  // Where the lockfile does not say how a package got in, it is let through.
  if (rule.directOnly && event.rel === 'transitive') return 'skip';
  const unscored = !event.severity || event.severity === 'none';
  if (rule.minSeverity !== 'none') {
    if (unscored) return 'hold';
    if (severityRank(event.severity) < severityRank(rule.minSeverity)) return 'skip';
  }
  if (rule.fixOnly && !event.fixedBy) return 'hold';
  return 'send';
}

export default { SIGNALS, SEVERITIES, DEFAULTS, FIELDS, rulesFrom, toRow, publicRule, changeRule, overEpss, verdict };
