import type { AuthEvent, AnomalyAssessment, Incident, InvestigationConfig, Priority, PriorityLabel, ScoredIncident } from './types';

const BASE = { 'user-failures': 30, 'source-spray': 40, both: 50 };
const SUCCESS_LINK_POINTS = 40;
const EXTRA_ACCOUNT_POINTS = 5;
const EXTRA_ACCOUNT_CAP = 10;
const MAX_ADJUSTMENT = 15;

export const labelFor = (points: number): PriorityLabel => (points >= 70 ? 'High' : points >= 40 ? 'Medium' : 'Low');

const clamp = (x: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, x));

/**
 * Rule points are kept separate from the anomaly adjustment so both stay visible:
 * base by strongest signal (user-failures 30, source-spray 40, both 50) + 40 for a linked success
 * + 5 per distinct targeted account beyond the spray threshold (capped at 10).
 * The anomaly adjustment is round((score - 50) / 50 * 15), in [-15, +15], only when the assessment is ok.
 * final = clamp(rulePoints + adjustment, 0, 100); High >= 70, Medium >= 40, else Low.
 */
export function prioritize(incident: Incident, anomaly: AnomalyAssessment, config: InvestigationConfig): Priority {
  const explanation: string[] = [];
  const r1 = incident.ruleSignals.includes('user-failures');
  const r2 = incident.ruleSignals.includes('source-spray');
  let rulePoints: number;
  if (r1 && r2) {
    rulePoints = BASE.both;
    explanation.push(`+${BASE.both}: both repeated failures on one account (user-failures) and failures against many accounts from one source (source-spray) fired`);
  } else if (r2) {
    rulePoints = BASE['source-spray'];
    explanation.push(`+${BASE['source-spray']}: one source failed against many accounts (source-spray)`);
  } else {
    rulePoints = BASE['user-failures'];
    explanation.push(`+${BASE['user-failures']}: repeated failed logins on one account (user-failures)`);
  }
  if (incident.successLinks.length) {
    rulePoints += SUCCESS_LINK_POINTS;
    const l = incident.successLinks[0];
    explanation.push(`+${SUCCESS_LINK_POINTS}: a successful login followed the failures: ${l.reason}`);
  }
  const accounts = Math.max(0, ...incident.hits.filter((h) => h.rule === 'source-spray').map((h) => h.observed));
  const extra = Math.min(EXTRA_ACCOUNT_CAP, EXTRA_ACCOUNT_POINTS * Math.max(0, accounts - config.sprayDistinctAccounts));
  if (extra) {
    rulePoints += extra;
    explanation.push(`+${extra}: ${accounts} distinct accounts were targeted, ${accounts - config.sprayDistinctAccounts} more than the threshold of ${config.sprayDistinctAccounts} (${EXTRA_ACCOUNT_POINTS} points each, capped at ${EXTRA_ACCOUNT_CAP})`);
  }

  const anomalyAdjustment = anomaly.score === null ? null : Math.round(((anomaly.score - 50) / 50) * MAX_ADJUSTMENT);
  explanation.push(
    anomalyAdjustment === null
      ? 'No anomaly adjustment: not enough earlier history, so priority uses rules only'
      : `${anomalyAdjustment >= 0 ? '+' : ''}${anomalyAdjustment}: anomaly adjustment from an unusualness index of ${anomaly.score} (50 is neutral, range -${MAX_ADJUSTMENT} to +${MAX_ADJUSTMENT})`,
  );
  const final = clamp(rulePoints + (anomalyAdjustment ?? 0), 0, 100);
  return { rulePoints, anomalyScore: anomaly.score, anomalyAdjustment, final, label: labelFor(final), explanation };
}

/** Deterministic order: score desc, then start asc, then id. `useAnomaly: false` ranks by rule points only. */
export function rankIncidents(incidents: ScoredIncident[], opts: { useAnomaly: boolean }): ScoredIncident[] {
  const key = (i: ScoredIncident) => (opts.useAnomaly ? i.priority.final : i.priority.rulePoints);
  return [...incidents].sort((a, b) => key(b) - key(a) || a.startMs - b.startMs || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

/** Benign-looking context computable from earlier history only. */
export function contextFor(incident: Incident, events: AuthEvent[]): string[] {
  const out: string[] = [];
  for (const src of incident.entities.sources) {
    const earlier = events.filter((e) => e.tsMs < incident.startMs && e.srcIp === src);
    const accounts = new Set(earlier.filter((e) => e.outcome === 'success').map((e) => e.user)).size;
    if (!earlier.length) out.push(`no earlier activity from ${src} in the imported history`);
    else if (accounts >= 2) out.push(`shared network: ${accounts} distinct accounts succeeded from ${src} in history`);
  }
  return out;
}
