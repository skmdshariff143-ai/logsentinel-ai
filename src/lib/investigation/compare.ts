import { formatDuration } from './builder';
import type { InvestigationCase } from './types';

export interface ComparisonDimension {
  key: string;
  label: string;
  leftSummary: string;
  rightSummary: string;
  leftDetail?: string;
  rightDetail?: string;
  leftEventIds: string[];
  rightEventIds: string[];
}

export interface CaseComparison {
  left: InvestigationCase;
  right: InvestigationCase;
  differences: string[];
  dimensions: ComparisonDimension[];
}

function summarizeAccounts(c: InvestigationCase): string {
  if (c.counts.distinctAccounts === 0) return `0 named accounts · ${c.counts.distinctSources} source (${c.sourceIp})`;
  const preview = c.affectedAccounts.slice(0, 4).join(', ');
  const suffix = c.affectedAccounts.length > 4 ? ` +${c.affectedAccounts.length - 4} more` : '';
  return `${c.counts.distinctAccounts} account${c.counts.distinctAccounts === 1 ? '' : 's'} (${preview}${suffix}) · ${c.counts.distinctSources} source (${c.sourceIp})`;
}

function summarizeRules(c: InvestigationCase): { summary: string; detail: string; eventIds: string[] } {
  if (c.rules.length === 0) {
    return {
      summary: '0 rules triggered',
      detail: 'Stayed below all signature and behavioral thresholds.',
      eventIds: [],
    };
  }
  const summary = c.rules.map((r) => `${r.ruleId} (${r.observedCount}x)`).join(', ');
  const detail = c.rules.map((r) => `${r.ruleId}: ${r.threshold}`).join(' | ');
  const ids = [...new Set(c.rules.flatMap((r) => r.eventIds))];
  return { summary, detail, eventIds: ids };
}

function summarizeBaselineAndAnomaly(c: InvestigationCase): { summary: string; detail: string; eventIds: string[] } {
  const anomalyText =
    c.anomaly.maxScore > 0
      ? `Anomaly score ${c.anomaly.maxScore}/100 (${c.anomaly.triggers.join('; ')})`
      : 'Anomaly score 0/100 (no statistical triggers)';
  const baselineText = c.baseline.available ? c.baseline.note : `Baseline missing: ${c.baseline.note}`;
  return {
    summary: anomalyText,
    detail: baselineText,
    eventIds: c.anomaly.eventIds,
  };
}

function attemptRatePerMin(c: InvestigationCase): number | null {
  const dur = c.timeWindow.durationSeconds;
  if (dur === null || c.counts.loginAttempts === 0) return null;
  if (dur <= 0) return c.counts.loginAttempts;
  return Math.round((c.counts.loginAttempts / (dur / 60)) * 10) / 10;
}

export function explainComparison(a: InvestigationCase, b: InvestigationCase): string[] {
  const notes: string[] = [];

  // 1. Account targeting breadth vs concentration
  if (a.counts.distinctAccounts !== b.counts.distinctAccounts) {
    const broader = a.counts.distinctAccounts > b.counts.distinctAccounts ? a : b;
    const narrower = broader === a ? b : a;
    if (narrower.counts.distinctAccounts === 1 && broader.counts.distinctAccounts >= 4) {
      notes.push(
        `${narrower.id} concentrated ${narrower.counts.failures} failed attempts on 1 account (${narrower.primaryAccount ?? 'unknown'}), whereas ${broader.id} spread ${broader.counts.failures} failures across ${broader.counts.distinctAccounts} distinct accounts.`,
      );
    } else {
      notes.push(
        `${a.id} involved ${a.counts.distinctAccounts} account${a.counts.distinctAccounts === 1 ? '' : 's'} (${a.counts.failures} failures) compared with ${b.counts.distinctAccounts} account${b.counts.distinctAccounts === 1 ? '' : 's'} (${b.counts.failures} failures) in ${b.id}.`,
      );
    }
  } else if (a.counts.distinctAccounts > 0) {
    notes.push(
      `Both ${a.id} and ${b.id} involved ${a.counts.distinctAccounts} account${a.counts.distinctAccounts === 1 ? '' : 's'}, with ${a.counts.failures} failures vs ${b.counts.failures} failures.`,
    );
  }

  // 2. Failures & subsequent successful logins (compromise vs normal recovery vs blocked)
  const aCompromise = a.rules.some((r) => r.ruleId === 'SSH-003');
  const bCompromise = b.rules.some((r) => r.ruleId === 'SSH-003');
  if (aCompromise !== bCompromise) {
    const comp = aCompromise ? a : b;
    const other = comp === a ? b : a;
    const compEvt = comp.successAfterFailureEventIds[0] ? ` (${comp.successAfterFailureEventIds[0]})` : '';
    notes.push(
      `${comp.id} logged a successful authentication after crossing the failure threshold${compEvt}, signaling probable compromise, whereas ${other.id} had ${other.counts.successes} normal/unflagged success${other.counts.successes === 1 ? '' : 'es'} and ${other.rules.length === 0 ? 'no attack rule match' : 'no post-threshold compromise'}.`,
    );
  } else if (a.counts.failures !== b.counts.failures || a.counts.successes !== b.counts.successes) {
    notes.push(
      `${a.id} recorded ${a.counts.failures} failure${a.counts.failures === 1 ? '' : 's'} and ${a.counts.successes} success${a.counts.successes === 1 ? '' : 'es'} (${a.counts.successAfterFailure} after a failure), while ${b.id} recorded ${b.counts.failures} failure${b.counts.failures === 1 ? '' : 's'} and ${b.counts.successes} success${b.counts.successes === 1 ? '' : 'es'}.`,
    );
  }

  // 3. Rule triggers & thresholds
  if (a.rules.length > 0 && b.rules.length === 0) {
    notes.push(
      `${a.id} crossed deterministic rule threshold${a.rules.length === 1 ? '' : 's'} (${a.rules.map((r) => r.ruleId).join(', ')}) for ${a.priority} priority, while ${b.id} triggered 0 rules and remained benign.`,
    );
  } else if (b.rules.length > 0 && a.rules.length === 0) {
    notes.push(
      `${b.id} crossed deterministic rule threshold${b.rules.length === 1 ? '' : 's'} (${b.rules.map((r) => r.ruleId).join(', ')}) for ${b.priority} priority, while ${a.id} triggered 0 rules and remained benign.`,
    );
  } else if (a.rules.map((r) => r.ruleId).join(',') !== b.rules.map((r) => r.ruleId).join(',')) {
    notes.push(
      `${a.id} triggered ${a.rules.map((r) => r.ruleId).join(', ') || 'no rules'}, whereas ${b.id} triggered ${b.rules.map((r) => r.ruleId).join(', ') || 'no rules'}.`,
    );
  }

  // 4. Time window & attempt cadence
  const rateA = attemptRatePerMin(a);
  const rateB = attemptRatePerMin(b);
  if (rateA !== null && rateB !== null && Math.abs(rateA - rateB) >= 1) {
    notes.push(
      `Attempt pace differs: ${a.id} ran ${a.counts.loginAttempts} attempts over ${formatDuration(a.timeWindow.durationSeconds)} (~${rateA}/min) vs ${b.id} with ${b.counts.loginAttempts} attempts over ${formatDuration(b.timeWindow.durationSeconds)} (~${rateB}/min).`,
    );
  }

  // 5. Historical baseline & anomaly score (explicit missing history handling)
  if (!a.baseline.available && !b.baseline.available) {
    notes.push(
      `Historical baseline is unavailable for both cases (no prior scans stored). Anomaly scores: ${a.id} = ${a.anomaly.maxScore}/100, ${b.id} = ${b.anomaly.maxScore}/100.`,
    );
  } else if (a.baseline.available !== b.baseline.available) {
    const missing = !a.baseline.available ? a : b;
    const present = missing === a ? b : a;
    notes.push(
      `Historical baseline is missing for ${missing.id}, while ${present.id} has prior scan context (${present.baseline.note}). Anomaly scores: ${a.id} = ${a.anomaly.maxScore}/100 vs ${b.id} = ${b.anomaly.maxScore}/100.`,
    );
  } else {
    notes.push(
      `Anomaly scores: ${a.id} = ${a.anomaly.maxScore}/100 vs ${b.id} = ${b.anomaly.maxScore}/100. Prior history: ${a.id} seen in ${a.baseline.sourceSeenInPriorScans} scan(s), ${b.id} seen in ${b.baseline.sourceSeenInPriorScans} scan(s).`,
    );
  }

  return notes;
}

export function compareInvestigations(left: InvestigationCase, right: InvestigationCase): CaseComparison {
  const leftRules = summarizeRules(left);
  const rightRules = summarizeRules(right);
  const leftBase = summarizeBaselineAndAnomaly(left);
  const rightBase = summarizeBaselineAndAnomaly(right);

  const dimensions: ComparisonDimension[] = [
    {
      key: 'window_attempts',
      label: 'Time window & login attempts',
      leftSummary: `${left.counts.loginAttempts} attempt${left.counts.loginAttempts === 1 ? '' : 's'} (${left.counts.totalEvents} total events)`,
      rightSummary: `${right.counts.loginAttempts} attempt${right.counts.loginAttempts === 1 ? '' : 's'} (${right.counts.totalEvents} total events)`,
      leftDetail: left.timeWindow.label,
      rightDetail: right.timeWindow.label,
      leftEventIds: left.eventIds.length > 0 ? [left.eventIds[0], left.eventIds[left.eventIds.length - 1]].filter((v, i, arr) => arr.indexOf(v) === i) : [],
      rightEventIds: right.eventIds.length > 0 ? [right.eventIds[0], right.eventIds[right.eventIds.length - 1]].filter((v, i, arr) => arr.indexOf(v) === i) : [],
    },
    {
      key: 'accounts_sources',
      label: 'Accounts & sources involved',
      leftSummary: summarizeAccounts(left),
      rightSummary: summarizeAccounts(right),
      leftDetail: `Log format: ${left.format.toUpperCase()}`,
      rightDetail: `Log format: ${right.format.toUpperCase()}`,
      leftEventIds: left.eventIds.slice(0, 6),
      rightEventIds: right.eventIds.slice(0, 6),
    },
    {
      key: 'failures_successes',
      label: 'Failures & subsequent successful logins',
      leftSummary: `${left.counts.failures} failed · ${left.counts.successes} succeeded (${left.counts.successAfterFailure} after failure)`,
      rightSummary: `${right.counts.failures} failed · ${right.counts.successes} succeeded (${right.counts.successAfterFailure} after failure)`,
      leftDetail:
        left.successAfterFailureEventIds.length > 0
          ? `Post-failure success event(s): ${left.successAfterFailureEventIds.join(', ')}`
          : 'No successful login occurred after a failure.',
      rightDetail:
        right.successAfterFailureEventIds.length > 0
          ? `Post-failure success event(s): ${right.successAfterFailureEventIds.join(', ')}`
          : 'No successful login occurred after a failure.',
      leftEventIds: [...left.failureEventIds.slice(0, 4), ...left.successAfterFailureEventIds.slice(0, 3)],
      rightEventIds: [...right.failureEventIds.slice(0, 4), ...right.successAfterFailureEventIds.slice(0, 3)],
    },
    {
      key: 'rules_thresholds',
      label: 'Rules triggered & thresholds',
      leftSummary: leftRules.summary,
      rightSummary: rightRules.summary,
      leftDetail: leftRules.detail,
      rightDetail: rightRules.detail,
      leftEventIds: leftRules.eventIds.slice(0, 6),
      rightEventIds: rightRules.eventIds.slice(0, 6),
    },
    {
      key: 'baseline_anomaly',
      label: 'Historical baseline & anomaly score',
      leftSummary: leftBase.summary,
      rightSummary: rightBase.summary,
      leftDetail: leftBase.detail,
      rightDetail: rightBase.detail,
      leftEventIds: leftBase.eventIds.slice(0, 6),
      rightEventIds: rightBase.eventIds.slice(0, 6),
    },
    {
      key: 'supporting_events',
      label: 'All supporting event IDs',
      leftSummary: `${left.eventIds.length} event${left.eventIds.length === 1 ? '' : 's'} (${left.eventIds[0] ?? '—'} .. ${left.eventIds[left.eventIds.length - 1] ?? '—'})`,
      rightSummary: `${right.eventIds.length} event${right.eventIds.length === 1 ? '' : 's'} (${right.eventIds[0] ?? '—'} .. ${right.eventIds[right.eventIds.length - 1] ?? '—'})`,
      leftDetail: left.isSynthetic ? `Synthetic dataset: ${left.datasetSource}` : `Dataset: ${left.datasetSource}`,
      rightDetail: right.isSynthetic ? `Synthetic dataset: ${right.datasetSource}` : `Dataset: ${right.datasetSource}`,
      leftEventIds: left.eventIds,
      rightEventIds: right.eventIds,
    },
  ];

  return {
    left,
    right,
    differences: explainComparison(left, right),
    dimensions,
  };
}
