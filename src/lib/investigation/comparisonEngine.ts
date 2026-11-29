import { formatDuration, formatReadableTimestamp } from './builder';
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

export interface RateSummary {
  attempts: number;
  failures: number;
  successes: number;
  failureRate: number; // 0-1
  successRate: number; // 0-1
  failureRateLabel: string;
  successRateLabel: string;
}

export interface TimeOverlapMetadata {
  overlaps: boolean;
  overlapSeconds: number;
  gapSeconds: number | null;
  overlapStart: string | null;
  overlapEnd: string | null;
  label: string;
}

export interface OverlappingMetadata {
  timeWindow: TimeOverlapMetadata;
  sharedAccounts: string[];
  leftOnlyAccounts: string[];
  rightOnlyAccounts: string[];
  sharedSources: string[];
  sharedRuleIds: string[];
  leftRates: RateSummary;
  rightRates: RateSummary;
  accountCountDelta: number; // left - right
  failureRateDelta: number; // left - right (-1 to 1)
  successRateDelta: number; // left - right (-1 to 1)
}

export interface CaseComparison {
  left: InvestigationCase;
  right: InvestigationCase;
  overlap: OverlappingMetadata;
  differences: string[];
  dimensions: ComparisonDimension[];
}

export type CompareByIdResult =
  | { ok: true; comparison: CaseComparison }
  | { ok: false; error: string };

const pctLabel = (ratio: number): string => `${(ratio * 100).toFixed(1)}%`;

function computeRates(c: InvestigationCase): RateSummary {
  const attempts = c.counts.loginAttempts;
  const failures = c.counts.failures;
  const successes = c.counts.successes;
  const denom = attempts > 0 ? attempts : failures + successes;
  const failureRate = denom > 0 ? Math.min(1, failures / denom) : 0;
  const successRate = denom > 0 ? Math.min(1, successes / denom) : 0;
  return {
    attempts,
    failures,
    successes,
    failureRate,
    successRate,
    failureRateLabel: pctLabel(failureRate),
    successRateLabel: pctLabel(successRate),
  };
}

function computeTimeOverlap(a: InvestigationCase, b: InvestigationCase): TimeOverlapMetadata {
  const aStart = a.timeWindow.start ? Date.parse(a.timeWindow.start) : NaN;
  const aEnd = a.timeWindow.end ? Date.parse(a.timeWindow.end) : aStart;
  const bStart = b.timeWindow.start ? Date.parse(b.timeWindow.start) : NaN;
  const bEnd = b.timeWindow.end ? Date.parse(b.timeWindow.end) : bStart;

  if ([aStart, aEnd, bStart, bEnd].some((t) => Number.isNaN(t))) {
    return {
      overlaps: false,
      overlapSeconds: 0,
      gapSeconds: null,
      overlapStart: null,
      overlapEnd: null,
      label: 'Time overlap unavailable (missing timestamp on one or both cases)',
    };
  }

  const startMax = Math.max(aStart, bStart);
  const endMin = Math.min(aEnd, bEnd);

  if (startMax <= endMin) {
    const overlapSeconds = Math.max(0, Math.round((endMin - startMax) / 1000));
    const overlapStart = new Date(startMax).toISOString();
    const overlapEnd = new Date(endMin).toISOString();
    return {
      overlaps: true,
      overlapSeconds,
      gapSeconds: 0,
      overlapStart,
      overlapEnd,
      label:
        overlapSeconds > 0
          ? `Overlapping windows (${formatDuration(overlapSeconds)} overlap starting ${formatReadableTimestamp(overlapStart)})`
          : `Concurrent timestamp (${formatReadableTimestamp(overlapStart)})`,
    };
  }

  const gapSeconds = Math.round((startMax - endMin) / 1000);
  return {
    overlaps: false,
    overlapSeconds: 0,
    gapSeconds,
    overlapStart: null,
    overlapEnd: null,
    label: `Non-overlapping windows (${formatDuration(gapSeconds)} apart)`,
  };
}

export function extractOverlappingMetadata(a: InvestigationCase, b: InvestigationCase): OverlappingMetadata {
  const bAccounts = new Set(b.affectedAccounts);
  const aAccounts = new Set(a.affectedAccounts);
  const sharedAccounts = a.affectedAccounts.filter((acct) => bAccounts.has(acct));
  const leftOnlyAccounts = a.affectedAccounts.filter((acct) => !bAccounts.has(acct));
  const rightOnlyAccounts = b.affectedAccounts.filter((acct) => !aAccounts.has(acct));

  const sharedSources = a.sourceIp && a.sourceIp === b.sourceIp ? [a.sourceIp] : [];

  const bRules = new Set(b.rules.map((r) => r.ruleId));
  const sharedRuleIds = a.rules.map((r) => r.ruleId).filter((id) => bRules.has(id));

  const leftRates = computeRates(a);
  const rightRates = computeRates(b);

  return {
    timeWindow: computeTimeOverlap(a, b),
    sharedAccounts,
    leftOnlyAccounts,
    rightOnlyAccounts,
    sharedSources,
    sharedRuleIds,
    leftRates,
    rightRates,
    accountCountDelta: a.counts.distinctAccounts - b.counts.distinctAccounts,
    failureRateDelta: Math.round((leftRates.failureRate - rightRates.failureRate) * 1000) / 1000,
    successRateDelta: Math.round((leftRates.successRate - rightRates.successRate) * 1000) / 1000,
  };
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

export function explainComparison(
  a: InvestigationCase,
  b: InvestigationCase,
  overlap: OverlappingMetadata = extractOverlappingMetadata(a, b),
): string[] {
  const notes: string[] = [];

  // 1. Account targeting breadth vs concentration & overlap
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

  // 2. Failure & success rates + post-failure compromise
  const aCompromise = a.rules.some((r) => r.ruleId === 'SSH-003');
  const bCompromise = b.rules.some((r) => r.ruleId === 'SSH-003');
  if (aCompromise !== bCompromise) {
    const comp = aCompromise ? a : b;
    const other = comp === a ? b : a;
    const compRates = comp === a ? overlap.leftRates : overlap.rightRates;
    const otherRates = other === a ? overlap.leftRates : overlap.rightRates;
    const compEvt = comp.successAfterFailureEventIds[0] ? ` (${comp.successAfterFailureEventIds[0]})` : '';
    notes.push(
      `${comp.id} had a ${compRates.failureRateLabel} failure rate and logged a successful login after crossing the failure threshold${compEvt} (probable compromise), whereas ${other.id} had a ${otherRates.failureRateLabel} failure rate / ${otherRates.successRateLabel} success rate with ${other.rules.length === 0 ? 'no attack rule match' : 'no post-threshold compromise'}.`,
    );
  } else if (
    overlap.leftRates.failureRateLabel !== overlap.rightRates.failureRateLabel ||
    a.counts.failures !== b.counts.failures
  ) {
    notes.push(
      `${a.id} recorded a ${overlap.leftRates.failureRateLabel} failure rate (${a.counts.failures} failed / ${a.counts.successes} succeeded), while ${b.id} recorded a ${overlap.rightRates.failureRateLabel} failure rate (${b.counts.failures} failed / ${b.counts.successes} succeeded).`,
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

  // 4. Time window overlap & attempt pace
  const rateA = attemptRatePerMin(a);
  const rateB = attemptRatePerMin(b);
  const paceNote =
    rateA !== null && rateB !== null && Math.abs(rateA - rateB) >= 1
      ? ` Attempt pace: ${a.id} ~${rateA}/min vs ${b.id} ~${rateB}/min.`
      : '';
  const sharedAccountNote =
    overlap.sharedAccounts.length > 0
      ? ` Shared accounts: ${overlap.sharedAccounts.join(', ')}.`
      : ' No overlapping accounts between the two cases.';
  notes.push(`${overlap.timeWindow.label}.${paceNote}${sharedAccountNote}`);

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
  const overlap = extractOverlappingMetadata(left, right);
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
      leftEventIds:
        left.eventIds.length > 0
          ? [left.eventIds[0], left.eventIds[left.eventIds.length - 1]].filter((v, i, arr) => arr.indexOf(v) === i)
          : [],
      rightEventIds:
        right.eventIds.length > 0
          ? [right.eventIds[0], right.eventIds[right.eventIds.length - 1]].filter((v, i, arr) => arr.indexOf(v) === i)
          : [],
    },
    {
      key: 'accounts_sources',
      label: 'Accounts & sources involved',
      leftSummary: summarizeAccounts(left),
      rightSummary: summarizeAccounts(right),
      leftDetail: `Log format: ${left.format.toUpperCase()}${overlap.sharedAccounts.length ? ` · Shared: ${overlap.sharedAccounts.join(', ')}` : ' · No shared accounts'}`,
      rightDetail: `Log format: ${right.format.toUpperCase()}${overlap.sharedSources.length ? ` · Same source IP` : ' · Distinct source IP'}`,
      leftEventIds: left.eventIds.slice(0, 6),
      rightEventIds: right.eventIds.slice(0, 6),
    },
    {
      key: 'failures_successes',
      label: 'Failures & subsequent successful logins',
      leftSummary: `${left.counts.failures} failed (${overlap.leftRates.failureRateLabel}) · ${left.counts.successes} succeeded (${overlap.leftRates.successRateLabel})`,
      rightSummary: `${right.counts.failures} failed (${overlap.rightRates.failureRateLabel}) · ${right.counts.successes} succeeded (${overlap.rightRates.successRateLabel})`,
      leftDetail:
        left.successAfterFailureEventIds.length > 0
          ? `${left.counts.successAfterFailure} login after failure: ${left.successAfterFailureEventIds.join(', ')}`
          : 'No successful login occurred after a failure.',
      rightDetail:
        right.successAfterFailureEventIds.length > 0
          ? `${right.counts.successAfterFailure} login after failure: ${right.successAfterFailureEventIds.join(', ')}`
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
    overlap,
    differences: explainComparison(left, right, overlap),
    dimensions,
  };
}

function findCaseByIdentifier(identifier: string, cases: InvestigationCase[]): InvestigationCase | undefined {
  const needle = identifier.trim();
  if (!needle) return undefined;
  return cases.find((c) => c.id === needle || c.caseKey === needle || c.id.toLowerCase() === needle.toLowerCase());
}

/**
 * Resolve two incident/window identifiers (either display ID like "INC-01" / "BEN-01"
 * or deterministic `caseKey`), extract overlapping metadata (time windows, account counts,
 * failure/success rates, shared rules), and generate a comparative analysis.
 */
export function compareIncidentsById(
  leftId: string,
  rightId: string,
  cases: InvestigationCase[],
): CompareByIdResult {
  const left = findCaseByIdentifier(leftId, cases);
  if (!left) {
    return { ok: false, error: `Case "${leftId}" was not found in the active dataset.` };
  }
  const right = findCaseByIdentifier(rightId, cases);
  if (!right) {
    return { ok: false, error: `Case "${rightId}" was not found in the active dataset.` };
  }
  if (left.caseKey === right.caseKey) {
    return { ok: false, error: `Select two distinct cases to compare (${left.id} was selected for both sides).` };
  }
  return { ok: true, comparison: compareInvestigations(left, right) };
}
