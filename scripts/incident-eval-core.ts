import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { analyzeLogs } from '../src/lib/detection';
import { buildInvestigations } from '../src/lib/investigation/builder';
import { formatEventId } from '../src/lib/investigation/eventId';
import type { Expected, GroundTruth, TruthRelationship } from './incident-fixtures';

export type Outcome = 'TP' | 'FP' | 'FN' | 'correct-non-link' | 'correct-uncertain' | 'status-mismatch';
type Observed = Expected;

export interface Row {
  account: string;
  sourceIp: string;
  expected: Expected;
  expectedFailureEventIds: string[];
  expectedSuccessEventId: string;
  observed: { status: Observed | 'none'; failureEventIds: string[]; successEventId: string; text: string };
  outcome: Outcome;
  old: { status: 'linked' | 'not-linked'; outcome: Outcome };
}

export interface Totals {
  TP: number;
  FP: number;
  FN: number;
  correctNonLink: number;
  correctUncertain: number;
  statusMismatch: number;
}

export interface ReviewCheck {
  sourceIp: string;
  expectedRuleIds: string[];
  incidentRaised: boolean;
  observedRuleIds: string[];
  linkedLogins: number;
  passed: boolean;
}

export interface CaseResult {
  id: string;
  title: string;
  rows: Row[];
  unexpectedLinked: { sourceIp: string; successEventId: string }[];
  oldUnexpectedLinked: string[];
  review?: ReviewCheck;
}

export interface IncidentEvalResult {
  cases: CaseResult[];
  totals: { new: Totals; old: Totals };
  review: { checked: number; passed: number };
}

function outcome(truth: Expected, status: Observed | 'none', exact: boolean): Outcome {
  const s: Observed = status === 'none' ? 'not-linked' : status;
  if (truth === 'linked') return s === 'linked' ? (exact ? 'TP' : 'FP') : 'FN';
  if (s === 'linked') return 'FP';
  if (s === truth) return truth === 'uncertain' ? 'correct-uncertain' : 'correct-non-link';
  return 'status-mismatch';
}

const zero = (): Totals => ({ TP: 0, FP: 0, FN: 0, correctNonLink: 0, correctUncertain: 0, statusMismatch: 0 });

function add(t: Totals, o: Outcome): void {
  if (o === 'TP' || o === 'FP' || o === 'FN') t[o]++;
  else if (o === 'correct-non-link') t.correctNonLink++;
  else if (o === 'correct-uncertain') t.correctUncertain++;
  else t.statusMismatch++;
}

const sameIds = (a: string[], b: string[]): boolean => a.length === b.length && [...a].sort().every((x, i) => x === [...b].sort()[i]);

export function runIncidentEval(dir: string): IncidentEvalResult {
  const truth: GroundTruth = JSON.parse(readFileSync(join(dir, 'ground-truth.json'), 'utf8'));
  const totals = { new: zero(), old: zero() };
  const cases: CaseResult[] = [];
  let reviewChecked = 0;
  let reviewPassed = 0;

  for (const tc of truth.cases) {
    const text = readFileSync(join(dir, tc.logFile), 'utf8');
    const analysis = analyzeLogs(text, { referenceYear: truth.referenceYear });
    const { allCases } = buildInvestigations(analysis, { datasetSource: tc.logFile, isSynthetic: true });
    const links = allCases.flatMap((c) => c.loginLinks);
    const oldLinked = new Set(
      analysis.events.filter((e) => e.rule.matches.some((m) => m.ruleId === 'SSH-003')).map((e) => formatEventId(e.log.lineNo)),
    );

    const rows = tc.relationships.map((r: TruthRelationship): Row => {
      const link = links.find((l) => l.sourceIp === r.sourceIp && l.successEventId === r.expectedSuccessEventId);
      const status = link?.status ?? 'none';
      const exact = !!link && link.account === r.account && sameIds(link.failureEventIds, r.expectedFailureEventIds);
      const oldStatus = oldLinked.has(r.expectedSuccessEventId) ? 'linked' : 'not-linked';
      const row: Row = {
        account: r.account,
        sourceIp: r.sourceIp,
        expected: r.expected,
        expectedFailureEventIds: r.expectedFailureEventIds,
        expectedSuccessEventId: r.expectedSuccessEventId,
        observed: { status, failureEventIds: link?.failureEventIds ?? [], successEventId: r.expectedSuccessEventId, text: link?.observed ?? 'no relationship produced' },
        outcome: outcome(r.expected, status, exact),
        old: { status: oldStatus, outcome: outcome(r.expected, oldStatus, true) },
      };
      add(totals.new, row.outcome);
      add(totals.old, row.old.outcome);
      return row;
    });

    const expectedSuccess = new Set(tc.relationships.map((r) => r.expectedSuccessEventId));
    const unexpectedLinked = links
      .filter((l) => l.status === 'linked' && !expectedSuccess.has(l.successEventId))
      .map((l) => ({ sourceIp: l.sourceIp, successEventId: l.successEventId }));
    const oldUnexpectedLinked = [...oldLinked].filter((id) => !expectedSuccess.has(id));
    totals.new.FP += unexpectedLinked.length;
    totals.old.FP += oldUnexpectedLinked.length;

    let review: ReviewCheck | undefined;
    if (tc.reviewIncident) {
      const incident = allCases.find((c) => c.kind === 'incident' && c.sourceIp === tc.reviewIncident!.sourceIp);
      const observedRuleIds = incident?.rules.map((r) => r.ruleId) ?? [];
      const linkedLogins = (incident?.loginLinks ?? []).filter((l) => l.status === 'linked').length;
      const passed = !!incident && tc.reviewIncident.expectedRuleIds.every((id) => observedRuleIds.includes(id)) && linkedLogins === 0;
      review = { sourceIp: tc.reviewIncident.sourceIp, expectedRuleIds: tc.reviewIncident.expectedRuleIds, incidentRaised: !!incident, observedRuleIds, linkedLogins, passed };
      reviewChecked++;
      if (passed) reviewPassed++;
    }
    cases.push({ id: tc.id, title: tc.title, rows, unexpectedLinked, oldUnexpectedLinked, ...(review ? { review } : {}) });
  }
  return { cases, totals, review: { checked: reviewChecked, passed: reviewPassed } };
}
