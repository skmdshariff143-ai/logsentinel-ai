import type { DetectionEvent, Severity } from '@/lib/detection/types';
import { formatEventId } from './eventId';
import type { InvestigationBuildResult, InvestigationCase } from './types';

export interface RawView {
  q: string;
  sev: Severity | 'all';
  flaggedOnly: boolean;
  page: number;
}
export const DEFAULT_RAW_VIEW: RawView = { q: '', sev: 'all', flaggedOnly: false, page: 0 };

export interface QueueView {
  q: string;
  allBenign: boolean;
}
export const DEFAULT_QUEUE_VIEW: QueueView = { q: '', allBenign: false };

const includes = (values: (string | null | undefined)[], needle: string) => values.some((v) => v?.toLowerCase().includes(needle));

/** Matching events, highest risk first (ties keep log order). */
export function filterEvents(events: DetectionEvent[], { q, sev, flaggedOnly }: Omit<RawView, 'page'>): DetectionEvent[] {
  const needle = q.trim().toLowerCase();
  return events
    .filter(
      (e) =>
        (!flaggedOnly || e.isThreat) &&
        (sev === 'all' || e.severity === sev) &&
        (!needle ||
          includes([e.log.ip, e.log.username, e.log.path, e.log.raw, formatEventId(e.log.lineNo), ...e.rule.matches.map((m) => m.ruleId)], needle)),
    )
    .sort((a, b) => b.riskScore - a.riskScore);
}

export function filterCases(cases: InvestigationCase[], q: string): InvestigationCase[] {
  const needle = q.trim().toLowerCase();
  if (!needle) return cases;
  return cases.filter((c) => includes([c.id, c.sourceIp, ...c.affectedAccounts, ...c.rules.map((r) => r.ruleId), ...c.eventIds], needle));
}

/** Two different cases (top incident against a benign window when possible), or an empty pair. */
export function defaultComparePair({ incidents, benignWindows, allCases }: InvestigationBuildResult): [string, string] {
  const left = (incidents[0] ?? allCases[0])?.caseKey;
  const right = [benignWindows[0], incidents[1], ...allCases].find((c) => c && c.caseKey !== left)?.caseKey;
  return left && right ? [left, right] : ['', ''];
}
