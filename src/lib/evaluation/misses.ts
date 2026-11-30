import type { DetectionEvent, Severity } from '@/lib/detection/types';

export interface MissExample {
  lineNo: number;
  line: string;
  expectedCategory: string;
  observedSeverity: Severity;
  observedRuleIds: string[];
}

/** The first missed attack line of each expected category, in line order. */
export function firstMissPerCategory(events: DetectionEvent[], labels: { isAttack: boolean; category: string }[]): MissExample[] {
  const found = new Map<string, MissExample>();
  for (const e of [...events].sort((a, b) => a.log.lineNo - b.log.lineNo)) {
    const label = labels[e.log.lineNo - 1];
    if (!label.isAttack || e.isThreat || found.has(label.category)) continue;
    found.set(label.category, {
      lineNo: e.log.lineNo,
      line: e.log.raw,
      expectedCategory: label.category,
      observedSeverity: e.severity,
      observedRuleIds: e.rule.matches.map((m) => m.ruleId),
    });
  }
  return [...found.values()];
}
