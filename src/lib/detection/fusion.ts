import type { AnomalyResult, AttackCategory, FusionMode, RuleResult, Severity } from './types';

export const THREAT_THRESHOLD = 40;
/** Anomaly evidence alone can never exceed Medium. */
export const ANOMALY_ONLY_CAP = 64;

export function severityFor(risk: number): Severity {
  return risk >= 85 ? 'Critical' : risk >= 65 ? 'High' : risk >= 40 ? 'Medium' : risk >= 20 ? 'Low' : 'Benign';
}

export interface Fused {
  riskScore: number;
  severity: Severity;
  category: AttackCategory;
  isThreat: boolean;
}

export function fuse(rule: RuleResult, anomaly: AnomalyResult, mode: FusionMode = 'hybrid'): Fused {
  const useRule = mode !== 'anomaly' && rule.matches.length > 0;
  const useAnomaly = mode !== 'rules';
  const anomalyRisk = useAnomaly ? Math.min(ANOMALY_ONLY_CAP, anomaly.score) : 0;
  const risk = useRule ? Math.min(100, Math.round(rule.confidence + (useAnomaly ? anomaly.score * 0.1 : 0))) : anomalyRisk;
  const isThreat = risk >= THREAT_THRESHOLD;
  const category: AttackCategory = useRule ? rule.category : isThreat ? 'Anomalous Behavior' : 'Benign';
  return { riskScore: risk, severity: severityFor(risk), category, isThreat };
}
