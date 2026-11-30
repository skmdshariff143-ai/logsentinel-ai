export type Outcome = 'success' | 'failure';

export interface AuthEvent {
  id: string;
  /** Normalized UTC ISO timestamp. */
  ts: string;
  tsMs: number;
  /** Trimmed, lowercased. */
  user: string;
  srcIp: string | null;
  outcome: Outcome;
  method?: string;
  host?: string;
  lineNo: number;
}

export interface ImportRejection {
  lineNo: number;
  reason: string;
}

export interface ImportReport {
  total: number;
  accepted: number;
  rejected: number;
  duplicates: number;
  /** First 20 rejections only; `rejected` is the exact count. */
  rejections: ImportRejection[];
  warnings: { missingIp: number; generatedId: number; outOfOrder: number };
}

export interface ParseOptions {
  /** Ids already stored; matching lines are counted as duplicates. */
  existingIds?: Iterable<string>;
}

export interface ParseResult {
  events: AuthEvent[];
  report: ImportReport;
}

export type RuleId = 'user-failures' | 'source-spray';

export interface InvestigationConfig {
  windowMs: number;
  userFailureThreshold: number;
  sprayDistinctAccounts: number;
  successLinkMs: number;
  minHistoryEvents: number;
}

export interface SuccessLink {
  eventId: string;
  user: string;
  srcIp: string | null;
  ts: string;
  minutesAfterLastFailure: number;
  reason: string;
}

export interface RuleHit {
  rule: RuleId;
  /** Account (user-failures) or source address (source-spray). */
  entity: string;
  threshold: number;
  windowMs: number;
  /** Failure events (user-failures) or distinct accounts (source-spray). */
  observed: number;
  eventIds: string[];
  firstTs: string;
  lastTs: string;
  firstMs: number;
  lastMs: number;
  users: string[];
  sources: string[];
  successLinks: SuccessLink[];
  text: string;
}

export interface Incident {
  id: string;
  title: string;
  entities: { users: string[]; sources: string[] };
  start: string;
  end: string;
  startMs: number;
  endMs: number;
  hits: RuleHit[];
  successLinks: SuccessLink[];
  /** All contributing event ids including linked successes, ordered by time. */
  eventIds: string[];
  ruleSignals: RuleId[];
}

export type AnomalyFeature = 'failureCount' | 'distinctAccounts' | 'failureRate' | 'loginHour';

export interface AnomalyObservation {
  feature: AnomalyFeature;
  entity: string;
  observed: number;
  baselineMean: number;
  baselineStd: number;
  z: number;
  text: string;
}

export interface AnomalyAssessment {
  status: 'ok' | 'insufficient-history';
  /** Unusualness index 0..100, never a probability. Null when history is insufficient. */
  score: number | null;
  historyEvents: number;
  historyDays: number;
  observations: AnomalyObservation[];
  note: string;
}

export type PriorityLabel = 'High' | 'Medium' | 'Low';

export interface Priority {
  rulePoints: number;
  anomalyScore: number | null;
  anomalyAdjustment: number | null;
  final: number;
  label: PriorityLabel;
  explanation: string[];
}

export interface ScoredIncident extends Incident {
  anomaly: AnomalyAssessment;
  priority: Priority;
  context: string[];
}

export interface InvestigationStats {
  events: number;
  hits: number;
  incidents: number;
  byLabel: Record<PriorityLabel, number>;
}

export interface InvestigationResult {
  incidents: ScoredIncident[];
  config: InvestigationConfig;
  stats: InvestigationStats;
}
