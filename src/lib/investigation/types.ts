import type { AttackCategory, DetectionEvent, LogFormat, Severity } from '@/lib/detection/types';

export type InvestigationStatus = 'New' | 'Investigating' | 'Closed';

export type InvestigationDisposition = string;

export const INVESTIGATION_STATUSES: InvestigationStatus[] = ['New', 'Investigating', 'Closed'];

export const INVESTIGATION_DISPOSITIONS: string[] = [
  'Unreviewed',
  'Confirmed malicious',
  'Needs further review',
  'Expected activity',
  'False positive',
];

export interface InvestigationEvent {
  eventId: string;
  lineNo: number;
  timestamp: string | null;
  ip: string | null;
  username: string | null;
  sshEvent: DetectionEvent['log']['sshEvent'] | null;
  method: string | null;
  path: string | null;
  status: number | null;
  category: AttackCategory;
  severity: Severity;
  riskScore: number;
  isThreat: boolean;
  ruleIds: string[];
  anomalyScore: number;
  anomalyTriggers: string[];
  raw: string;
  sourceEvent: DetectionEvent;
}

export interface RuleEvidence {
  ruleId: string;
  category: AttackCategory;
  description: string;
  threshold: string;
  observedCount: number;
  maxConfidence: number;
  eventIds: string[];
}

export interface HistoricalBaseline {
  available: boolean;
  priorScanCount: number;
  sourceSeenInPriorScans: number;
  avgPriorThreatEvents: number | null;
  maxPriorRiskScore: number | null;
  note: string;
}

export type LoginLinkStatus = 'linked' | 'uncertain' | 'not-linked';

/** Relationship between one accepted SSH login and earlier failures from the same source. */
export interface LoginLink {
  status: LoginLinkStatus;
  account: string | null;
  sourceIp: string;
  /** Linked: failures inside the window. Not linked / uncertain: the failures the explanation refers to. */
  failureEventIds: string[];
  failureCount: number;
  successEventId: string;
  firstFailureAt: string | null;
  successAt: string | null;
  /** Seconds from the first in-window failure (linked) or most recent failure (outside window) to the success. */
  elapsedSeconds: number | null;
  windowSeconds: number;
  /** Plain-English statement of exactly what was seen; the single wording shown on every surface. */
  observed: string;
}

export interface InvestigationCounts {
  totalEvents: number;
  loginAttempts: number;
  failures: number;
  successes: number;
  successAfterFailure: number;
  distinctAccounts: number;
  distinctSources: number;
  threatEvents: number;
}

export interface InvestigationCase {
  caseKey: string;
  id: string;
  kind: 'incident' | 'benign';
  title: string;
  reason: string;
  priority: Severity;
  riskScore: number;
  category: AttackCategory;
  format: LogFormat;
  sourceIp: string;
  affectedAccounts: string[];
  primaryAccount: string | null;
  timeWindow: {
    start: string | null;
    end: string | null;
    durationSeconds: number | null;
    label: string;
  };
  counts: InvestigationCounts;
  rules: RuleEvidence[];
  anomaly: {
    maxScore: number;
    avgScore: number;
    triggers: string[];
    eventIds: string[];
  };
  baseline: HistoricalBaseline;
  events: InvestigationEvent[];
  eventIds: string[];
  failureEventIds: string[];
  successAfterFailureEventIds: string[];
  loginLinks: LoginLink[];
  /** Set when SSH-003 (source-level) fired but no same-account sequence was established. */
  legacyAssociation: string | null;
  datasetSource: string;
  isSynthetic: boolean;
}

export interface BriefObservation {
  statement: string;
  citations: string[];
}

export interface BriefCitationCheck {
  valid: boolean;
  verifiedEventIds: string[];
  verifiedMetrics: string[];
  rejectedEventIds: string[];
  strippedStatements: number;
}

export interface InvestigationBrief {
  mode: 'gemini' | 'local';
  label: string;
  model?: string;
  generatedAt: string;
  fallbackReason?: string;
  /** Present when the brief was built from account-and-window login links; absent on briefs saved by earlier versions. */
  linkBasis?: 'account-window';
  /** Present when observed facts were computed in code; earlier Gemini briefs let the model write them. */
  factsSource?: 'code';
  observedFacts: BriefObservation[];
  possibleInterpretation: BriefObservation[];
  missingEvidence: string[];
  nextManualCheck: string[];
  citationCheck: BriefCitationCheck;
}

export interface AnalystRecord {
  caseKey: string;
  status: InvestigationStatus;
  disposition: InvestigationDisposition;
  note: string;
  updatedAt: string;
  brief?: InvestigationBrief;
}

export interface InvestigationBuildResult {
  incidents: InvestigationCase[];
  benignWindows: InvestigationCase[];
  allCases: InvestigationCase[];
}
