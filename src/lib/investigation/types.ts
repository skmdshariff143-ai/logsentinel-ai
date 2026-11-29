import type { AttackCategory, DetectionEvent, LogFormat, Severity } from '@/lib/detection/types';

export type InvestigationStatus = 'New' | 'Investigating' | 'Closed';

export type InvestigationDisposition =
  | 'Unreviewed'
  | 'Confirmed malicious'
  | 'Needs further review'
  | 'Expected activity'
  | 'False positive';

export const INVESTIGATION_STATUSES: InvestigationStatus[] = ['New', 'Investigating', 'Closed'];

export const INVESTIGATION_DISPOSITIONS: InvestigationDisposition[] = [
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
