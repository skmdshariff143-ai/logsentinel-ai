export type LogFormat = 'apache' | 'ssh' | 'json' | 'unknown';

export interface ParsedLog {
  id: number;
  lineNo: number;
  raw: string;
  format: LogFormat;
  timestamp: string | null; // ISO
  ip: string | null;
  method?: string;
  path?: string;
  protocol?: string;
  status?: number;
  bytes?: number;
  referrer?: string;
  userAgent?: string;
  message?: string; // JSON logs: the human-readable log message
  level?: string; // JSON logs: normalised level name (info, warn, error, ...)
  sshEvent?: 'failed_password' | 'invalid_user' | 'accepted' | 'disconnect' | 'other';
  username?: string;
  port?: number;
}

export type AttackCategory =
  | 'SQL Injection'
  | 'Cross-Site Scripting'
  | 'Path Traversal'
  | 'Command Injection'
  | 'Brute Force'
  | 'Credential Stuffing'
  | 'SSRF'
  | 'JWT Abuse'
  | 'Vulnerability Scanner'
  | 'Anomalous Behavior'
  | 'Benign';

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Benign';

export interface RuleMatch {
  ruleId: string;
  category: AttackCategory;
  description: string;
  confidence: number;
}

export interface RuleResult {
  matches: RuleMatch[];
  category: AttackCategory;
  confidence: number; // 0-100
}

export interface AnomalyResult {
  score: number; // 0-100
  triggers: string[];
  /** Signals that contributed to the score; lets fusion tell entropy/length-only evidence from corroborated evidence. */
  drivers?: ('entropy' | 'length' | 'burst' | 'errorRate' | 'enumeration')[];
  features: {
    entropy: number;
    burstRate: number;
    errorRatio: number;
    uniqueEndpointRatio: number;
    lengthZScore: number;
  };
}

export interface DetectionEvent {
  id: number;
  log: ParsedLog;
  rule: RuleResult;
  anomaly: AnomalyResult;
  riskScore: number;
  severity: Severity;
  category: AttackCategory;
  isThreat: boolean;
}

export interface AnalysisSummary {
  total: number;
  threats: number;
  threatRate: number; // 0-1
  critical: number;
  high: number;
  medium: number;
  low: number;
  benign: number;
  latencyMs: number;
  format: LogFormat;
  byCategory: Record<string, number>;
  topIps: { ip: string; count: number; maxRisk: number }[];
  timeline: { bucket: string; attacks: number; benign: number }[];
}

export interface AnalysisResult {
  events: DetectionEvent[];
  summary: AnalysisSummary;
}

export type FusionMode = 'hybrid' | 'rules' | 'anomaly';
