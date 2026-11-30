export type LogFormat = 'apache' | 'ssh' | 'unknown';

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

export interface SkippedLine {
  lineNo: number;
  text: string; // at most 200 chars, invisible characters escaped
  reason: string;
}

/** inputLines = blankLines + parsed.apache + parsed.ssh + skipped */
export interface ImportReport {
  inputLines: number;
  blankLines: number;
  parsed: { apache: number; ssh: number };
  skipped: number;
  skippedByReason: Record<string, number>;
  unreadableTimestamp: number;
  truncatedLines: number;
  repeatedLines: number;
  skippedPreview: SkippedLine[]; // raw upload text: memory only, never persisted or sent on
}

export interface AnalysisResult {
  events: DetectionEvent[];
  summary: AnalysisSummary;
  importReport?: ImportReport; // absent on sessions saved by earlier versions
}

export type FusionMode = 'hybrid' | 'rules' | 'anomaly';
