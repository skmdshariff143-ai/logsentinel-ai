import type { AttackCategory, Severity } from '../detection/types';

export interface PlaybookInput {
  category: AttackCategory;
  ip: string | null;
  severity: Severity;
  riskScore: number;
  path?: string;
  username?: string;
  ruleIds?: string[];
  triggers?: string[];
  raw?: string;
}

export interface Playbook {
  attack_category: string;
  mitre_tactic: string;
  mitre_technique_id: string;
  mitre_technique_name: string;
  severity: string;
  confidence_score: number; // 0-100
  plain_english_explanation: string;
  containment_commands: string[];
  long_term_hardening: string[];
}

export interface PlaybookResponse {
  playbook: Playbook;
  engine: 'gemini' | 'groq' | 'offline';
  model?: string;
  fallbackReason?: string;
}

export type Provider = 'auto' | 'gemini' | 'groq' | 'offline';
