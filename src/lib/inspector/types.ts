export type InspectMode = 'auto' | 'url' | 'message' | 'command';
export type DetectedMode = 'url' | 'message' | 'command';
export type Verdict = 'Safe' | 'Suspicious' | 'Dangerous';

export interface RedFlag {
  title: string;
  evidence: string;
  plainEnglishWhy: string;
  severity: 'low' | 'medium' | 'high';
}

export interface InspectResult {
  mode: DetectedMode;
  verdict: Verdict;
  riskScore: number;
  threatCategory: string;
  redFlags: RedFlag[];
  whatToDoNow: string[];
  howToPreventNextTime: string[];
  latencyMs: number;
  engine: 'offline' | 'gemini' | 'groq';
  model?: string;
  fallbackReason?: string;
}

export type Category =
  | 'ClickFix Malicious Command'
  | 'Destructive Command'
  | 'MFA Code Theft'
  | 'Invoice / Payment Fraud'
  | 'Callback Phishing'
  | 'Credential Phishing URL'
  | 'Malicious Command'
  | 'Suspicious Link'
  | 'Delivery / Customs Fee Scam'
  | 'Phishing Message';

/** Internal flag: a RedFlag plus the threat category it points to and an optional weight override. */
export interface Flag extends RedFlag {
  cat: Category;
  w?: number;
  /** Extra first line for whatToDoNow when this flag is present. */
  now?: string;
}

export const MAX_INPUT = 20_000;

export const clip = (s: string, n = 120): string => {
  let out = '';
  for (let i = 0; i < s.length && out.length < n; i++) {
    const c = s.charCodeAt(i);
    out += c < 32 || c === 127 ? ' ' : s[i];
  }
  return out;
};

export const flag = (cat: Category, severity: RedFlag['severity'], title: string, evidence: string, plainEnglishWhy: string, w?: number, now?: string): Flag => ({
  cat,
  severity,
  title,
  evidence: clip(evidence),
  plainEnglishWhy,
  ...(w ? { w } : {}),
  ...(now ? { now } : {}),
});
