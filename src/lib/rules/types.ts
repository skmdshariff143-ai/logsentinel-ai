import type { AttackCategory } from "@/lib/detection/types";

export type RuleTarget = "path" | "userAgent" | "message" | "raw";
export type RuleSeverity = "Critical" | "High" | "Medium" | "Low";

export interface CustomRule {
  id: string;
  name: string;
  pattern: string;
  flags: "i" | "";
  target: RuleTarget;
  category: AttackCategory;
  severity: RuleSeverity;
  enabled: boolean;
  createdAt: string;
}

export const RULE_TARGETS: RuleTarget[] = ["path", "userAgent", "message", "raw"];
export const RULE_SEVERITIES: RuleSeverity[] = ["Critical", "High", "Medium", "Low"];
/** Categories a custom rule may assign. */
export const RULE_CATEGORIES: AttackCategory[] = [
  "SQL Injection",
  "Cross-Site Scripting",
  "Path Traversal",
  "Command Injection",
  "SSRF",
  "JWT Abuse",
  "Brute Force",
  "Credential Stuffing",
  "Vulnerability Scanner",
  "Anomalous Behavior",
];
