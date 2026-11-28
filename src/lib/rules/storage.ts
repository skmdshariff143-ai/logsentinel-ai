import { RULE_CATEGORIES, RULE_SEVERITIES, RULE_TARGETS, type CustomRule } from "./types";
import { validatePattern } from "./validate";

export const RULES_KEY = "logsentinel.customRules";

export function isRule(r: unknown): r is CustomRule {
  const o = r as Record<string, unknown> | null;
  return (
    !!o &&
    typeof o === "object" &&
    typeof o.id === "string" &&
    o.id.length > 0 &&
    typeof o.name === "string" &&
    typeof o.pattern === "string" &&
    (o.flags === "i" || o.flags === "") &&
    RULE_TARGETS.includes(o.target as never) &&
    RULE_CATEGORIES.includes(o.category as never) &&
    RULE_SEVERITIES.includes(o.severity as never) &&
    typeof o.enabled === "boolean" &&
    typeof o.createdAt === "string" &&
    validatePattern(o.pattern, o.flags).ok
  );
}

export function loadRules(): CustomRule[] {
  try {
    const v = JSON.parse(localStorage.getItem(RULES_KEY) ?? "[]");
    return Array.isArray(v) ? v.filter(isRule) : [];
  } catch {
    return [];
  }
}

export function saveRules(rules: CustomRule[]): void {
  try {
    localStorage.setItem(RULES_KEY, JSON.stringify(rules));
  } catch {
    /* storage full or blocked: rules stay in memory for this session */
  }
}
