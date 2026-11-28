import { fuse } from "@/lib/detection/fusion";
import type { AnalysisResult, AnalysisSummary, DetectionEvent, LogFormat, RuleMatch } from "@/lib/detection/types";
import type { CustomRule, RuleSeverity } from "./types";

const MAX_FIELD = 8000;
const CONFIDENCE: Record<RuleSeverity, number> = { Critical: 95, High: 80, Medium: 60, Low: 40 };

function field(e: DetectionEvent, target: CustomRule["target"]): string | undefined {
  const l = e.log;
  const v = target === "path" ? l.path : target === "userAgent" ? l.userAgent : target === "message" ? (l.message ?? l.raw) : l.raw;
  return v?.slice(0, MAX_FIELD);
}

export function applyCustomRules(events: DetectionEvent[], rules: CustomRule[]): DetectionEvent[] {
  const compiled = rules.flatMap((r) => {
    if (!r.enabled) return [];
    try {
      return [{ r, re: new RegExp(r.pattern, r.flags) }];
    } catch {
      return [];
    }
  });
  if (!compiled.length) return events;
  return events.map((e) => {
    const added: RuleMatch[] = [];
    for (const { r, re } of compiled) {
      const v = field(e, r.target);
      if (v !== undefined && re.test(v)) {
        added.push({ ruleId: `CUSTOM-${r.id.slice(0, 6)}`, category: r.category, description: r.name, confidence: CONFIDENCE[r.severity] });
      }
    }
    if (!added.length) return e;
    const matches = [...e.rule.matches, ...added];
    const best = matches.reduce((a, b) => (b.confidence > a.confidence ? b : a));
    const rule = { matches, category: best.category, confidence: best.confidence };
    return { ...e, rule, ...fuse(rule, e.anomaly) };
  });
}

/** Re-counts the existing timeline buckets so the chart follows the new threat flags. */
function retimeline(base: AnalysisSummary["timeline"], events: DetectionEvent[]): AnalysisSummary["timeline"] {
  if (!base.length) return base;
  const start = Date.parse(base[0].bucket);
  const size = base.length > 1 ? Date.parse(base[1].bucket) - start : 0;
  const rows = base.map((b) => ({ bucket: b.bucket, attacks: 0, benign: 0 }));
  for (const e of events) {
    const t = e.log.timestamp ? Date.parse(e.log.timestamp) : NaN;
    if (Number.isNaN(t) || t < start) continue;
    const i = size > 0 ? Math.floor((t - start) / size) : 0;
    if (i >= rows.length) continue;
    rows[i][e.isThreat ? "attacks" : "benign"]++;
  }
  return rows;
}

export function summarize(events: DetectionEvent[], latencyMs: number, format: LogFormat, baseTimeline: AnalysisSummary["timeline"] = []): AnalysisSummary {
  const sev = { Critical: 0, High: 0, Medium: 0, Low: 0, Benign: 0 };
  const byCategory: Record<string, number> = {};
  const ips = new Map<string, { ip: string; count: number; maxRisk: number }>();
  let threats = 0;
  for (const e of events) {
    sev[e.severity]++;
    if (!e.isThreat) continue;
    threats++;
    byCategory[e.category] = (byCategory[e.category] ?? 0) + 1;
    if (e.log.ip) {
      const r = ips.get(e.log.ip) ?? { ip: e.log.ip, count: 0, maxRisk: 0 };
      r.count++;
      r.maxRisk = Math.max(r.maxRisk, e.riskScore);
      ips.set(e.log.ip, r);
    }
  }
  return {
    total: events.length,
    threats,
    threatRate: events.length ? threats / events.length : 0,
    critical: sev.Critical,
    high: sev.High,
    medium: sev.Medium,
    low: sev.Low,
    benign: sev.Benign,
    latencyMs,
    format,
    byCategory,
    topIps: [...ips.values()].sort((a, b) => b.count - a.count || b.maxRisk - a.maxRisk).slice(0, 10),
    timeline: retimeline(baseTimeline, events),
  };
}

export function applyToResult(r: AnalysisResult, rules: CustomRule[]): AnalysisResult {
  const events = applyCustomRules(r.events, rules);
  return events === r.events ? r : { events, summary: summarize(events, r.summary.latencyMs, r.summary.format, r.summary.timeline) };
}
