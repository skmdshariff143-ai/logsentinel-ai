import { analyzeAnomalies } from './anomalyEngine';
import { fuse } from './fusion';
import { importLogs } from './parser';
import { buildIpContext, evaluateRules } from './ruleEngine';
import type { AnalysisResult, AnalysisSummary, DetectionEvent, FusionMode, LogFormat } from './types';

export type * from './types';
export { parseLogs } from './parser';

const MAX_BUCKETS = 60;
const WINDOW_MS = 30 * 24 * 3600 * 1000; // timestamps further than this from the median are ignored
const BUCKET_SIZES_MS = [1, 5, 10, 30, 60, 300, 600, 1800, 3600, 6 * 3600, 24 * 3600, 7 * 24 * 3600].map((s) => s * 1000);

function timeline(events: DetectionEvent[]): AnalysisSummary['timeline'] {
  const all = events.map((e) => (e.log.timestamp ? Date.parse(e.log.timestamp) : NaN));
  const sorted = all.filter((t) => !Number.isNaN(t)).sort((a, b) => a - b);
  if (!sorted.length) return [];
  const median = sorted[Math.floor(sorted.length / 2)];
  const ts = all.map((t) => (Math.abs(t - median) <= WINDOW_MS ? t : NaN));
  const valid = ts.filter((t) => !Number.isNaN(t));
  let min = Infinity;
  let max = -Infinity;
  for (const t of valid) {
    if (t < min) min = t;
    if (t > max) max = t;
  }
  const size = BUCKET_SIZES_MS.find((s) => (max - min) / s < MAX_BUCKETS) ?? BUCKET_SIZES_MS[BUCKET_SIZES_MS.length - 1];
  const start = Math.floor(min / size) * size;
  const buckets = new Map<number, { attacks: number; benign: number }>();
  events.forEach((e, i) => {
    if (Number.isNaN(ts[i])) return;
    const k = Math.floor((ts[i] - start) / size);
    const b = buckets.get(k) ?? { attacks: 0, benign: 0 };
    if (e.isThreat) b.attacks++;
    else b.benign++;
    buckets.set(k, b);
  });
  const last = Math.floor((max - start) / size);
  return Array.from({ length: last + 1 }, (_, k) => ({ bucket: new Date(start + k * size).toISOString(), ...(buckets.get(k) ?? { attacks: 0, benign: 0 }) }));
}

function summarize(events: DetectionEvent[], latencyMs: number): AnalysisSummary {
  const sev = { Critical: 0, High: 0, Medium: 0, Low: 0, Benign: 0 };
  const byCategory: Record<string, number> = {};
  const fmt: Record<string, number> = {};
  const ips = new Map<string, { ip: string; count: number; maxRisk: number }>();
  let threats = 0;
  for (const e of events) {
    sev[e.severity]++;
    fmt[e.log.format] = (fmt[e.log.format] ?? 0) + 1;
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
  const known = (['apache', 'ssh'] as const).filter((f) => fmt[f]).sort((a, b) => fmt[b] - fmt[a]);
  const format: LogFormat = known[0] ?? 'unknown';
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
    timeline: timeline(events),
  };
}

export function analyzeLogs(text: string, opts: { mode?: FusionMode; referenceYear?: number } = {}): AnalysisResult {
  const t0 = performance.now();
  const { logs, report } = importLogs(text, opts.referenceYear);
  const ctx = buildIpContext(logs);
  const anomalies = analyzeAnomalies(logs);
  const events: DetectionEvent[] = logs.map((log, i) => {
    const rule = evaluateRules(log, ctx);
    const f = fuse(rule, anomalies[i], opts.mode);
    return { id: log.id, log, rule, anomaly: anomalies[i], ...f };
  });
  return { events, summary: summarize(events, performance.now() - t0), importReport: report };
}
