import { formatEventId } from "@/lib/investigation/eventId";
import type { StoredScan } from "@/lib/storage/history";

export const utcIso = (s: string) => (Number.isNaN(Date.parse(s)) ? s : new Date(s).toISOString());

/** History keeps only the highest-risk flagged events, so every export says how many of the total it holds. */
export const historyScope = (scan: StoredScan) =>
  `${scan.flagged.length} of ${scan.summary.threats} flagged events stored in history`;

// Prefix formula triggers with a single quote, then quote/escape for CSV.
export function csvCell(v: unknown): string {
  let s = v == null ? "" : String(v);
  if (/^(\s*[=+\-@]|[\t\r\n])/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function flaggedToCsv(scan: StoredScan): string {
  const head = ["line", "timestamp", "ip", "severity", "category", "risk_score", "rule_ids", "anomaly_triggers", "path", "username", "raw", "event_id", "dataset", "scan_timestamp_utc", "export_scope"];
  const rows = scan.flagged.map((e) =>
    [
      e.log.lineNo,
      e.log.timestamp,
      e.log.ip,
      e.severity,
      e.category,
      e.riskScore,
      e.rule.matches.map((m) => m.ruleId).join(";"),
      e.anomaly.triggers.join(";"),
      e.log.path,
      e.log.username,
      e.log.raw,
      formatEventId(e.log.lineNo),
      scan.source,
      utcIso(scan.createdAt),
      historyScope(scan),
    ]
      .map(csvCell)
      .join(","),
  );
  return [head.join(","), ...rows].join("\r\n");
}

export function downloadBlob(name: string, data: BlobPart, type: string) {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export const safeName = (s: string) => s.replace(/[^\w.-]+/g, "_").slice(0, 60);
