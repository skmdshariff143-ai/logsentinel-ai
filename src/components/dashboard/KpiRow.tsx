import { Activity, FolderSearch, Gauge, ShieldCheck, Siren } from "lucide-react";
import type { AnalysisSummary } from "@/lib/detection/types";
import { pct } from "@/lib/client/theme";

// Every tile names its unit: events are single parsed log lines, investigations are the ranked
// cases built from them. latencyMs is one measurement around the whole parse + detect batch.
export default function KpiRow({
  summary,
  inputLines,
  investigations,
}: {
  summary: AnalysisSummary | null;
  inputLines?: number;
  investigations: { incidents: number; benign: number } | null;
}) {
  const s = summary;
  const waiting = "Awaiting scan";
  const items = [
    {
      label: "Parsed events",
      value: s ? s.total.toLocaleString() : "—",
      sub: s
        ? `${inputLines === undefined ? "Log lines analyzed" : `From ${inputLines.toLocaleString()} input lines`} · format: ${s.format}`
        : waiting,
      Icon: Activity,
      tone: "text-sky-400",
    },
    {
      label: "Flagged events",
      value: s ? s.threats.toLocaleString() : "—",
      sub: s ? `${pct(s.threatRate)} of parsed events` : waiting,
      Icon: ShieldCheck,
      tone: "text-amber-400",
    },
    {
      label: "Ranked investigations",
      value: s && investigations ? investigations.incidents.toLocaleString() : "—",
      sub:
        s && investigations
          ? `Cases grouped by source · ${investigations.benign} benign window${investigations.benign === 1 ? "" : "s"} kept for comparison`
          : waiting,
      Icon: FolderSearch,
      tone: "text-violet-300",
    },
    {
      label: "Critical / High events",
      value: s ? `${s.critical} / ${s.high}` : "—",
      sub: s ? "Event severity, not investigation priority" : waiting,
      Icon: Siren,
      tone: "text-rose-400",
    },
    {
      label: "Batch analysis time",
      value: s ? `${s.latencyMs.toFixed(1)} ms` : "—",
      sub: s ? `One parse + detect run over ${s.total.toLocaleString()} events` : waiting,
      Icon: Gauge,
      tone: "text-emerald-400",
    },
  ];
  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
      {items.map(({ label, value, sub, Icon, tone }) => (
        <div key={label} data-kpi={label} className="min-w-0 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{label}</span>
            <Icon size={16} className={tone} aria-hidden="true" />
          </div>
          <div data-kpi-value className={`mt-2 font-mono text-3xl font-semibold ${tone}`}>{value}</div>
          <div className="mt-1 text-xs text-slate-500">{sub}</div>
        </div>
      ))}
    </div>
  );
}
