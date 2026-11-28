import { Activity, Gauge, ShieldCheck, Siren } from "lucide-react";
import type { AnalysisSummary } from "@/lib/detection/types";
import { pct } from "@/lib/client/theme";

export default function KpiRow({ summary }: { summary: AnalysisSummary | null }) {
  const s = summary;
  const items = [
    { label: "Total Events Analyzed", value: s ? s.total.toLocaleString() : "—", sub: s ? `Format: ${s.format}` : "Awaiting scan", Icon: Activity, tone: "text-sky-400" },
    { label: "Threats Detected", value: s ? s.threats.toLocaleString() : "—", sub: s ? `${pct(s.threatRate)} threat rate` : "Awaiting scan", Icon: ShieldCheck, tone: "text-amber-400" },
    { label: "Critical / High Alerts", value: s ? `${s.critical} / ${s.high}` : "—", sub: s ? "Needs immediate triage" : "Awaiting scan", Icon: Siren, tone: "text-rose-400" },
    { label: "Avg Detection Latency", value: s ? `${s.latencyMs.toFixed(1)} ms` : "—", sub: s ? "Whole-batch analysis time" : "Awaiting scan", Icon: Gauge, tone: "text-emerald-400" },
  ];
  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
      {items.map(({ label, value, sub, Icon, tone }) => (
        <div key={label} className="min-w-0 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>{label}</span>
            <Icon size={16} className={tone} />
          </div>
          <div className={`mt-2 font-mono text-3xl font-semibold ${tone}`}>{value}</div>
          <div className="mt-1 text-xs text-slate-500">{sub}</div>
        </div>
      ))}
    </div>
  );
}
