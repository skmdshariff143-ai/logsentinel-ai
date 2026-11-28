"use client";

import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Brain, Cpu, Layers, Zap } from "lucide-react";
import raw from "@/data/eval-metrics.json";
import { pct } from "@/lib/client/theme";
import { Card } from "@/components/dashboard/ui";

interface EvalMetrics {
  generatedAt: string;
  dataset: { totalLines: number; attackLines: number; benignLines: number; formats: string[] };
  metrics: {
    precision: number;
    recall: number;
    f1: number;
    falsePositiveRate: number;
    accuracy: number;
    avgLatencyMs: number;
    p95LatencyMs: number;
    latencyPer1kLinesMs: number;
  };
  confusion: { tp: number; fp: number; tn: number; fn: number };
  perCategory: { category: string; support: number; detected: number; recall: number }[];
  ablation: { mode: string; precision: number; recall: number; f1: number; falsePositiveRate: number }[];
  notes: string;
}
const m = raw as EvalMetrics;

const tip = {
  contentStyle: { background: "#0f172a", border: "1px solid #334155", borderRadius: 8, fontSize: 12 },
  itemStyle: { color: "#e2e8f0" },
  labelStyle: { color: "#94a3b8" },
};

const WHY = [
  { Icon: Zap, title: "Deterministic and fast", body: "Rules plus statistics score every line in milliseconds (target under 50 ms per batch) with no per-line API cost." },
  { Icon: Cpu, title: "Works offline", body: "Detection needs no network or key. The offline MITRE playbook keeps working when no LLM is reachable." },
  { Icon: Layers, title: "Explainable", body: "Every alert cites rule IDs, confidence and anomaly triggers, so an analyst can verify the verdict." },
  { Icon: Brain, title: "Prompt-injection resistant", body: "Log content never decides the verdict. The LLM only writes playbooks for events already flagged, adding narrative and tailored remediation." },
];

export default function EvalTab() {
  const { metrics: x, confusion: c, dataset: d } = m;
  const ready = d.totalLines > 0;
  const cards = [
    ["Precision", pct(x.precision)],
    ["Recall", pct(x.recall)],
    ["F1 Score", pct(x.f1)],
    ["False Positive Rate", pct(x.falsePositiveRate, 2)],
    ["Avg Latency", `${x.avgLatencyMs.toFixed(2)} ms`],
  ];
  const abl = m.ablation.map((a) => ({ ...a, mode: a.mode, Precision: +(a.precision * 100).toFixed(1), Recall: +(a.recall * 100).toFixed(1), F1: +(a.f1 * 100).toFixed(1) }));

  return (
    <div className="space-y-4">
      {!ready && (
        <p role="status" className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-200">
          No benchmark results yet. Run <code className="font-mono">npm run evaluate</code> to generate them.
        </p>
      )}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        {cards.map(([k, v]) => (
          <div key={k} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="text-xs text-slate-400">{k}</div>
            <div className="mt-1 font-mono text-2xl font-semibold text-sky-300">{v}</div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card title="Confusion Matrix">
          <div className="grid max-w-sm grid-cols-[auto_1fr_1fr] gap-1 text-center text-sm">
            <span />
            <span className="text-xs text-slate-400">Pred. attack</span>
            <span className="text-xs text-slate-400">Pred. benign</span>
            <span className="self-center text-right text-xs text-slate-400">Actual attack</span>
            <div className="rounded bg-emerald-500/20 p-4 font-mono text-lg text-emerald-300">{c.tp}<div className="text-[10px] text-slate-400">TP</div></div>
            <div className="rounded bg-rose-500/20 p-4 font-mono text-lg text-rose-300">{c.fn}<div className="text-[10px] text-slate-400">FN</div></div>
            <span className="self-center text-right text-xs text-slate-400">Actual benign</span>
            <div className="rounded bg-amber-500/20 p-4 font-mono text-lg text-amber-300">{c.fp}<div className="text-[10px] text-slate-400">FP</div></div>
            <div className="rounded bg-emerald-500/20 p-4 font-mono text-lg text-emerald-300">{c.tn}<div className="text-[10px] text-slate-400">TN</div></div>
          </div>
          <dl className="mt-4 grid grid-cols-2 gap-1 text-xs text-slate-400">
            <dt>Dataset size</dt>
            <dd className="font-mono text-slate-200">{d.totalLines.toLocaleString()} lines ({d.attackLines} attack / {d.benignLines} benign)</dd>
            <dt>Formats</dt>
            <dd className="font-mono text-slate-200">{d.formats.join(", ") || "—"}</dd>
            <dt>Accuracy</dt>
            <dd className="font-mono text-slate-200">{pct(x.accuracy)}</dd>
            <dt>p95 latency</dt>
            <dd className="font-mono text-slate-200">{x.p95LatencyMs.toFixed(2)} ms ({x.latencyPer1kLinesMs.toFixed(1)} ms / 1k lines)</dd>
            <dt>Generated</dt>
            <dd className="font-mono text-slate-200">{m.generatedAt ? new Date(m.generatedAt).toLocaleString() : "—"}</dd>
          </dl>
        </Card>

        <Card title="Per-Category Recall">
          {m.perCategory.length === 0 ? (
            <p className="py-8 text-center text-sm text-slate-500">No data.</p>
          ) : (
            <ul className="space-y-3">
              {m.perCategory.map((p) => (
                <li key={p.category}>
                  <div className="flex justify-between text-sm">
                    <span>{p.category}</span>
                    <span className="font-mono text-slate-300">
                      {p.detected}/{p.support} · {pct(p.recall, 0)}
                    </span>
                  </div>
                  <div className="mt-1 h-2 overflow-hidden rounded bg-slate-800">
                    <div className="h-full rounded bg-emerald-500" style={{ width: `${p.recall * 100}%` }} />
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card title="Ablation: Hybrid vs Rules-only vs Anomaly-only (%)">
        {abl.length === 0 ? (
          <p className="py-8 text-center text-sm text-slate-500">No data.</p>
        ) : (
          <div className="h-72" role="img" aria-label="Ablation chart comparing detection modes">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={abl} margin={{ left: -10 }}>
                <CartesianGrid stroke="#1e293b" vertical={false} />
                <XAxis dataKey="mode" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} domain={[0, 100]} />
                <Tooltip {...tip} cursor={{ fill: "#1e293b" }} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Bar dataKey="Precision" fill="#38bdf8" radius={[3, 3, 0, 0]} />
                <Bar dataKey="Recall" fill="#10b981" radius={[3, 3, 0, 0]} />
                <Bar dataKey="F1" fill="#f59e0b" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </Card>

      <Card title="Methodology notes">
        <p className="whitespace-pre-line text-sm leading-relaxed text-slate-300">{m.notes}</p>
      </Card>

      <Card title="Why Hybrid (Rules + Anomaly + LLM) beats a standalone LLM">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {WHY.map(({ Icon, title, body }) => (
            <div key={title} className="flex gap-3 rounded-lg border border-slate-800 bg-slate-950/50 p-3">
              <Icon size={20} className="mt-0.5 shrink-0 text-sky-400" />
              <div>
                <div className="text-sm font-semibold">{title}</div>
                <p className="mt-0.5 text-xs leading-relaxed text-slate-400">{body}</p>
              </div>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}
