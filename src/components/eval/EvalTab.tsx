"use client";

import { useState } from "react";
import raw from "@/data/eval-metrics.json";
import missData from "@/data/eval-misses.json";
import { ablationVerdict, lineRates } from "@/lib/evaluation/view";
import { pct } from "@/lib/client/theme";
import { Card } from "@/components/dashboard/ui";
import IncidentSection from "./IncidentSection";
import ScrollTable, { TD, TH } from "./ScrollTable";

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

export default function EvalTab() {
  const [missIndex, setMissIndex] = useState(0);
  const miss = missData.misses[missIndex];
  const { metrics: x, confusion: c, dataset: d } = m;
  const ready = d.totalLines > 0;
  const num = (n: number) => n.toLocaleString("en-US");

  return (
    <div className="space-y-4">
      {!ready && (
        <p role="status" className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-200">
          No benchmark results yet. Run <code className="font-mono">npm run evaluate</code> to generate them.
        </p>
      )}
      <p className="rounded-md border border-slate-700 bg-slate-900/70 px-3 py-2 text-sm text-slate-300">
        Two separate questions, measured separately on synthetic data. No AI or LLM is involved in either evaluation, and no AI improvement is claimed.
      </p>

      <section data-testid="eval-line" aria-labelledby="eval-line-title" className="min-w-0 space-y-4">
        <div>
          <h2 id="eval-line-title" className="text-lg font-semibold">1. Line level: Which individual log lines were flagged?</h2>
          <p className="mt-1 text-sm text-slate-400">
            Synthetic data: {num(d.totalLines)} generated lines ({num(d.attackLines)} attack, {num(d.benignLines)} benign). A line counts as caught when it is
            flagged as a threat, even if the category label differs.
          </p>
        </div>
        <ul className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {lineRates(c).map((r) => (
            <li key={r.label} className="min-w-0 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <div className="text-xs text-slate-400">{r.label}</div>
              <div className="mt-1 font-mono text-2xl font-semibold text-sky-300">{r.value}</div>
              <p className="mt-1 text-xs text-slate-300">{r.sentence}</p>
            </li>
          ))}
        </ul>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <Card title="Confusion Matrix">
            <div className="grid max-w-sm grid-cols-[auto_1fr_1fr] gap-1 text-center text-sm">
              <span />
              <span className="text-xs text-slate-400">Flagged</span>
              <span className="text-xs text-slate-400">Not flagged</span>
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

        <Card title="Ablation: which detection parts matter?">
          <p className="mb-3 text-sm font-medium text-slate-200">{ablationVerdict(m.ablation)}</p>
          <ScrollTable caption={`Line-level results by detection mode on ${num(d.totalLines)} synthetic lines`}>
            <thead>
              <tr>
                {["Mode", "Precision", "Recall", "F1", "False positive rate"].map((h) => (
                  <th key={h} scope="col" className={TH}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {m.ablation.map((a) => (
                <tr key={a.mode}>
                  <th scope="row" className={TH}>{a.mode}</th>
                  <td className={TD}>{pct(a.precision)}</td>
                  <td className={TD}>{pct(a.recall)}</td>
                  <td className={TD}>{pct(a.f1)}</td>
                  <td className={TD}>{pct(a.falsePositiveRate, 2)}</td>
                </tr>
              ))}
            </tbody>
          </ScrollTable>
        </Card>

        <section data-testid="eval-miss" aria-labelledby="eval-miss-title" className="min-w-0 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <h3 id="eval-miss-title" className="text-sm font-semibold tracking-wide text-slate-300">Inspect one missed detection</h3>
          <p className="mt-1 text-xs text-slate-400">
            The first missed attack line in each category that had a miss. Source: Synthetic generated line from {missData.generator}.
          </p>
          <label htmlFor="eval-miss-select" className="mt-3 block text-sm text-slate-300">Missed category</label>
          <select
            id="eval-miss-select"
            value={missIndex}
            onChange={(e) => setMissIndex(Number(e.target.value))}
            className="mt-1 min-h-11 w-full max-w-full rounded-md border border-slate-700 bg-slate-950 px-3 text-sm text-slate-200"
          >
            {missData.misses.map((x, i) => (
              <option key={x.expectedCategory} value={i}>{x.expectedCategory}</option>
            ))}
          </select>
          {miss && (
            <dl aria-live="polite" className="mt-3 space-y-1 text-xs text-slate-400">
              <dt>Line number in the generated dataset (starting at 1)</dt>
              <dd className="font-mono text-slate-200">{miss.lineNo}</dd>
              <dt>Line text</dt>
              <dd className="break-all rounded-md bg-slate-950 p-3 font-mono text-slate-200">{miss.line}</dd>
              <dt>Expected label</dt>
              <dd className="font-mono text-slate-200">Attack: {miss.expectedCategory}</dd>
              <dt>Observed</dt>
              <dd className="font-mono text-slate-200">
                Not flagged. Severity {miss.observedSeverity}; rules matched: {miss.observedRuleIds.join(", ") || "none"}
              </dd>
            </dl>
          )}
      </section>

      <Card title="Timing and limitations">
        <p className="text-sm text-slate-300">
          Timed: the full parse and detect pipeline over the whole dataset of {num(d.totalLines)} lines, 20 runs after 3 warm-ups, on one machine. Mean{" "}
          {x.avgLatencyMs.toFixed(2)} ms, p95 {x.p95LatencyMs.toFixed(2)} ms ({x.latencyPer1kLinesMs.toFixed(1)} ms per 1,000 lines on average). This is not
          upload or per-line response time.
        </p>
        <p className="mt-2 whitespace-pre-line text-sm leading-relaxed text-slate-300">{m.notes}</p>
      </Card>
      </section>

      <IncidentSection />
    </div>
  );
}
