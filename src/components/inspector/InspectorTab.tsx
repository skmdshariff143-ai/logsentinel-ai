"use client";

import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { CircleCheck, LoaderCircle, ShieldAlert, ShieldCheck, TriangleAlert } from "lucide-react";
import type { InspectMode, InspectResult, RedFlag } from "@/lib/inspector/types";
import { INSPECTOR_EXAMPLES } from "@/lib/inspector/examples";
import { fetchHealth } from "@/lib/client/api";
import { getApiKey, subscribeKey } from "@/lib/client/apikey";
import { inspectText, MAX_INPUT, truncateEvidence, verdictTone } from "@/lib/client/inspectApi";
import { Card, Empty } from "@/components/dashboard/ui";

const MODES: { id: InspectMode; label: string }[] = [
  { id: "auto", label: "Auto-detect" },
  { id: "url", label: "URL" },
  { id: "message", label: "Message" },
  { id: "command", label: "Command" },
];

const FLAG_SEV = {
  high: "bg-rose-500/15 text-rose-300 border-rose-500/40",
  medium: "bg-amber-500/15 text-amber-300 border-amber-500/40",
  low: "bg-sky-500/15 text-sky-300 border-sky-500/40",
};
const VERDICT_ICON = { Safe: ShieldCheck, Suspicious: TriangleAlert, Dangerous: ShieldAlert };

function Flag({ f }: { f: RedFlag }) {
  const [open, setOpen] = useState(false);
  const ev = truncateEvidence(f.evidence);
  return (
    <li className="min-w-0 rounded-lg border border-slate-800 bg-slate-950/50 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className={`rounded border px-2 py-0.5 text-xs font-semibold capitalize ${FLAG_SEV[f.severity] ?? FLAG_SEV.low}`}>{f.severity}</span>
        <span className="min-w-0 break-words text-sm font-medium text-slate-200">{f.title}</span>
      </div>
      <pre className="mt-2 whitespace-pre-wrap break-all rounded border border-slate-800 bg-slate-950 p-2 font-mono text-xs text-slate-300">
        {open ? f.evidence : ev.text}
        {ev.cut && !open && "..."}
      </pre>
      {ev.cut && (
        <button onClick={() => setOpen(!open)} className="mt-1 text-xs text-sky-400 hover:underline">
          {open ? "Show less" : "Show more"}
        </button>
      )}
      <p className="mt-2 break-words text-sm text-slate-400">{f.plainEnglishWhy}</p>
    </li>
  );
}

function Verdict({ r, cardRef }: { r: InspectResult; cardRef: React.RefObject<HTMLDivElement | null> }) {
  const tone = verdictTone(r.verdict);
  const Icon = VERDICT_ICON[r.verdict] ?? TriangleAlert;
  const engine = r.engine === "offline" ? "Offline heuristics" : `${r.engine === "gemini" ? "Gemini" : "Groq"}${r.model ? ` (${r.model})` : ""}`;
  const score = Math.max(0, Math.min(100, r.riskScore));
  const safeWithNotes = r.verdict === "Safe" && r.redFlags.length > 0;
  const card = safeWithNotes ? "border-amber-500/50 bg-emerald-500/10" : tone.card;
  return (
    <div ref={cardRef} tabIndex={-1} aria-label={`Verdict: ${r.verdict}`} className={`rounded-xl border p-5 outline-none focus-visible:ring-2 focus-visible:ring-sky-400 ${card}`}>
      <div className="flex flex-wrap items-center gap-4">
        <Icon className={`shrink-0 ${tone.text}`} size={44} aria-hidden />
        <div className="min-w-0 flex-1">
          <p className={`text-3xl font-bold ${tone.text}`}>{r.verdict}</p>
          <p className="break-words text-sm text-slate-300">{safeWithNotes ? "No strong warning signs — review the notes below" : r.threatCategory}</p>
          {r.verdict === "Safe" && !safeWithNotes && <p className="mt-1 text-xs text-slate-400">Safe means no known red flags were found, not a guarantee.</p>}
        </div>
        <div className="w-full sm:w-48">
          <p className="text-sm text-slate-300">
            Risk score <span className={`font-semibold ${tone.text}`}>{score}/100</span>
          </p>
          <div role="meter" aria-label="Risk score" aria-valuemin={0} aria-valuemax={100} aria-valuenow={score} className="mt-1 h-2 overflow-hidden rounded-full bg-slate-800">
            <div className="h-full" style={{ width: `${score}%`, backgroundColor: tone.hex }} />
          </div>
        </div>
      </div>
      <div className="mt-4 flex flex-wrap gap-2 text-xs text-slate-300">
        <span className="rounded border border-slate-700 bg-slate-900 px-2 py-1">Detected: {r.mode}</span>
        <span className="rounded border border-slate-700 bg-slate-900 px-2 py-1">{r.latencyMs} ms</span>
        <span title={r.fallbackReason} className="rounded border border-slate-700 bg-slate-900 px-2 py-1">
          Engine: {engine}
        </span>
      </div>
    </div>
  );
}

function Todo({ items }: { items: string[] }) {
  const [done, setDone] = useState<Set<number>>(new Set());
  const toggle = (i: number) =>
    setDone((d) => {
      const n = new Set(d);
      if (!n.delete(i)) n.add(i);
      return n;
    });
  return (
    <ul className="space-y-2">
      {items.map((t, i) => (
        <li key={i}>
          <label className="flex cursor-pointer items-start gap-2 text-sm text-slate-300">
            <input type="checkbox" checked={done.has(i)} onChange={() => toggle(i)} className="mt-1 shrink-0 accent-sky-500" />
            <span className={`min-w-0 break-words ${done.has(i) ? "text-slate-500 line-through" : ""}`}>{t}</span>
          </label>
        </li>
      ))}
    </ul>
  );
}

export default function InspectorTab() {
  const [input, setInput] = useState("");
  const [mode, setMode] = useState<InspectMode>("auto");
  const [explain, setExplain] = useState(false);
  const [providerOn, setProviderOn] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<InspectResult | null>(null);
  const cardRef = useRef<HTMLDivElement>(null);
  const hasKey = useSyncExternalStore(subscribeKey, () => !!getApiKey(), () => false);
  const canExplain = providerOn || hasKey;
  const over = input.length > MAX_INPUT;

  useEffect(() => {
    fetchHealth().then((h) => setProviderOn(!!(h?.providers.gemini || h?.providers.groq)));
  }, []);
  useEffect(() => {
    if (result) cardRef.current?.focus();
  }, [result]);

  const run = async (text: string, m: InspectMode) => {
    if (loading || !text.trim() || text.length > MAX_INPUT) return;
    setLoading(true);
    setError(null);
    try {
      setResult(await inspectText(text, m, canExplain && explain));
    } catch (e) {
      setResult(null);
      setError(e instanceof Error ? e.message : "Something went wrong. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4">
      <p className="text-sm text-slate-300">Check a suspicious link, email, text message, or command before you trust it. Nothing you paste is opened or run.</p>

      <Card>
        <label htmlFor="inspect-input" className="sr-only">
          Suspicious text to inspect
        </label>
        <textarea
          id="inspect-input"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
              e.preventDefault();
              void run(input, mode);
            }
          }}
          rows={7}
          spellCheck={false}
          placeholder="Paste any suspicious URL, email, SMS, or command..."
          className="w-full resize-y rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-sm text-slate-200 placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
        />
        <p className={`mt-1 text-right text-xs ${over ? "text-rose-400" : "text-slate-500"}`} aria-live="polite">
          {input.length.toLocaleString()} / {MAX_INPUT.toLocaleString()}
          {over && " - too long, please shorten it"}
        </p>

        <div className="mt-3 flex flex-wrap items-center gap-3">
          <div role="group" aria-label="Input type" className="flex overflow-hidden rounded-md border border-slate-700">
            {MODES.map((m) => (
              <button
                key={m.id}
                aria-pressed={mode === m.id}
                onClick={() => setMode(m.id)}
                className={`px-3 py-2 text-sm ${mode === m.id ? "bg-sky-500/20 text-sky-300" : "bg-slate-800 text-slate-300 hover:bg-slate-700"}`}
              >
                {m.label}
              </button>
            ))}
          </div>
          <button
            onClick={() => void run(input, mode)}
            disabled={loading || !input.trim() || over}
            title="Ctrl/Cmd + Enter"
            className="rounded-md bg-sky-500 px-5 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
          >
            Inspect
          </button>
          <button
            onClick={() => {
              setInput("");
              setResult(null);
              setError(null);
            }}
            className="rounded-md border border-slate-600 bg-slate-800 px-4 py-2 text-sm hover:border-sky-500 hover:bg-slate-700"
          >
            Clear
          </button>
        </div>

        {canExplain && (
          <div className="mt-3">
            <label className="flex items-center gap-2 text-sm text-slate-200">
              <input type="checkbox" checked={explain} onChange={(e) => setExplain(e.target.checked)} className="accent-sky-500" aria-describedby="explain-help" />
              Explain with AI
            </label>
            <p id="explain-help" className="mt-1 text-xs text-slate-400">
              Sends your pasted text to the configured AI provider to improve the explanation. Verdicts always come from local checks.
            </p>
          </div>
        )}

        <div className="mt-4" role="group" aria-label="Try an example">
          <p className="mb-2 text-xs font-medium text-slate-400">Try an example</p>
          <div className="flex flex-wrap gap-2">
            {INSPECTOR_EXAMPLES.map((ex) => (
              <button
                key={ex.id}
                disabled={loading}
                onClick={() => {
                  setInput(ex.input);
                  setMode("auto");
                  void run(ex.input, "auto");
                }}
                className="rounded-md border border-slate-600 bg-slate-800 px-3 py-2 text-left text-sm hover:border-sky-500 hover:bg-slate-700 disabled:opacity-50"
              >
                {ex.label}
              </button>
            ))}
          </div>
        </div>
      </Card>

      <div aria-live="polite" className="space-y-4">
        {loading && (
          <p role="status" className="flex items-center gap-2 text-sm text-sky-300">
            <LoaderCircle className="animate-spin" size={16} /> Inspecting...
          </p>
        )}
        {error && (
          <p role="alert" className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-200">
            {error}
          </p>
        )}
        {!result && !loading && !error && (
          <Empty>
            <p className="text-base font-medium text-slate-200">Nothing inspected yet</p>
            <p className="mt-1">Paste something suspicious above, or try one of the examples.</p>
          </Empty>
        )}
        {result && (
          <>
            <Verdict r={result} cardRef={cardRef} />
            <Card title="Red Flags">
              {result.redFlags.length ? (
                <ul className="space-y-2">
                  {result.redFlags.map((f, i) => (
                    <Flag key={i} f={f} />
                  ))}
                </ul>
              ) : (
                <p className="flex items-center gap-2 text-sm text-emerald-300">
                  <CircleCheck size={16} aria-hidden /> No red flags found.
                </p>
              )}
            </Card>
            <div className="grid gap-4 md:grid-cols-2">
              <Card title="What To Do Now">
                <Todo key={result.latencyMs + result.verdict + result.whatToDoNow.join()} items={result.whatToDoNow} />
              </Card>
              <Card title="How To Spot This Next Time">
                <ul className="list-disc space-y-2 pl-5 text-sm text-slate-300">
                  {result.howToPreventNextTime.map((t, i) => (
                    <li key={i} className="break-words">
                      {t}
                    </li>
                  ))}
                </ul>
              </Card>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
