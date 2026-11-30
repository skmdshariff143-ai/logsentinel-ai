"use client";

import { useEffect, useReducer, useRef, useState, useSyncExternalStore } from "react";
import { Check, Copy, RefreshCw, X } from "lucide-react";
import type { DetectionEvent } from "@/lib/detection/types";
import type { PlaybookResponse } from "@/lib/playbook/types";
import { fetchPlaybook, type Provider } from "@/lib/client/api";
import { getApiKey, subscribeKey } from "@/lib/client/apikey";
import { SEV } from "@/lib/client/theme";
import { SevBadge } from "@/components/dashboard/ui";

export type PlaybookCache = Map<string, PlaybookResponse>;

function CopyButton({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        } catch {
          /* clipboard blocked */
        }
      }}
      className="flex shrink-0 items-center gap-1 rounded border border-slate-600 px-2 py-1 text-xs hover:bg-slate-700"
    >
      {done ? <Check size={12} className="text-emerald-400" /> : <Copy size={12} />}
      {done ? "Copied" : "Copy"}
    </button>
  );
}

function engineLabel(r: PlaybookResponse) {
  if (r.engine === "offline") return "Engine: Offline MITRE Playbook (built-in template, no AI)";
  const name = r.engine === "gemini" ? "Gemini" : "Groq";
  return `Engine: ${name}${r.model ? ` (${r.model})` : ""} (AI-generated, not verified)`;
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="mt-5">
      <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">{title}</h3>
      {children}
    </section>
  );
}

export default function DetailDrawer({
  event: e,
  provider,
  cache,
  onClose,
}: {
  event: DetectionEvent;
  provider: Provider;
  cache: PlaybookCache;
  onClose: () => void;
}) {
  const hasKey = useSyncExternalStore(subscribeKey, () => getApiKey() !== "", () => false);
  const key = `${provider}:${hasKey ? "key" : "nokey"}:${e.id}`;
  const [, bump] = useReducer((n: number) => n + 1, 0);
  const [failure, setFailure] = useState<{ key: string; message: string } | null>(null);
  const [attempt, setAttempt] = useState(0);
  const closeBtn = useRef<HTMLButtonElement>(null);
  const dialog = useRef<HTMLElement>(null);
  const pb = cache.get(key);
  const failed = !pb && failure?.key === key;

  useEffect(() => {
    closeBtn.current?.focus();
    const onKey = (k: KeyboardEvent) => {
      if (k.key === "Escape") return onClose();
      if (k.key !== "Tab" || !dialog.current) return;
      const items = [...dialog.current.querySelectorAll<HTMLElement>("button:not(:disabled), a[href], input, select, textarea, [tabindex='0']")];
      if (!items.length) return;
      const first = items[0];
      const last = items[items.length - 1];
      const outside = !dialog.current.contains(document.activeElement);
      if (outside || document.activeElement === (k.shiftKey ? first : last)) {
        k.preventDefault();
        (k.shiftKey ? last : first).focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  useEffect(() => {
    if (!e.isThreat || cache.has(key)) return;
    let off = false;
    fetchPlaybook(e, provider)
      .then((r) => {
        cache.set(key, r);
        if (!off) bump();
      })
      .catch((err: unknown) => !off && setFailure({ key, message: err instanceof Error ? err.message : "" }));
    return () => {
      off = true;
    };
  }, [key, attempt, cache, e, provider]);

  const p = pb?.playbook;

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/60" onClick={onClose}>
      <aside
        ref={dialog}
        role="dialog"
        aria-modal="true"
        aria-labelledby="drawer-title"
        onClick={(x) => x.stopPropagation()}
        className="scroll-thin h-full w-full overflow-y-auto border-l border-slate-700 bg-slate-950 p-4 sm:p-6 md:max-w-xl"
      >
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <h2 id="drawer-title" className="text-lg font-semibold">
              {e.category}
            </h2>
            <p className="font-mono text-xs text-slate-400">
              {e.log.ip ?? "unknown IP"} · line {e.log.lineNo}
            </p>
          </div>
          <button ref={closeBtn} onClick={onClose} aria-label="Close details" className="rounded p-1 text-slate-400 hover:text-white">
            <X size={20} />
          </button>
        </div>

        <div className="mt-4 flex items-center gap-3">
          <SevBadge severity={e.severity} />
          <span className={`font-mono text-3xl font-bold ${SEV[e.severity].text}`}>{e.riskScore}</span>
          <span className="text-xs text-slate-500">/ 100 risk score</span>
        </div>

        <Section title="Raw log line">
          <pre className="scroll-thin overflow-x-auto whitespace-pre-wrap break-all rounded-md border border-slate-800 bg-slate-900 p-3 font-mono text-xs text-slate-300">
            {e.log.raw}
          </pre>
        </Section>

        <Section title={e.isThreat ? "Why it was flagged" : "Detection details (not flagged)"}>
          <div className="space-y-3 text-sm">
            <div className="rounded-md border border-slate-800 bg-slate-900/70 p-3">
              <div className="mb-1 flex justify-between text-xs font-semibold text-sky-300">
                <span>Layer 1 · Rule engine</span>
                <span>{Math.round(e.rule.confidence)}% confidence</span>
              </div>
              {e.rule.matches.length === 0 ? (
                <p className="text-xs text-slate-500">No signature matched.</p>
              ) : (
                <ul className="space-y-1">
                  {e.rule.matches.map((m) => (
                    <li key={m.ruleId} className="text-xs">
                      <span className="font-mono text-amber-300">{m.ruleId}</span> — {m.description}{" "}
                      <span className="text-slate-500">({Math.round(m.confidence)}%)</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            <div className="rounded-md border border-slate-800 bg-slate-900/70 p-3">
              <div className="mb-1 flex justify-between text-xs font-semibold text-sky-300">
                <span>Layer 2 · Anomaly detector</span>
                <span>score {Math.round(e.anomaly.score)}</span>
              </div>
              {e.anomaly.triggers.length > 0 ? (
                <ul className="mb-2 list-disc space-y-0.5 pl-4 text-xs">
                  {e.anomaly.triggers.map((t) => (
                    <li key={t}>{t}</li>
                  ))}
                </ul>
              ) : (
                <p className="mb-2 text-xs text-slate-500">No anomaly triggers.</p>
              )}
              <dl className="grid grid-cols-2 gap-x-3 gap-y-1 font-mono text-xs text-slate-400">
                {Object.entries(e.anomaly.features).map(([k, v]) => (
                  <div key={k} className="flex justify-between">
                    <dt>{k}</dt>
                    <dd className="text-slate-200">{Number(v).toFixed(2)}</dd>
                  </div>
                ))}
              </dl>
            </div>
          </div>
        </Section>

        {e.isThreat && <Section title="MITRE ATT&CK playbook">
          {!p && !failed && <p role="status" className="text-sm text-slate-400">Generating playbook...</p>}
          {failed && (
            <div role="alert" className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm text-amber-200">
              The playbook could not be generated. The detection data above is still valid.
              {failure?.message && <p className="mt-1 text-xs">{failure.message}</p>}
              <button
                onClick={() => {
                  setFailure(null);
                  setAttempt((a) => a + 1);
                }}
                className="mt-2 flex items-center gap-1 rounded border border-amber-500/50 px-2 py-1 text-xs hover:bg-amber-500/20"
              >
                <RefreshCw size={12} /> Retry
              </button>
            </div>
          )}
          {pb && p && (
            <div className="space-y-4 text-sm">
              <div className="space-y-1.5">
                <span
                  title={pb.fallbackReason ?? undefined}
                  className="inline-block rounded-md border border-slate-700 bg-slate-800/80 px-2.5 py-0.5 text-[11px] font-medium text-slate-300"
                >
                  {engineLabel(pb)}
                </span>
                {pb.fallbackReason && (
                  <p role="status" className="rounded-md border border-slate-700/80 bg-slate-900 px-2.5 py-1.5 text-xs text-amber-200/90">
                    {pb.fallbackReason}
                  </p>
                )}
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <div className="rounded-md border border-slate-800 bg-slate-900 p-2">
                  <div className="text-[11px] text-slate-500">Tactic</div>
                  {p.mitre_tactic}
                </div>
                <div className="rounded-md border border-slate-800 bg-slate-900 p-2">
                  <div className="text-[11px] text-slate-500">Technique</div>
                  <span className="font-mono text-amber-300">{p.mitre_technique_id}</span> {p.mitre_technique_name}
                </div>
              </div>
              <p className="leading-relaxed text-slate-300">{p.plain_english_explanation}</p>
              <p className="text-xs text-slate-500">Playbook confidence: {Math.round(p.confidence_score)}%</p>

              <div>
                <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">Containment commands</h4>
                <ul className="space-y-2">
                  {p.containment_commands.map((c, i) => (
                    <li key={i} className="flex items-start gap-2 rounded-md border border-slate-800 bg-slate-900 p-2">
                      <code className="min-w-0 flex-1 break-all font-mono text-xs text-emerald-300">{c}</code>
                      <CopyButton text={c} />
                    </li>
                  ))}
                </ul>
              </div>
              <div>
                <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">Long-term hardening</h4>
                <ul className="list-disc space-y-1 pl-5 text-slate-300">
                  {p.long_term_hardening.map((h, i) => (
                    <li key={i}>{h}</li>
                  ))}
                </ul>
              </div>
            </div>
          )}
        </Section>}
      </aside>
    </div>
  );
}
