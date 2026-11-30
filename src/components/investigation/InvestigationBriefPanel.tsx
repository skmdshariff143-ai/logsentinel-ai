"use client";

import { useState } from "react";
import { AlertTriangle, CheckCircle2, Cpu, LoaderCircle, Sparkles } from "lucide-react";
import { fetchInvestigationBrief } from "@/lib/client/api";
import { formatReadableTimestamp } from "@/lib/investigation/builder";
import { isEventId } from "@/lib/investigation/eventId";
import { generateLocalInvestigationSummary } from "@/lib/investigation/localSummary";
import type { BriefObservation, InvestigationBrief, InvestigationCase } from "@/lib/investigation/types";

const isAnomalyFact = (f: BriefObservation) => f.citations.some((c) => c.startsWith("metric:anomaly_score="));

interface InvestigationBriefPanelProps {
  incident: InvestigationCase;
  brief: InvestigationBrief | null;
  apiKeyAvailable: boolean;
  onBriefGenerated: (brief: InvestigationBrief) => Promise<void>;
  onJumpToEvent: (eventId: string) => void;
}

export default function InvestigationBriefPanel({
  incident,
  brief,
  apiKeyAvailable,
  onBriefGenerated,
  onJumpToEvent,
}: InvestigationBriefPanelProps) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runLocalSummary = async (reason?: string) => {
    setError(null);
    const local = generateLocalInvestigationSummary(
      incident,
      reason ??
        "No server-side GEMINI_API_KEY configured; generated structured local evidence summary from redacted incident telemetry.",
    );
    await onBriefGenerated(local);
  };

  const handleGenerateBrief = async () => {
    setError(null);

    // If no API key is configured on the server, run the deterministic local summary generator directly
    if (!apiKeyAvailable) {
      setLoading(true);
      try {
        await runLocalSummary(
          "No API key configured; generated structured local evidence summary directly from incident telemetry.",
        );
      } finally {
        setLoading(false);
      }
      return;
    }

    setLoading(true);
    try {
      const generated = await fetchInvestigationBrief(incident);
      await onBriefGenerated(generated);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Could not reach the brief endpoint.";
      setError(`${msg} Your analyst notes remain preserved.`);
    } finally {
      setLoading(false);
    }
  };

  const renderCitations = (citations: string[]) => {
    if (citations.length === 0) return null;
    return (
      <span className="ml-2 inline-flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
        {citations.map((c) =>
          isEventId(c) ? (
            <button
              key={c}
              type="button"
              onClick={() => onJumpToEvent(c)}
              className="text-sky-400 underline-offset-2 hover:underline"
            >
              [{c}]
            </button>
          ) : (
            <span key={c} className="text-slate-400">
              [{c}]
            </span>
          ),
        )}
      </span>
    );
  };

  const legacyFacts = brief?.mode === "gemini" && brief.factsSource !== "code";
  return (
    <section
      aria-labelledby="investigation-brief-heading"
      className="mt-6 rounded-xl border border-slate-800 bg-slate-900/60 p-4"
    >
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <h3 id="investigation-brief-heading" className="text-sm font-semibold text-slate-100">
            Investigation Brief
          </h3>
          <p className="mt-0.5 text-xs text-slate-400">
            {apiKeyAvailable
              ? `A Gemini key is configured (reachability not checked). Sends structured, redacted ${incident.id} evidence to Gemini; if the call is unavailable, a local summary is shown. Observed facts are computed in code. For AI statements, event IDs are checked against this case and some pattern filters remove counts, other accounts and outcome claims; remaining AI text can still be wrong.`
              : `No server Gemini key detected — runs the local deterministic summary generator directly from redacted ${incident.id} evidence.`}
          </p>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={loading}
            onClick={() => void handleGenerateBrief()}
            className="inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-sky-500 disabled:opacity-50"
          >
            {loading ? (
              <>
                <LoaderCircle size={14} className="animate-spin" aria-hidden="true" />
                Generating...
              </>
            ) : apiKeyAvailable ? (
              <>
                <Sparkles size={14} aria-hidden="true" />
                {brief ? "Regenerate Investigation Brief" : "Generate Investigation Brief"}
              </>
            ) : (
              <>
                <Cpu size={14} aria-hidden="true" />
                {brief ? "Regenerate Investigation Brief" : "Generate Investigation Brief"}
              </>
            )}
          </button>

          {apiKeyAvailable && (
            <button
              type="button"
              disabled={loading}
              onClick={() =>
                void runLocalSummary(
                  "Generated local evidence summary directly from redacted structured incident evidence.",
                )
              }
              className="inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-slate-500 hover:bg-slate-800 disabled:opacity-50"
            >
              <Cpu size={13} aria-hidden="true" />
              Local Summary
            </button>
          )}
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="mt-3 flex flex-col gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200 sm:flex-row sm:items-center sm:justify-between"
        >
          <div className="flex items-start gap-2">
            <AlertTriangle size={14} className="mt-0.5 shrink-0 text-amber-400" aria-hidden="true" />
            <p>{error}</p>
          </div>
          <button
            type="button"
            onClick={() =>
              void runLocalSummary(
                "Remote brief request unavailable; generated local evidence summary from structured incident data.",
              )
            }
            className="shrink-0 self-start rounded-md border border-amber-400/50 px-2.5 py-1 font-medium text-amber-100 hover:bg-amber-500/20 sm:self-auto"
          >
            Generate Local Summary
          </button>
        </div>
      )}

      {!brief && !loading && !error && (
        <p className="mt-3 text-xs text-slate-500">
          Click &ldquo;Generate Investigation Brief&rdquo; to build structured sections for Observed Facts, Possible
          Interpretation, Missing Evidence, and Next Manual Check. Engine priority and analyst decisions remain
          independent.
        </p>
      )}

      {brief && (
        <div className="mt-4 space-y-4 border-t border-slate-800 pt-4 text-sm">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400">
            <span className="inline-flex items-center gap-1.5 font-semibold text-sky-300">
              {brief.mode === "gemini" ? (
                <Sparkles size={13} aria-hidden="true" />
              ) : (
                <Cpu size={13} aria-hidden="true" />
              )}
              {brief.label}
            </span>
            <span aria-hidden="true">·</span>
            <span className="inline-flex items-center gap-1 text-emerald-400">
              <CheckCircle2 size={13} aria-hidden="true" />
              Reference check: {brief.citationCheck.verifiedEventIds.length} event ID
              {brief.citationCheck.verifiedEventIds.length === 1 ? "" : "s"} found in the evidence,{" "}
              {brief.citationCheck.strippedStatements} rejected statement
              {brief.citationCheck.strippedStatements === 1 ? "" : "s"}
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-slate-400">
              {formatReadableTimestamp(brief.generatedAt)}
            </span>
            <span aria-hidden="true">·</span>
            <span>Advisory only</span>
          </div>

          {brief.fallbackReason && (
            <p className="rounded-lg border border-slate-700/80 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
              {brief.fallbackReason}
            </p>
          )}

          <div className="grid grid-cols-1 gap-3">
            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-sky-300">
                {legacyFacts
                  ? "1. Observed Facts (written by an earlier version, not verified)"
                  : "1. Observed Facts (computed in code)"}
              </h4>
              <ul className="mt-2 space-y-2 text-xs leading-relaxed text-slate-200">
                {brief.observedFacts.filter((f) => legacyFacts || !isAnomalyFact(f)).map((item, idx) => (
                  <li key={idx}>
                    <span>{item.statement}</span>
                    {renderCitations(item.citations)}
                  </li>
                ))}
              </ul>
            </div>

            <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-slate-300">
                Anomaly score: {incident.anomaly.maxScore}/100
              </h4>
              <p className="mt-1 text-xs text-slate-400">An unusualness score, not a probability of compromise.</p>
              <ul className="mt-2 space-y-2 text-xs leading-relaxed text-slate-200">
                {brief.observedFacts.filter((f) => !legacyFacts && isAnomalyFact(f)).map((item, idx) => (
                  <li key={idx}>
                    <span>{item.statement}</span>
                    {renderCitations(item.citations)}
                  </li>
                ))}
              </ul>
            </div>

            <div className="rounded-lg border border-dashed border-amber-500/40 bg-slate-950/60 p-3.5">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-sky-300">
                2. Possible Interpretation
              </h4>
              <p className="mt-1 text-xs text-amber-200">
                {brief.mode === "gemini"
                  ? "AI interpretation — not verified fact"
                  : "Rule-based interpretation (no AI) — not verified fact"}
              </p>
              {brief.possibleInterpretation.length === 0 && (
                <p className="mt-2 text-xs text-slate-500">No interpretation passed the reference checks.</p>
              )}
              <ul className="mt-2 space-y-2 text-xs leading-relaxed text-slate-300">
                {brief.possibleInterpretation.map((item, idx) => (
                  <li key={idx}>
                    <span>{item.statement}</span>
                    {renderCitations(item.citations)}
                  </li>
                ))}
              </ul>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5">
                <h4 className="text-xs font-semibold uppercase tracking-wide text-amber-300">
                  3. Missing Evidence
                </h4>
                <ul className="mt-2 list-disc space-y-1.5 pl-4 text-xs leading-relaxed text-slate-300">
                  {brief.missingEvidence.map((m, idx) => (
                    <li key={idx}>{m}</li>
                  ))}
                </ul>
              </div>

              <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5">
                <h4 className="text-xs font-semibold uppercase tracking-wide text-emerald-300">
                  4. Next Manual Check
                </h4>
                <ul className="mt-2 list-disc space-y-1.5 pl-4 text-xs leading-relaxed text-slate-300">
                  {brief.nextManualCheck.map((n, idx) => (
                    <li key={idx}>{n}</li>
                  ))}
                </ul>
              </div>
            </div>

            {brief.mode === "gemini" && (
              <p className="text-xs text-slate-400">
                Sections 3 and 4 list code-generated items first. Any items after them are AI suggestions, not verified
                fact.
              </p>
            )}
            <p className="text-xs text-slate-400">
              Analyst decision: recorded separately in the status and disposition controls on this screen. The brief
              never changes it.
            </p>
          </div>
        </div>
      )}
    </section>
  );
}
