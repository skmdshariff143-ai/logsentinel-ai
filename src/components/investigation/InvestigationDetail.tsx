"use client";

import { useEffect, useRef, useState } from "react";
import { Check, Download, FileText, GitCompare, LoaderCircle, Save, Sparkles, X } from "lucide-react";
import { fetchInvestigationBrief } from "@/lib/client/api";
import { SEV } from "@/lib/client/theme";
import { formatReadableTimestamp } from "@/lib/investigation/builder";
import { buildLocalEvidenceSummary, buildRedactedEvidence } from "@/lib/investigation/brief";
import {
  INVESTIGATION_DISPOSITIONS,
  INVESTIGATION_STATUSES,
  type AnalystRecord,
  type InvestigationBrief,
  type InvestigationCase,
  type InvestigationDisposition,
  type InvestigationStatus,
} from "@/lib/investigation/types";
import { downloadBlob, safeName } from "@/lib/report/csv";
import { investigationToMarkdown } from "@/lib/report/markdown";

export default function InvestigationDetail({
  incident,
  record,
  onSaveRecord,
  onCompare,
  onClose,
}: {
  incident: InvestigationCase;
  record: AnalystRecord | null;
  onSaveRecord: (next: AnalystRecord) => Promise<void>;
  onCompare: (caseKey: string) => void;
  onClose: () => void;
}) {
  const [status, setStatus] = useState<InvestigationStatus>(record?.status ?? "New");
  const [disposition, setDisposition] = useState<InvestigationDisposition>(record?.disposition ?? "Unreviewed");
  const [note, setNote] = useState<string>(record?.note ?? "");
  const [saving, setSaving] = useState(false);
  const [saveMessage, setSaveMessage] = useState<string | null>(null);
  const [brief, setBrief] = useState<InvestigationBrief | null>(record?.brief ?? null);
  const [briefLoading, setBriefLoading] = useState(false);
  const [briefError, setBriefError] = useState<string | null>(null);
  const [highlightedEventId, setHighlightedEventId] = useState<string | null>(null);
  const closeBtn = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    closeBtn.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const dirty =
    status !== (record?.status ?? "New") ||
    disposition !== (record?.disposition ?? "Unreviewed") ||
    note !== (record?.note ?? "");

  const handleSave = async () => {
    setSaving(true);
    setSaveMessage(null);
    try {
      const next: AnalystRecord = {
        caseKey: incident.caseKey,
        status,
        disposition,
        note,
        updatedAt: new Date().toISOString(),
        ...(brief ? { brief } : {}),
      };
      await onSaveRecord(next);
      setSaveMessage(`Saved at ${formatReadableTimestamp(next.updatedAt)}`);
    } finally {
      setSaving(false);
    }
  };

  const handleGenerateBrief = async () => {
    setBriefLoading(true);
    setBriefError(null);
    try {
      const generated = await fetchInvestigationBrief(incident);
      setBrief(generated);
      // Persist brief alongside current analyst record without altering analyst's status/disposition/note
      await onSaveRecord({
        caseKey: incident.caseKey,
        status,
        disposition,
        note,
        updatedAt: record?.updatedAt ?? new Date().toISOString(),
        brief: generated,
      });
    } catch (err) {
      // Keep the investigation open and preserve analyst notes; offer local evidence summary
      const msg = err instanceof Error ? err.message : "Could not reach the brief endpoint.";
      setBriefError(`${msg} Your analyst notes remain preserved.`);
    } finally {
      setBriefLoading(false);
    }
  };

  const handleLocalSummaryFallback = async () => {
    setBriefError(null);
    const local = buildLocalEvidenceSummary(
      buildRedactedEvidence(incident),
      "Generated offline local evidence summary directly from structured incident evidence.",
    );
    setBrief(local);
    await onSaveRecord({
      caseKey: incident.caseKey,
      status,
      disposition,
      note,
      updatedAt: record?.updatedAt ?? new Date().toISOString(),
      brief: local,
    });
  };

  const handleExportMarkdown = () => {
    const currentRecord: AnalystRecord = {
      caseKey: incident.caseKey,
      status,
      disposition,
      note,
      updatedAt: record?.updatedAt ?? new Date().toISOString(),
      ...(brief ? { brief } : {}),
    };
    const md = investigationToMarkdown(incident, currentRecord, brief);
    const fileName = `investigation-${safeName(incident.id)}-${safeName(incident.sourceIp)}.md`;
    downloadBlob(fileName, md, "text/markdown;charset=utf-8");
  };

  const jumpToEvent = (eventId: string) => {
    setHighlightedEventId(eventId);
    const el = document.getElementById(`timeline-row-${eventId}`);
    if (el) {
      el.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  };

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/70" onClick={onClose}>
      <aside
        role="dialog"
        aria-modal="true"
        aria-labelledby="investigation-detail-title"
        onClick={(e) => e.stopPropagation()}
        className="scroll-thin flex h-full w-full flex-col overflow-y-auto border-l border-slate-800 bg-slate-950 p-4 sm:p-6 md:max-w-3xl"
      >
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
              <span className="font-mono font-semibold text-slate-300">{incident.id}</span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className={`font-semibold ${SEV[incident.priority].text}`}>
                Priority: {incident.priority}
              </span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="font-mono tabular-nums text-slate-300">Risk {incident.riskScore}/100</span>
              {incident.isSynthetic && (
                <>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className="text-amber-300">Synthetic sample data</span>
                </>
              )}
            </div>
            <h2 id="investigation-detail-title" className="text-xl font-semibold text-slate-100">
              {incident.title}
            </h2>
            <p className="text-sm text-slate-300">{incident.reason}</p>
          </div>
          <button
            ref={closeBtn}
            type="button"
            onClick={onClose}
            aria-label="Close investigation details"
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X size={20} />
          </button>
        </div>

        {/* Action toolbar */}
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleExportMarkdown}
            className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-100 hover:border-sky-500 hover:bg-slate-800"
          >
            <Download size={14} aria-hidden="true" />
            Export Markdown (.md)
          </button>
          <button
            type="button"
            onClick={() => onCompare(incident.caseKey)}
            className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-100 hover:border-sky-500 hover:bg-slate-800"
          >
            <GitCompare size={14} aria-hidden="true" />
            Compare with another case
          </button>
        </div>

        {/* Key metrics strip */}
        <dl className="mt-4 grid grid-cols-2 gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4 sm:grid-cols-4">
          <div>
            <dt className="text-xs text-slate-400">Time window</dt>
            <dd className="mt-1 font-mono text-xs tabular-nums text-slate-100">{incident.timeWindow.label}</dd>
          </div>
          <div>
            <dt className="text-xs text-slate-400">Login / request attempts</dt>
            <dd className="mt-1 font-mono text-sm font-semibold tabular-nums text-slate-100">
              {incident.counts.loginAttempts}{" "}
              <span className="text-xs font-normal text-slate-400">({incident.counts.totalEvents} events)</span>
            </dd>
          </div>
          <div>
            <dt className="text-xs text-slate-400">Failures / post-failure logins</dt>
            <dd className="mt-1 font-mono text-sm font-semibold tabular-nums text-slate-100">
              {incident.counts.failures} failed · {incident.counts.successAfterFailure} after
            </dd>
          </div>
          <div>
            <dt className="text-xs text-slate-400">Accounts &amp; sources</dt>
            <dd className="mt-1 font-mono text-xs text-slate-100">
              {incident.counts.distinctAccounts} acct · {incident.sourceIp}
            </dd>
          </div>
        </dl>

        {/* Analyst Judgment (independent of engine priority and brief text) */}
        <section aria-labelledby="analyst-judgment-heading" className="mt-6 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 id="analyst-judgment-heading" className="text-sm font-semibold text-slate-100">
                Analyst Judgment
              </h3>
              <p className="text-xs text-slate-400">
                Stored independently of engine priority and AI brief text. Preserved across refresh, restart, and file re-import.
              </p>
            </div>
            {saveMessage ? (
              <span role="status" className="inline-flex items-center gap-1 text-xs text-emerald-400">
                <Check size={13} aria-hidden="true" />
                {saveMessage}
              </span>
            ) : record?.updatedAt ? (
              <span className="text-xs text-slate-500">Last saved: {formatReadableTimestamp(record.updatedAt)}</span>
            ) : null}
          </div>

          <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="block text-xs text-slate-300">
              <span className="mb-1 block font-medium">Status</span>
              <select
                value={status}
                onChange={(e) => setStatus(e.target.value as InvestigationStatus)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              >
                {INVESTIGATION_STATUSES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </label>

            <label className="block text-xs text-slate-300">
              <span className="mb-1 block font-medium">Disposition</span>
              <select
                value={disposition}
                onChange={(e) => setDisposition(e.target.value as InvestigationDisposition)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              >
                {INVESTIGATION_DISPOSITIONS.map((d) => (
                  <option key={d} value={d}>
                    {d}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <label className="mt-3 block text-xs text-slate-300">
            <span className="mb-1 block font-medium">Analyst note</span>
            <textarea
              rows={3}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="Document verification steps, owner contact, or rationale for disposition..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500"
            />
          </label>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-slate-500">
              {dirty ? "Unsaved changes" : "All analyst changes saved"}
            </span>
            <button
              type="button"
              disabled={saving}
              onClick={() => void handleSave()}
              className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-sky-500 disabled:opacity-50"
            >
              <Save size={14} aria-hidden="true" />
              {saving ? "Saving..." : "Save analyst record"}
            </button>
          </div>
        </section>

        {/* Deterministic Detection Evidence */}
        <section aria-labelledby="detection-evidence-heading" className="mt-6 space-y-4">
          <h3 id="detection-evidence-heading" className="text-sm font-semibold text-slate-100">
            Detection Engine Findings
          </h3>

          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
            <div className="flex items-baseline justify-between gap-2">
              <h4 className="text-xs font-semibold text-sky-300">Layer 1 · Deterministic Rule Findings</h4>
              <span className="text-xs text-slate-400">
                {incident.rules.length} rule{incident.rules.length === 1 ? "" : "s"} triggered
              </span>
            </div>

            {incident.rules.length === 0 ? (
              <p className="mt-2 text-xs text-slate-400">
                No deterministic attack rule matched. All events stayed below configured thresholds.
              </p>
            ) : (
              <ul className="mt-3 divide-y divide-slate-800">
                {incident.rules.map((r) => (
                  <li key={r.ruleId} className="py-2.5 first:pt-0 last:pb-0">
                    <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                      <div>
                        <span className="font-mono font-semibold text-amber-300">{r.ruleId}</span>
                        <span className="mx-1.5 text-slate-600">·</span>
                        <span className="font-medium text-slate-100">{r.description}</span>
                      </div>
                      <span className="font-mono tabular-nums text-slate-300">
                        Observed {r.observedCount}x · {r.maxConfidence}% conf.
                      </span>
                    </div>
                    <p className="mt-1 text-xs text-slate-400">Threshold: {r.threshold}</p>
                    <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-xs">
                      <span className="text-slate-500">Event IDs:</span>
                      {r.eventIds.slice(0, 8).map((id) => (
                        <button
                          key={id}
                          type="button"
                          onClick={() => jumpToEvent(id)}
                          className="font-mono text-sky-400 underline-offset-2 hover:underline"
                        >
                          {id}
                        </button>
                      ))}
                      {r.eventIds.length > 8 && (
                        <span className="text-slate-500">+{r.eventIds.length - 8} more</span>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
            <div className="flex items-baseline justify-between gap-2">
              <h4 className="text-xs font-semibold text-sky-300">Layer 2 · Anomaly Score &amp; Historical Baseline</h4>
              <span className="font-mono text-xs tabular-nums text-slate-300">
                Max anomaly: {incident.anomaly.maxScore}/100 (avg {incident.anomaly.avgScore})
              </span>
            </div>
            <p className="mt-2 text-xs text-slate-300">
              <span className="text-slate-400">Anomaly triggers: </span>
              {incident.anomaly.triggers.length > 0 ? incident.anomaly.triggers.join("; ") : "None (0 statistical triggers on this window)"}
            </p>
            <p className="mt-1.5 text-xs text-slate-300">
              <span className="text-slate-400">Historical baseline: </span>
              {incident.baseline.available ? (
                <span>{incident.baseline.note}</span>
              ) : (
                <span className="text-amber-300/90">{incident.baseline.note}</span>
              )}
            </p>
          </div>
        </section>

        {/* Optional Gemini Investigation Brief / Local Evidence Summary */}
        <section aria-labelledby="investigation-brief-heading" className="mt-6 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
            <div>
              <h3 id="investigation-brief-heading" className="text-sm font-semibold text-slate-100">
                Investigation Brief (Optional Gemini / Local Summary)
              </h3>
              <p className="mt-0.5 text-xs text-slate-400">
                Sends minimum structured, redacted evidence only. Every factual claim is citation-checked against {incident.id}. Engine priority and analyst decisions remain independent.
              </p>
            </div>
            <button
              type="button"
              disabled={briefLoading}
              onClick={() => void handleGenerateBrief()}
              className="inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-sky-500 disabled:opacity-50"
            >
              {briefLoading ? (
                <>
                  <LoaderCircle size={14} className="animate-spin" aria-hidden="true" />
                  Generating...
                </>
              ) : (
                <>
                  <Sparkles size={14} aria-hidden="true" />
                  {brief ? "Regenerate investigation brief" : "Generate investigation brief"}
                </>
              )}
            </button>
          </div>

          {briefError && (
            <div role="alert" className="mt-3 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200">
              <p>{briefError}</p>
              <button
                type="button"
                onClick={() => void handleLocalSummaryFallback()}
                className="mt-2 rounded-md border border-amber-400/50 px-2.5 py-1 font-medium text-amber-100 hover:bg-amber-500/20"
              >
                Generate local evidence summary instead
              </button>
            </div>
          )}

          {!brief && !briefLoading && !briefError && (
            <p className="mt-3 text-xs text-slate-500">
              Click &ldquo;Generate investigation brief&rdquo; to request an optional server-side Gemini summary, or an offline Local evidence summary if no server API key is configured.
            </p>
          )}

          {brief && (
            <div className="mt-4 space-y-4 border-t border-slate-800 pt-4 text-sm">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400">
                <span className="font-semibold text-sky-300">{brief.label}</span>
                <span aria-hidden="true">·</span>
                <span className="text-emerald-400">
                  Citation check: {brief.citationCheck.verifiedEventIds.length} event ID
                  {brief.citationCheck.verifiedEventIds.length === 1 ? "" : "s"} verified,{" "}
                  {brief.citationCheck.rejectedEventIds.length} rejected
                </span>
                <span aria-hidden="true">·</span>
                <span>Advisory only</span>
              </div>

              {brief.fallbackReason && (
                <p className="rounded-lg border border-slate-700 bg-slate-950/70 px-3 py-2 text-xs text-slate-300">
                  {brief.fallbackReason}
                </p>
              )}

              <div className="space-y-3">
                <div>
                  <h4 className="text-xs font-semibold text-slate-200">1. Observed facts</h4>
                  <ul className="mt-1.5 space-y-1.5 text-xs leading-relaxed text-slate-200">
                    {brief.observedFacts.map((item, idx) => (
                      <li key={idx} className="space-y-1">
                        <span>{item.statement}</span>
                        <span className="ml-2 inline-flex flex-wrap gap-1.5 font-mono text-[11px] text-sky-400">
                          {item.citations.map((c) =>
                            /^EVT-\d{4}$/.test(c) ? (
                              <button
                                key={c}
                                type="button"
                                onClick={() => jumpToEvent(c)}
                                className="underline-offset-2 hover:underline"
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
                      </li>
                    ))}
                  </ul>
                </div>

                <div>
                  <h4 className="text-xs font-semibold text-slate-200">2. Possible interpretation</h4>
                  <ul className="mt-1.5 space-y-1.5 text-xs leading-relaxed text-slate-300">
                    {brief.possibleInterpretation.map((item, idx) => (
                      <li key={idx}>
                        {item.statement}
                        {item.citations.length > 0 && (
                          <span className="ml-2 font-mono text-[11px] text-slate-400">
                            [{item.citations.join(", ")}]
                          </span>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <h4 className="text-xs font-semibold text-slate-200">3. Missing evidence</h4>
                    <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs leading-relaxed text-slate-300">
                      {brief.missingEvidence.map((m, idx) => (
                        <li key={idx}>{m}</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <h4 className="text-xs font-semibold text-slate-200">4. Next manual check</h4>
                    <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs leading-relaxed text-slate-300">
                      {brief.nextManualCheck.map((n, idx) => (
                        <li key={idx}>{n}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              </div>
            </div>
          )}
        </section>

        {/* Ordered Event Timeline */}
        <section aria-labelledby="ordered-events-heading" className="mt-6 space-y-2.5 pb-6">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 id="ordered-events-heading" className="flex items-center gap-1.5 text-sm font-semibold text-slate-100">
              <FileText size={15} className="text-sky-400" aria-hidden="true" />
              Ordered Event Evidence ({incident.events.length})
            </h3>
            <span className="text-xs text-slate-400">Original event IDs match timeline, comparison, brief, and export</span>
          </div>

          <div className="scroll-thin overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/50">
            <table className="w-full min-w-[640px] text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="px-3 py-2.5">Event ID</th>
                  <th className="px-3 py-2.5">Timestamp</th>
                  <th className="px-3 py-2.5">Account / Path</th>
                  <th className="px-3 py-2.5">Action</th>
                  <th className="px-3 py-2.5">Rules</th>
                  <th className="px-3 py-2.5 text-right">Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {incident.events.map((ev) => {
                  const isHighlighted = highlightedEventId === ev.eventId;
                  const actionLabel =
                    incident.format === "ssh"
                      ? ev.sshEvent ?? "other"
                      : `${ev.method ?? ""} ${ev.status ?? ""}`.trim();
                  return (
                    <tr
                      key={ev.eventId}
                      id={`timeline-row-${ev.eventId}`}
                      className={
                        isHighlighted
                          ? "bg-sky-500/20"
                          : ev.isThreat
                            ? "bg-rose-500/5"
                            : ""
                      }
                    >
                      <td className="whitespace-nowrap px-3 py-2 font-mono font-semibold text-sky-300">
                        {ev.eventId}
                        <span className="ml-1 text-[10px] font-normal text-slate-500">L{ev.lineNo}</span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 font-mono tabular-nums text-slate-300">
                        {formatReadableTimestamp(ev.timestamp)}
                      </td>
                      <td className="max-w-[160px] truncate px-3 py-2 font-mono text-slate-200" title={ev.username ?? ev.path ?? ""}>
                        {ev.username ?? ev.path ?? "—"}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 font-mono text-slate-300">{actionLabel}</td>
                      <td className="whitespace-nowrap px-3 py-2 font-mono text-amber-300">
                        {ev.ruleIds.length > 0 ? ev.ruleIds.join(", ") : "—"}
                      </td>
                      <td className={`whitespace-nowrap px-3 py-2 text-right font-mono font-semibold tabular-nums ${SEV[ev.severity].text}`}>
                        {ev.riskScore}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      </aside>
    </div>
  );
}
