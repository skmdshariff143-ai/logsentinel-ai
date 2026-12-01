"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Download, FileText, GitCompare, Save, X } from "lucide-react";
import { EVENT_REF_BUTTON, SEV } from "@/lib/client/theme";
import { formatReadableTimestamp } from "@/lib/investigation/builder";
import { sortLoginLinks } from "@/lib/investigation/loginLinks";
import type {
  AnalystRecord,
  InvestigationBrief,
  InvestigationCase,
  InvestigationDisposition,
  InvestigationStatus,
  LoginLinkStatus,
} from "@/lib/investigation/types";
import { downloadBlob, safeName } from "@/lib/report/csv";
import { investigationToMarkdown } from "@/lib/report/markdown";
import { savedWhere } from "@/lib/storage/save-outcome";
import { defaultAnalystRecord } from "@/hooks/useInvestigationStorage";
import InvestigationBriefPanel from "./InvestigationBriefPanel";
import StatusDispositionControls, { type SaveIndicatorState } from "./StatusDispositionControls";

const HIGHLIGHT_MS = 2500;
const LINK_STATUS_LABEL: Record<LoginLinkStatus, string> = {
  linked: "Linked",
  uncertain: "Uncertain",
  "not-linked": "Not linked",
};
const LINK_STATUS_CLASS: Record<LoginLinkStatus, string> = {
  linked: "border-rose-500/40 bg-rose-500/10 text-rose-200",
  uncertain: "border-amber-500/40 bg-amber-500/10 text-amber-200",
  "not-linked": "border-slate-600 bg-slate-800 text-slate-300",
};
const MAX_LINKS_SHOWN = 6;
const MAX_REFS_SHOWN = 8;

/**
 * What to auto-save when a brief arrives: the brief on top of the latest saved record, never with unsaved status,
 * disposition or note. Null after a failed or conflicting save, so the brief cannot re-send that record.
 */
export function briefSaveRecord(
  caseKey: string,
  latest: AnalystRecord | null,
  saveState: SaveIndicatorState,
  brief: InvestigationBrief,
): AnalystRecord | null {
  if (saveState === "failed" || saveState === "conflict") return null;
  return { ...(latest ?? defaultAnalystRecord(caseKey)), brief };
}

/** Where Tab must wrap to among the dialog's focusable elements; null lets the browser move focus. */
export function trapTabIndex(count: number, index: number, shift: boolean): number | null {
  if (count === 0) return null;
  if (shift) return index <= 0 ? count - 1 : null;
  return index < 0 || index === count - 1 ? 0 : null;
}

interface Draft {
  status: InvestigationStatus;
  disposition: InvestigationDisposition;
  note: string;
}

const draftOf = (r: AnalystRecord | null): Draft => ({
  status: r?.status ?? "New",
  disposition: r?.disposition ?? "Unreviewed",
  note: r?.note ?? "",
});

const normalDisposition = (d: Draft) => d.disposition.trim() || "Unreviewed";

const sameDraft = (a: Draft, b: Draft) =>
  a.status === b.status && normalDisposition(a) === normalDisposition(b) && a.note === b.note;

/** The brief to show and save: one this tab just generated, else the one on the record the draft follows. */
export const currentBrief = (generated: InvestigationBrief | null, base: AnalystRecord | null) =>
  generated ?? base?.brief ?? null;

/** A brief generated here stays until the record carries that same brief, so the next save still includes it. */
export const keepGenerated = (generated: InvestigationBrief | null, record: AnalystRecord | null) =>
  generated && record?.brief?.generatedAt !== generated.generatedAt ? generated : null;

/**
 * Where the form stands when `record` arrives. An unedited draft follows a newer record; an edited one stays
 * and is flagged stale only if the record's status, disposition or note differ from the base, so a save cannot
 * silently replace what another tab wrote. A record equal to the draft is this tab's own save and is adopted.
 */
export function reconcileDraft(
  draft: Draft,
  base: AnalystRecord | null,
  record: AnalystRecord | null,
): { base: AnalystRecord | null; draft: Draft; stale: boolean } {
  if (!record) return { base: record, draft, stale: false };
  const edited = !sameDraft(draft, draftOf(base));
  const newer = Date.parse(record.updatedAt) > (Date.parse(base?.updatedAt ?? "") || 0);
  const changed = !sameDraft(draftOf(record), draftOf(base));
  if (newer && edited && changed && !sameDraft(draft, draftOf(record))) return { base, draft, stale: true };
  return { base: record, draft: edited ? draft : draftOf(record), stale: false };
}

export default function InvestigationDetail({
  incident,
  record,
  apiKeyAvailable = false,
  onSaveRecord,
  saveState = "idle",
  onRetrySave,
  conflictAt,
  onCompare,
  onClose,
  initialEventId,
}: {
  incident: InvestigationCase;
  record: AnalystRecord | null;
  apiKeyAvailable?: boolean;
  onSaveRecord: (next: AnalystRecord) => Promise<void>;
  saveState?: SaveIndicatorState;
  onRetrySave?: () => void;
  conflictAt?: string;
  onCompare?: (caseKey: string) => void;
  onClose: () => void;
  /** Row to scroll to, focus and highlight right after the dialog opens. */
  initialEventId?: string;
}) {
  const [status, setStatus] = useState<InvestigationStatus>(record?.status ?? "New");
  const [disposition, setDisposition] = useState<InvestigationDisposition>(record?.disposition ?? "Unreviewed");
  const [note, setNote] = useState<string>(record?.note ?? "");
  // `base` is the record the draft started from; `stale` means a newer one arrived while the draft was edited
  // A brief generated here and not yet on the record; otherwise the brief is the record's
  const [generated, setGenerated] = useState<InvestigationBrief | null>(null);
  const [sync, setSync] = useState({ seen: record, base: record, stale: false });
  if (record !== sync.seen) {
    const next = reconcileDraft({ status, disposition, note }, sync.base, record);
    setSync({ seen: record, base: next.base, stale: next.stale });
    if (!next.stale) setGenerated(keepGenerated(generated, record));
    setStatus(next.draft.status);
    setDisposition(next.draft.disposition);
    setNote(next.draft.note);
  }
  const { base, stale } = sync;
  const brief = currentBrief(generated, base);
  const [saving, setSaving] = useState(false);
  const [highlightedEventId, setHighlightedEventId] = useState<string | null>(initialEventId ?? null);
  const [briefUnsaved, setBriefUnsaved] = useState(false);
  // A brief can resolve long after the click; this holds what is current then, and null once the dialog is gone
  const latest = useRef<{ record: AnalystRecord | null; saveState: SaveIndicatorState } | null>(null);
  const closeBtn = useRef<HTMLButtonElement>(null);
  const dialog = useRef<HTMLElement>(null);
  const highlightTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    closeBtn.current?.focus();
  }, [onClose]);

  useEffect(
    () => () => {
      if (highlightTimer.current) clearTimeout(highlightTimer.current);
    },
    [],
  );

  useEffect(() => {
    latest.current = { record, saveState };
    return () => {
      latest.current = null;
    };
  }, [record, saveState]);

  const normalizedDisposition = disposition.trim() || "Unreviewed";
  const dirty =
    briefUnsaved ||
    !sameDraft({ status, disposition, note }, draftOf(base));
  const shownState: SaveIndicatorState = stale ? "conflict" : saveState;
  const saveProblem = shownState === "failed" || shownState === "conflict";
  const where = shownState === "idle" ? null : savedWhere(shownState);
  const allSaved = shownState === "idle" || shownState === "saved" || shownState === "saved-server-only";

  const confirmDiscard = useCallback(
    () => !dirty || window.confirm("Discard unsaved changes to this investigation?"),
    [dirty],
  );
  const requestClose = useCallback(() => {
    if (confirmDiscard()) onClose();
  }, [confirmDiscard, onClose]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") requestClose();
      if (e.key !== "Tab" || !dialog.current) return;
      const items = [
        ...dialog.current.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), input:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      ];
      const target = trapTabIndex(items.length, items.indexOf(document.activeElement as HTMLElement), e.shiftKey);
      if (target === null) return;
      e.preventDefault();
      items[target].focus();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [requestClose]);

  const handleSave = async (overwrite = false) => {
    if (stale && !overwrite) return;
    setSaving(true);
    try {
      const next: AnalystRecord = {
        caseKey: incident.caseKey,
        status,
        disposition: normalizedDisposition,
        note,
        updatedAt: new Date().toISOString(),
        ...(brief ? { brief } : {}),
      };
      setDisposition(normalizedDisposition);
      setBriefUnsaved(false);
      await onSaveRecord(next);
    } finally {
      setSaving(false);
    }
  };

  const useNewer = () => {
    const draft = draftOf(record);
    setStatus(draft.status);
    setDisposition(draft.disposition);
    setNote(draft.note);
    setSync({ seen: record, base: record, stale: false });
    setGenerated(null);
    setBriefUnsaved(false);
  };

  const handleBriefGenerated = async (newBrief: InvestigationBrief) => {
    // shortcut: a brief that resolves after the dialog closed is dropped; keep pending briefs in the storage hook if analysts need them
    if (!latest.current) return;
    setGenerated(newBrief);
    const next = briefSaveRecord(incident.caseKey, latest.current.record, latest.current.saveState, newBrief);
    setBriefUnsaved(!next);
    if (next) await onSaveRecord(next);
  };

  const handleExportMarkdown = () => {
    const currentRecord: AnalystRecord = {
      caseKey: incident.caseKey,
      status,
      disposition: normalizedDisposition,
      note,
      // After a failed save the stored time belongs to the attempt, not to a save
      updatedAt: saveProblem ? "" : (record?.updatedAt ?? ""),
      ...(brief ? { brief } : {}),
    };
    const md = investigationToMarkdown(incident, currentRecord, brief, {
      unsaved: dirty || saveProblem,
      // "saved" needs no qualifier beside the time
      savedWhere: shownState === "saved" ? null : where,
      savedLabel: shownState === "server-copy" ? "record time" : "last saved",
    });
    const fileName = `investigation-${safeName(incident.id)}-${safeName(incident.sourceIp)}.md`;
    downloadBlob(fileName, md, "text/markdown;charset=utf-8");
  };

  const flashRow = useCallback((eventId: string) => {
    if (highlightTimer.current) clearTimeout(highlightTimer.current);
    highlightTimer.current = setTimeout(() => setHighlightedEventId(null), HIGHLIGHT_MS);
    const el = document.getElementById(`evt-row-${eventId}`);
    if (el) {
      el.scrollIntoView({ block: "center" });
      el.focus({ preventScroll: true });
    }
  }, []);

  const jumpToEvent = (eventId: string) => {
    setHighlightedEventId(eventId);
    flashRow(eventId);
  };

  useEffect(() => {
    if (initialEventId) flashRow(initialEventId);
  }, [initialEventId, flashRow]);

  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/70" onClick={requestClose}>
      <aside
        ref={dialog}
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
            onClick={requestClose}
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
          {onCompare && (
            <button
              type="button"
              onClick={() => {
                if (confirmDiscard()) onCompare(incident.caseKey);
              }}
              className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-100 hover:border-sky-500 hover:bg-slate-800"
            >
              <GitCompare size={14} aria-hidden="true" />
              Compare with another case
            </button>
          )}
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
            <dt className="text-xs text-slate-400">Failures / linked logins</dt>
            <dd className="mt-1 font-mono text-sm font-semibold tabular-nums text-slate-100">
              {incident.counts.failures} failed · {incident.counts.successAfterFailure} linked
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
                Stored independently of engine priority and AI brief text. The save status shows where this record was stored.
              </p>
            </div>
            {record?.updatedAt && !saveProblem && shownState !== "saving" ? (
              <span className="text-xs text-slate-500">
                {`${shownState === "server-copy" ? "Record time" : "Last saved"}: ${formatReadableTimestamp(record.updatedAt)}${where ? ` (${where})` : ""}`}
              </span>
            ) : null}
          </div>

          <StatusDispositionControls
            status={status}
            disposition={disposition}
            onStatusChange={setStatus}
            onDispositionChange={setDisposition}
            disabled={saving}
            saveState={saving ? "saving" : shownState}
            onRetrySave={stale ? () => void handleSave(true) : onRetrySave}
            onUseNewer={stale ? useNewer : undefined}
            conflictAt={stale ? record?.updatedAt : conflictAt}
          />

          <label className="mt-3 block text-xs text-slate-300">
            <span className="mb-1 block font-medium">Analyst note</span>
            <textarea
              rows={3}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              maxLength={4000}
              placeholder="Document verification steps, owner contact, or rationale for disposition..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500"
            />
          </label>

          <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs text-slate-500">
              {dirty
                ? "Unsaved changes"
                : saveProblem || shownState === "saving"
                  ? ""
                  : !record?.updatedAt
                    ? "No saved record for this case"
                    : shownState === "server-copy"
                      ? "No unsaved changes"
                      : `All analyst changes saved${allSaved ? "" : " in this browser"}`}
            </span>
            <button
              type="button"
              disabled={saving || stale}
              onClick={() => void handleSave()}
              className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg bg-sky-600 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-sky-500 disabled:opacity-50"
            >
              <Save size={14} aria-hidden="true" />
              {saving ? "Saving..." : "Save analyst record"}
            </button>
          </div>
        </section>

        {briefUnsaved && (
          <p role="alert" className="mt-4 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
            The new investigation brief is not saved because the last save failed or conflicted. Use “Save analyst
            record” to save it with your record.
          </p>
        )}

        {/* Why these events are linked */}
        {(incident.loginLinks.length > 0 || incident.legacyAssociation) && (
          <section aria-labelledby="login-links-heading" className="mt-6 rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <h3 id="login-links-heading" className="text-sm font-semibold text-slate-100">
              Why these events are linked
            </h3>
            <p className="mt-0.5 text-xs text-slate-400">
              A login is linked only when earlier failures name the same account, come from the same source, and fall inside the time window.
            </p>
            {incident.legacyAssociation && (
              <p role="note" className="mt-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                {incident.legacyAssociation}
              </p>
            )}
            <ul className="mt-3 space-y-3">
              {sortLoginLinks(incident.loginLinks)
                .slice(0, MAX_LINKS_SHOWN)
                .map((link) => (
                  <li key={link.successEventId} className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className={`rounded-full border px-2 py-0.5 font-semibold ${LINK_STATUS_CLASS[link.status]}`}>
                        {LINK_STATUS_LABEL[link.status]}
                      </span>
                      <span className="text-slate-300">
                        Account <span className="font-mono text-slate-100">{link.account ?? "unknown"}</span> from{" "}
                        <span className="font-mono text-slate-100">{link.sourceIp}</span>
                      </span>
                    </div>
                    <p className="mt-1.5 text-xs text-slate-200">{link.observed}</p>
                    <dl className="mt-2 grid grid-cols-2 gap-2 text-xs sm:grid-cols-3">
                      <div>
                        <dt className="text-slate-500">Elapsed</dt>
                        <dd className="font-mono text-slate-200">{link.elapsedSeconds === null ? "n/a" : `${link.elapsedSeconds}s`}</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Window</dt>
                        <dd className="font-mono text-slate-200">{link.windowSeconds}s</dd>
                      </div>
                      <div>
                        <dt className="text-slate-500">Failures cited</dt>
                        <dd className="font-mono text-slate-200">{link.failureCount}</dd>
                      </div>
                    </dl>
                    <div className="mt-2 flex flex-wrap items-center gap-1.5 text-xs">
                      <span className="text-slate-500">Failures:</span>
                      {link.failureEventIds.slice(0, MAX_REFS_SHOWN).map((id) => (
                        <button
                          key={id}
                          type="button"
                          onClick={() => jumpToEvent(id)}
                          aria-label={`Show failed attempt ${id} in the event timeline`}
                          className={EVENT_REF_BUTTON}
                        >
                          {id}
                        </button>
                      ))}
                      {link.failureCount > MAX_REFS_SHOWN && (
                        <span className="text-slate-500">+{link.failureCount - MAX_REFS_SHOWN} more</span>
                      )}
                      <span className="ml-2 text-slate-500">Login:</span>
                      <button
                        type="button"
                        onClick={() => jumpToEvent(link.successEventId)}
                        aria-label={`Show accepted login ${link.successEventId} in the event timeline`}
                        className={EVENT_REF_BUTTON}
                      >
                        {link.successEventId}
                      </button>
                    </div>
                  </li>
                ))}
            </ul>
            {incident.loginLinks.length > MAX_LINKS_SHOWN && (
              <p className="mt-2 text-xs text-slate-500">+{incident.loginLinks.length - MAX_LINKS_SHOWN} more relationships; all are included in the Markdown export.</p>
            )}
          </section>
        )}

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
                          className={EVENT_REF_BUTTON}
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

        {brief && !brief.linkBasis && incident.loginLinks.length > 0 && (
          <p role="note" className="mt-6 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
            This brief was saved by an earlier version that linked logins by source IP only. Regenerate it to use the account-and-window check above.
          </p>
        )}

        {/* Optional Gemini Investigation Brief / Local Summary Generator */}
        <InvestigationBriefPanel
          incident={incident}
          brief={brief}
          apiKeyAvailable={apiKeyAvailable}
          onBriefGenerated={handleBriefGenerated}
          onJumpToEvent={jumpToEvent}
        />

        {/* Ordered Event Timeline */}
        <section aria-labelledby="ordered-events-heading" className="mt-6 space-y-2.5 pb-6">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 id="ordered-events-heading" className="flex items-center gap-1.5 text-sm font-semibold text-slate-100">
              <FileText size={15} className="text-sky-400" aria-hidden="true" />
              Ordered Event Evidence ({incident.events.length})
            </h3>
            <span className="text-xs text-slate-400">Event IDs come from original line numbers and match across comparison, brief, Markdown, CSV and PDF</span>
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
                      id={`evt-row-${ev.eventId}`}
                      tabIndex={-1}
                      className={
                        isHighlighted
                          ? "bg-sky-500/20 outline outline-2 outline-sky-400"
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
