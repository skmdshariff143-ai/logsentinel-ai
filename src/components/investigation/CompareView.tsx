"use client";

import { ArrowLeftRight, Download, Eye, GitCompare } from "lucide-react";
import { compareIncidentsById } from "@/lib/investigation/comparisonEngine";
import type { AnalystRecord, InvestigationCase } from "@/lib/investigation/types";
import { SEV } from "@/lib/client/theme";
import { downloadBlob, safeName } from "@/lib/report/csv";
import { investigationToMarkdown } from "@/lib/report/markdown";
import { Empty } from "@/components/dashboard/ui";
import { savedWhere, type RecordSaveState } from "@/lib/storage/save-outcome";

/** Same labelling as the detail export: after a failed or conflicting save the stored time is not a save time. */
export function compareExport(c: InvestigationCase, record: AnalystRecord | null, saveState?: RecordSaveState): string {
  const unsaved = saveState === "failed" || saveState === "conflict";
  return investigationToMarkdown(c, record && unsaved ? { ...record, updatedAt: "" } : record, null, {
    unsaved,
    savedWhere: saveState && saveState !== "saved" ? savedWhere(saveState) : null,
  });
}

export default function CompareView({
  incidents,
  benignWindows,
  records,
  saveStates,
  leftKey,
  rightKey,
  onChangeLeft,
  onChangeRight,
  onSwap,
  onOpenCase,
  onLoadSample,
}: {
  incidents: InvestigationCase[];
  benignWindows: InvestigationCase[];
  records: Record<string, AnalystRecord>;
  saveStates: Record<string, RecordSaveState>;
  leftKey: string;
  rightKey: string;
  onChangeLeft: (key: string) => void;
  onChangeRight: (key: string) => void;
  onSwap: () => void;
  onOpenCase: (c: InvestigationCase) => void;
  onLoadSample: () => void;
}) {
  const allCases = [...incidents, ...benignWindows];

  if (allCases.length < 2) {
    return (
      <Empty>
        <p className="text-base font-semibold text-slate-100">Need at least two cases to compare</p>
        <p className="mx-auto mt-1.5 max-w-lg text-sm text-slate-400">
          Load the synthetic sample investigation to compare the top-ranked SSH login-after-failures sequence against failures spread across many accounts or the benign office NAT window.
        </p>
        <div className="mt-4">
          <button
            type="button"
            onClick={onLoadSample}
            className="rounded-lg bg-sky-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-sky-500"
          >
            Load sample investigation
          </button>
        </div>
      </Empty>
    );
  }

  const resolvedLeft = allCases.find((c) => c.caseKey === leftKey || c.id === leftKey) ?? allCases[0];
  const resolvedRight =
    allCases.find((c) => (c.caseKey === rightKey || c.id === rightKey) && c.caseKey !== resolvedLeft.caseKey) ??
    allCases.find((c) => c.caseKey !== resolvedLeft.caseKey) ??
    allCases[1];

  const result = compareIncidentsById(resolvedLeft.id, resolvedRight.id, allCases);
  if (!result.ok) {
    return <Empty>{result.error}</Empty>;
  }

  const comparison = result.comparison;
  const { left, right, overlap } = comparison;

  const exportCase = (c: InvestigationCase) => {
    const md = compareExport(c, records[c.caseKey] ?? null, saveStates[c.caseKey]);
    downloadBlob(`investigation-${safeName(c.id)}-${safeName(c.sourceIp)}.md`, md, "text/markdown;charset=utf-8");
  };

  const renderOptions = () => (
    <>
      {incidents.length > 0 && (
        <optgroup label="Flagged Incidents">
          {incidents.map((c) => (
            <option key={c.caseKey} value={c.caseKey}>
              {c.id} · {c.priority} ({c.riskScore}) · {c.sourceIp} — {c.title}
            </option>
          ))}
        </optgroup>
      )}
      {benignWindows.length > 0 && (
        <optgroup label="Benign Activity Windows">
          {benignWindows.map((c) => (
            <option key={c.caseKey} value={c.caseKey}>
              {c.id} · Benign · {c.sourceIp} ({c.counts.failures} failed / {c.counts.successes} succeeded)
            </option>
          ))}
        </optgroup>
      )}
    </>
  );

  return (
    <div className="space-y-6">
      {/* Selector controls */}
      <section aria-label="Select two investigations to compare" className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-[1fr_auto_1fr] lg:items-end">
          <label className="block text-xs text-slate-300">
            <span className="mb-1.5 block font-semibold text-slate-200">Case A</span>
            <select
              value={left.caseKey}
              onChange={(e) => onChangeLeft(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
            >
              {renderOptions()}
            </select>
          </label>

          <button
            type="button"
            onClick={onSwap}
            aria-label="Swap Case A and Case B"
            className="inline-flex items-center justify-center gap-1.5 self-center rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-sky-500 hover:text-white lg:mb-0.5"
          >
            <ArrowLeftRight size={14} aria-hidden="true" />
            Swap
          </button>

          <label className="block text-xs text-slate-300">
            <span className="mb-1.5 block font-semibold text-slate-200">Case B</span>
            <select
              value={right.caseKey}
              onChange={(e) => onChangeRight(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
            >
              {renderOptions()}
            </select>
          </label>
        </div>

        {incidents[0] && benignWindows[0] && (
          <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-slate-800 pt-3 text-xs">
            <span className="text-slate-400">Quick comparisons:</span>
            <button
              type="button"
              onClick={() => {
                onChangeLeft(incidents[0].caseKey);
                onChangeRight(benignWindows[0].caseKey);
              }}
              className="rounded-md border border-slate-700 px-2.5 py-1 text-slate-200 hover:border-sky-500 hover:text-white"
            >
              {incidents[0].id} (Top incident) vs {benignWindows[0].id} (Benign NAT)
            </button>
            {incidents[1] && (
              <button
                type="button"
                onClick={() => {
                  onChangeLeft(incidents[0].caseKey);
                  onChangeRight(incidents[1].caseKey);
                }}
                className="rounded-md border border-slate-700 px-2.5 py-1 text-slate-200 hover:border-sky-500 hover:text-white"
              >
                {incidents[0].id} vs {incidents[1].id}
              </button>
            )}
          </div>
        )}
      </section>

      {/* Overlapping metadata & failure/success rate summary */}
      <dl
        aria-label="Overlapping metadata summary"
        className="grid grid-cols-1 gap-3 rounded-xl border border-slate-800 bg-slate-900/60 p-4 sm:grid-cols-2 lg:grid-cols-4"
      >
        <div>
          <dt className="text-xs text-slate-400">Time window overlap</dt>
          <dd className="mt-1 text-xs font-medium text-slate-100">{overlap.timeWindow.label}</dd>
        </div>
        <div>
          <dt className="text-xs text-slate-400">Accounts involved &amp; overlap</dt>
          <dd className="mt-1 font-mono text-xs tabular-nums text-slate-100">
            {left.id}: {left.counts.distinctAccounts} · {right.id}: {right.counts.distinctAccounts}
          </dd>
          <dd className="mt-0.5 text-xs text-slate-400">
            {overlap.sharedAccounts.length > 0
              ? `Shared: ${overlap.sharedAccounts.join(", ")}`
              : "0 overlapping accounts"}
          </dd>
        </div>
        <div>
          <dt className="text-xs text-slate-400">Failure / success rates</dt>
          <dd className="mt-1 font-mono text-xs tabular-nums text-slate-100">
            {left.id}: {overlap.leftRates.failureRateLabel} fail / {overlap.leftRates.successRateLabel} ok
          </dd>
          <dd className="mt-0.5 font-mono text-xs tabular-nums text-slate-400">
            {right.id}: {overlap.rightRates.failureRateLabel} fail / {overlap.rightRates.successRateLabel} ok
          </dd>
        </div>
        <div>
          <dt className="text-xs text-slate-400">Shared detection rules</dt>
          <dd className="mt-1 font-mono text-xs text-slate-100">
            {overlap.sharedRuleIds.length > 0 ? overlap.sharedRuleIds.join(", ") : "None shared"}
          </dd>
          <dd className="mt-0.5 text-xs text-slate-400">
            {overlap.sharedSources.length > 0 ? `Same source (${overlap.sharedSources[0]})` : "Distinct source IPs"}
          </dd>
        </div>
      </dl>

      {/* Dynamic "Why these cases differ" panel */}
      <section aria-labelledby="why-differ-heading" className="rounded-xl border border-slate-700/80 bg-slate-900/90 p-5">
        <div className="flex items-center gap-2">
          <GitCompare size={17} className="text-sky-400" aria-hidden="true" />
          <h2 id="why-differ-heading" className="text-base font-semibold text-slate-100">
            Why these cases differ
          </h2>
        </div>
        <ul className="mt-3 space-y-2 text-sm leading-relaxed text-slate-200">
          {comparison.differences.map((diff, idx) => (
            <li key={idx} className="flex gap-2.5">
              <span className="font-mono text-xs text-sky-400">0{idx + 1}.</span>
              <span>{diff}</span>
            </li>
          ))}
        </ul>
      </section>

      {/* Case headers side by side */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {[
          { label: "Case A", item: left },
          { label: "Case B", item: right },
        ].map(({ label, item }) => {
          const rec = records[item.caseKey];
          return (
            <div key={`${label}-${item.caseKey}`} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
                  <span className="font-semibold text-slate-400">{label}</span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className="font-mono text-slate-200">{item.id}</span>
                  <span aria-hidden="true" className="text-slate-600">·</span>
                  <span className={`font-semibold ${SEV[item.priority].text}`}>
                    {item.priority} ({item.riskScore}/100)
                  </span>
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => onOpenCase(item)}
                    className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-sky-500 hover:text-white"
                  >
                    <Eye size={12} aria-hidden="true" />
                    Inspect
                  </button>
                  <button
                    type="button"
                    onClick={() => exportCase(item)}
                    className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-sky-500 hover:text-white"
                  >
                    <Download size={12} aria-hidden="true" />
                    .md
                  </button>
                </div>
              </div>
              <h3 className="mt-2 text-base font-semibold text-slate-100">{item.title}</h3>
              <p className="mt-1 text-xs text-slate-300">{item.reason}</p>
              <p className="mt-2 text-xs text-slate-400">
                Analyst status: <span className="text-slate-200">{rec?.status ?? "New"}</span> · Disposition:{" "}
                <span className="text-slate-200">{rec?.disposition ?? "Unreviewed"}</span>
              </p>
            </div>
          );
        })}
      </div>

      {/* Side-by-side comparison matrix */}
      <section aria-label="Side by side field comparison" className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/50">
        <div className="hidden grid-cols-[220px_1fr_1fr] border-b border-slate-800 bg-slate-950/70 px-4 py-2.5 text-xs font-semibold text-slate-400 md:grid">
          <div>Comparison field</div>
          <div>
            Case A · <span className="font-mono text-slate-200">{left.id}</span> ({left.sourceIp})
          </div>
          <div>
            Case B · <span className="font-mono text-slate-200">{right.id}</span> ({right.sourceIp})
          </div>
        </div>

        <div className="divide-y divide-slate-800">
          {comparison.dimensions.map((dim) => (
            <div
              key={dim.key}
              className="grid grid-cols-1 gap-4 p-4 md:grid-cols-[220px_1fr_1fr] md:items-start"
            >
              <div className="text-xs font-semibold text-slate-200">{dim.label}</div>

              {/* Left case */}
              <div className="space-y-1">
                <div className="text-[11px] font-medium text-slate-500 md:hidden">
                  Case A ({left.id})
                </div>
                <div className="text-sm font-medium tabular-nums text-slate-100">{dim.leftSummary}</div>
                {dim.leftDetail && <p className="text-xs leading-relaxed text-slate-400">{dim.leftDetail}</p>}
                {dim.leftEventIds.length > 0 && (
                  <p className="font-mono text-[11px] text-sky-400">
                    IDs: {dim.leftEventIds.slice(0, 10).join(", ")}
                    {dim.leftEventIds.length > 10 ? ` (+${dim.leftEventIds.length - 10} more)` : ""}
                  </p>
                )}
              </div>

              {/* Right case */}
              <div className="space-y-1 border-t border-slate-800/70 pt-3 md:border-t-0 md:pt-0">
                <div className="text-[11px] font-medium text-slate-500 md:hidden">
                  Case B ({right.id})
                </div>
                <div className="text-sm font-medium tabular-nums text-slate-100">{dim.rightSummary}</div>
                {dim.rightDetail && <p className="text-xs leading-relaxed text-slate-400">{dim.rightDetail}</p>}
                {dim.rightEventIds.length > 0 && (
                  <p className="font-mono text-[11px] text-sky-400">
                    IDs: {dim.rightEventIds.slice(0, 10).join(", ")}
                    {dim.rightEventIds.length > 10 ? ` (+${dim.rightEventIds.length - 10} more)` : ""}
                  </p>
                )}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
