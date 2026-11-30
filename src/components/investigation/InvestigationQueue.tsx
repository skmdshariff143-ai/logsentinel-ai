"use client";

import { ArrowRight, GitCompare, ShieldAlert, ShieldCheck } from "lucide-react";
import type { AnalystRecord, InvestigationCase } from "@/lib/investigation/types";
import { SEV } from "@/lib/client/theme";
import { Empty } from "@/components/dashboard/ui";
import { DEFAULT_QUEUE_VIEW, filterCases, type QueueView } from "@/lib/investigation/filters";

function PriorityLabel({ priority, riskScore }: { priority: InvestigationCase["priority"]; riskScore: number }) {
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-semibold ${SEV[priority].text}`}>
      <span>{priority}</span>
      <span className="font-mono tabular-nums text-slate-400">({riskScore})</span>
    </span>
  );
}

const BENIGN_CAP = 8;

export default function InvestigationQueue({
  incidents,
  benignWindows,
  records,
  compareIds,
  onToggleCompare,
  onClearCompare,
  onCompareNow,
  onComparePair,
  onOpenCase,
  onLoadSample,
  hasResult,
  view,
  onViewChange,
}: {
  incidents: InvestigationCase[];
  benignWindows: InvestigationCase[];
  records: Record<string, AnalystRecord>;
  compareIds: string[];
  onToggleCompare: (caseKey: string) => void;
  onClearCompare: () => void;
  onCompareNow: () => void;
  onComparePair: (leftKey: string, rightKey: string) => void;
  onOpenCase: (c: InvestigationCase) => void;
  onLoadSample: () => void;
  hasResult: boolean;
  view: QueueView;
  onViewChange: (next: QueueView) => void;
}) {
  if (!hasResult) {
    return (
      <Empty>
        <p className="text-base font-semibold text-slate-100">No investigation loaded yet</p>
        <p className="mx-auto mt-1.5 max-w-lg text-sm text-slate-400">
          Load the synthetic sample investigation to see a ranked incident queue with a login linked to repeated same-account failures, failures spread across many accounts, and a benign office NAT comparison window—or upload your own Apache/SSH log file.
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

  const filtering = view.q.trim() !== "";
  const shownIncidents = filterCases(incidents, view.q);
  const matchedBenign = filterCases(benignWindows, view.q);
  const shownBenign = view.allBenign ? matchedBenign : matchedBenign.slice(0, BENIGN_CAP);
  const topIncident = incidents[0] ?? null;
  const topBenign = benignWindows[0] ?? null;
  const allByKey = new Map([...incidents, ...benignWindows].map((c) => [c.caseKey, c]));
  const selectedCases = compareIds.map((k) => allByKey.get(k)).filter((c): c is InvestigationCase => Boolean(c));

  return (
    <div className="space-y-6">
      <div className="space-y-2">
        <div className="flex gap-2">
          <input
            type="search"
            value={view.q}
            onChange={(e) => onViewChange({ ...view, q: e.target.value })}
            aria-label="Search investigations"
            data-testid="queue-search"
            placeholder="Search account, source IP, rule ID, event ID or case ID (INC-01)"
            className="min-h-11 min-w-0 flex-1 rounded-md border border-slate-700 bg-slate-950 px-3 text-sm"
          />
          {filtering && (
            <button
              type="button"
              onClick={() => onViewChange(DEFAULT_QUEUE_VIEW)}
              data-testid="queue-reset"
              className="min-h-11 whitespace-nowrap rounded-md border border-slate-700 px-3 text-sm text-slate-200 hover:border-sky-500"
            >
              Reset
            </button>
          )}
        </div>
        <p role="status" data-testid="queue-count" className="break-words text-xs text-slate-400">
          Showing {shownIncidents.length} of {incidents.length} investigations and {matchedBenign.length} of {benignWindows.length} benign windows
          {filtering ? ` (filtered by “${view.q.trim()}”)` : ""}
        </p>
      </div>

      {/* Top-ranked incident spotlight — immediately visible, hidden while searching */}
      {filtering ? null : topIncident ? (
        <section
          aria-labelledby="top-incident-heading"
          className="rounded-xl border border-slate-700/80 bg-slate-900/90 p-5"
        >
          <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
            <div className="min-w-0 flex-1 space-y-2">
              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-400">
                <span className="font-semibold text-slate-200">Top-ranked incident</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-slate-300">{topIncident.id}</span>
                <span aria-hidden="true">·</span>
                <PriorityLabel priority={topIncident.priority} riskScore={topIncident.riskScore} />
                <span aria-hidden="true">·</span>
                <span>Status: {records[topIncident.caseKey]?.status ?? "New"}</span>
                {records[topIncident.caseKey]?.disposition && records[topIncident.caseKey].disposition !== "Unreviewed" && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="text-sky-300">{records[topIncident.caseKey].disposition}</span>
                  </>
                )}
              </div>

              <h2 id="top-incident-heading" className="text-lg font-semibold text-slate-100">
                {topIncident.title}
              </h2>

              <p className="text-sm leading-relaxed text-slate-200">
                <span className="font-medium text-slate-400">Why it is #1: </span>
                {topIncident.reason}
              </p>

              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 pt-1 text-xs text-slate-400">
                <span>
                  Source: <span className="font-mono text-slate-200">{topIncident.sourceIp}</span>
                </span>
                <span>
                  Account:{" "}
                  <span className="font-mono text-slate-200">
                    {topIncident.affectedAccounts.length > 0
                      ? `${topIncident.affectedAccounts.slice(0, 3).join(", ")}${topIncident.affectedAccounts.length > 3 ? ` +${topIncident.affectedAccounts.length - 3}` : ""}`
                      : "—"}
                  </span>
                </span>
                <span className="tabular-nums">Window: {topIncident.timeWindow.label}</span>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => onOpenCase(topIncident)}
                className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg bg-sky-600 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-sky-500"
              >
                Open investigation
                <ArrowRight size={15} aria-hidden="true" />
              </button>
              {topBenign && (
                <button
                  type="button"
                  onClick={() => onComparePair(topIncident.caseKey, topBenign.caseKey)}
                  className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-slate-700 bg-slate-950/70 px-3.5 py-2 text-sm font-medium text-slate-200 transition-colors hover:border-sky-500/60 hover:text-white"
                >
                  <GitCompare size={15} aria-hidden="true" />
                  Compare vs benign ({topBenign.id})
                </button>
              )}
            </div>
          </div>
        </section>
      ) : (
        <section className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-5">
          <div className="flex items-start gap-3">
            <ShieldCheck size={20} className="mt-0.5 shrink-0 text-emerald-400" aria-hidden="true" />
            <div>
              <h2 className="text-base font-semibold text-slate-100">No security incidents flagged</h2>
              <p className="mt-1 text-sm text-slate-300">
                All analyzed events stayed below deterministic rule and anomaly thresholds. You can still inspect or compare the benign activity windows below.
              </p>
            </div>
          </div>
        </section>
      )}

      {/* Compare selection bar */}
      <div className="flex flex-col gap-3 rounded-xl border border-slate-800 bg-slate-900/50 px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 text-xs text-slate-300">
          <span className="font-semibold text-slate-100">Compare two cases: </span>
          {selectedCases.length === 0 && (
            <span className="text-slate-400">Select any two rows below (incidents or benign windows) and click Compare.</span>
          )}
          {selectedCases.length === 1 && (
            <span>
              <span className="font-mono text-sky-300">{selectedCases[0].id}</span> ({selectedCases[0].sourceIp}) selected — pick 1 more case.
            </span>
          )}
          {selectedCases.length === 2 && (
            <span>
              <span className="font-mono text-sky-300">{selectedCases[0].id}</span> ({selectedCases[0].sourceIp}) vs{" "}
              <span className="font-mono text-sky-300">{selectedCases[1].id}</span> ({selectedCases[1].sourceIp})
            </span>
          )}
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {selectedCases.length > 0 && (
            <button
              type="button"
              onClick={onClearCompare}
              className="whitespace-nowrap rounded-md border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
            >
              Clear
            </button>
          )}
          <button
            type="button"
            disabled={selectedCases.length !== 2}
            onClick={onCompareNow}
            className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md bg-sky-600 px-3.5 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-sky-500 disabled:cursor-not-allowed disabled:bg-slate-800 disabled:text-slate-500"
          >
            <GitCompare size={14} aria-hidden="true" />
            Compare ({selectedCases.length}/2)
          </button>
        </div>
      </div>

      {/* Ranked Incident Queue */}
      <section aria-labelledby="incident-queue-heading" className="space-y-3">
        <div className="flex items-baseline justify-between gap-4">
          <h3 id="incident-queue-heading" className="text-sm font-semibold text-slate-200">
            Ranked Incident Queue ({incidents.length})
          </h3>
          <span className="text-xs text-slate-400">Ordered by risk score, priority, and linked login after failures</span>
        </div>

        {shownIncidents.length === 0 ? (
          <Empty>
            {incidents.length === 0
              ? "No incidents entered the threat queue for this dataset."
              : `No investigations match “${view.q.trim()}”. Try an account, source IP, rule ID, event ID or case ID, or reset the search.`}
          </Empty>
        ) : (
          <>
            {/* Desktop table */}
            <div className="hidden overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60 md:block">
              <table className="w-full text-left text-sm">
                <caption className="sr-only">Ranked incident queue. Press Enter on any row to open full investigation details.</caption>
                <thead className="border-b border-slate-800 text-xs text-slate-400">
                  <tr>
                    <th className="w-10 px-3 py-3 text-center">Compare</th>
                    <th className="px-3 py-3">Priority</th>
                    <th className="px-3 py-3">Incident &amp; Reason</th>
                    <th className="px-3 py-3">Account / Source</th>
                    <th className="px-3 py-3">Time Window</th>
                    <th className="px-3 py-3">Analyst Status</th>
                    <th className="px-3 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {shownIncidents.map((inc) => {
                    const rec = records[inc.caseKey];
                    const checked = compareIds.includes(inc.caseKey);
                    const disabledCheck = !checked && compareIds.length >= 2;
                    return (
                      <tr
                        key={inc.caseKey}
                        tabIndex={0}
                        onClick={() => onOpenCase(inc)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            onOpenCase(inc);
                          }
                        }}
                        className="cursor-pointer transition-colors hover:bg-slate-800/60 focus-visible:bg-slate-800/60"
                      >
                        <td
                          className="px-3 py-3 text-center"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={disabledCheck}
                            aria-label={`Select ${inc.id} for comparison`}
                            onChange={() => onToggleCompare(inc.caseKey)}
                            className="h-4 w-4 accent-sky-500 disabled:opacity-40"
                          />
                        </td>
                        <td className="whitespace-nowrap px-3 py-3">
                          <PriorityLabel priority={inc.priority} riskScore={inc.riskScore} />
                        </td>
                        <td className="max-w-md px-3 py-3">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs text-slate-400">{inc.id}</span>
                            <span className="font-medium text-slate-100">{inc.title}</span>
                          </div>
                          <p className="mt-0.5 text-xs text-slate-400">{inc.reason}</p>
                        </td>
                        <td className="px-3 py-3">
                          <div className="font-mono text-xs text-slate-200">{inc.sourceIp}</div>
                          <div className="mt-0.5 text-xs text-slate-400">
                            {inc.counts.distinctAccounts > 0
                              ? `${inc.counts.distinctAccounts} acct: ${inc.affectedAccounts.slice(0, 2).join(", ")}${inc.affectedAccounts.length > 2 ? "…" : ""}`
                              : "No named account"}
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-3 py-3 font-mono text-xs tabular-nums text-slate-300">
                          {inc.timeWindow.label}
                        </td>
                        <td className="whitespace-nowrap px-3 py-3 text-xs">
                          <div className="font-medium text-slate-200">{rec?.status ?? "New"}</div>
                          <div className="text-slate-400">{rec?.disposition ?? "Unreviewed"}</div>
                        </td>
                        <td className="whitespace-nowrap px-3 py-3 text-right">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onOpenCase(inc);
                            }}
                            className="rounded-md border border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-200 hover:border-sky-500 hover:text-white"
                          >
                            Inspect
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Mobile stacked cards */}
            <div className="space-y-3 md:hidden">
              {shownIncidents.map((inc) => {
                const rec = records[inc.caseKey];
                const checked = compareIds.includes(inc.caseKey);
                const disabledCheck = !checked && compareIds.length >= 2;
                return (
                  <article
                    key={inc.caseKey}
                    className="rounded-xl border border-slate-800 bg-slate-900/70 p-4"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2 text-xs">
                        <input
                          type="checkbox"
                          checked={checked}
                          disabled={disabledCheck}
                          aria-label={`Select ${inc.id} for comparison`}
                          onChange={() => onToggleCompare(inc.caseKey)}
                          className="h-4 w-4 accent-sky-500"
                        />
                        <span className="font-mono text-slate-400">{inc.id}</span>
                        <span aria-hidden="true">·</span>
                        <PriorityLabel priority={inc.priority} riskScore={inc.riskScore} />
                      </div>
                      <span className="text-xs text-slate-400">{rec?.status ?? "New"}</span>
                    </div>
                    <h4 className="mt-2 text-sm font-semibold text-slate-100">{inc.title}</h4>
                    <p className="mt-1 text-xs leading-relaxed text-slate-300">{inc.reason}</p>
                    <div className="mt-2.5 flex flex-wrap gap-x-3 gap-y-1 text-xs text-slate-400">
                      <span className="font-mono text-slate-200">{inc.sourceIp}</span>
                      <span>·</span>
                      <span>
                        {inc.counts.distinctAccounts > 0
                          ? `${inc.counts.distinctAccounts} account${inc.counts.distinctAccounts === 1 ? "" : "s"}`
                          : "No account"}
                      </span>
                      <span>·</span>
                      <span className="tabular-nums">{inc.timeWindow.label}</span>
                    </div>
                    <div className="mt-3 flex items-center justify-between gap-2 border-t border-slate-800 pt-2.5">
                      <span className="text-xs text-slate-400">{rec?.disposition ?? "Unreviewed"}</span>
                      <button
                        type="button"
                        onClick={() => onOpenCase(inc)}
                        className="rounded-md bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-100 hover:bg-slate-700"
                      >
                        Open investigation
                      </button>
                    </div>
                  </article>
                );
              })}
            </div>
          </>
        )}
      </section>

      {/* Plausible benign event windows available for direct comparison */}
      <section aria-labelledby="benign-windows-heading" className="space-y-3">
        <div className="flex flex-col gap-1 sm:flex-row sm:items-baseline sm:justify-between">
          <h3 id="benign-windows-heading" className="text-sm font-semibold text-slate-200">
            Benign Activity Windows Available for Comparison ({benignWindows.length})
          </h3>
          <span className="text-xs text-slate-400">
            Benign traffic stays out of the incident queue but can be selected directly for side-by-side comparison.
          </span>
        </div>

        {matchedBenign.length > BENIGN_CAP && (
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span>
              Benign list: showing {shownBenign.length} of {matchedBenign.length}
              {filtering ? " matching" : ""} windows
            </span>
            <button
              type="button"
              aria-expanded={view.allBenign}
              onClick={() => onViewChange({ ...view, allBenign: !view.allBenign })}
              className="min-h-11 rounded-md border border-slate-700 px-3 text-slate-200 hover:border-sky-500"
            >
              {view.allBenign ? `Show first ${BENIGN_CAP}` : `Show all ${matchedBenign.length}`}
            </button>
          </div>
        )}

        {matchedBenign.length === 0 ? (
          <p className="rounded-xl border border-slate-800 bg-slate-900/40 p-4 text-xs text-slate-400">
            {benignWindows.length === 0 ? "No benign activity windows were present in this dataset." : "No benign windows match this search."}
          </p>
        ) : (
          <div className="divide-y divide-slate-800 rounded-xl border border-slate-800 bg-slate-900/50">
            {shownBenign.map((ben) => {
              const rec = records[ben.caseKey];
              const checked = compareIds.includes(ben.caseKey);
              const disabledCheck = !checked && compareIds.length >= 2;
              return (
                <div
                  key={ben.caseKey}
                  className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="flex min-w-0 items-start gap-3">
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={disabledCheck}
                      aria-label={`Select benign window ${ben.id} for comparison`}
                      onChange={() => onToggleCompare(ben.caseKey)}
                      className="mt-0.5 h-4 w-4 shrink-0 accent-sky-500 disabled:opacity-40"
                    />
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
                        <span className="font-mono text-slate-400">{ben.id}</span>
                        <span className="font-semibold text-emerald-400">Benign</span>
                        <span aria-hidden="true" className="text-slate-600">·</span>
                        <span className="font-mono text-slate-200">{ben.sourceIp}</span>
                        <span aria-hidden="true" className="text-slate-600">·</span>
                        <span className="tabular-nums text-slate-400">{ben.timeWindow.label}</span>
                        {rec && rec.disposition !== "Unreviewed" && (
                          <>
                            <span aria-hidden="true" className="text-slate-600">·</span>
                            <span className="text-sky-300">{rec.disposition}</span>
                          </>
                        )}
                      </div>
                      <p className="mt-1 text-xs text-slate-300">{ben.reason}</p>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0 pl-7 sm:pl-0">
                    {topIncident && (
                      <button
                        type="button"
                        onClick={() => onComparePair(topIncident.caseKey, ben.caseKey)}
                        className="whitespace-nowrap rounded-md border border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-sky-500 hover:text-white"
                      >
                        Compare with {topIncident.id}
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => onOpenCase(ben)}
                      className="whitespace-nowrap rounded-md border border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
                    >
                      Inspect
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {incidents.length > 0 && (
        <p className="flex items-center gap-2 text-xs text-slate-500">
          <ShieldAlert size={13} aria-hidden="true" />
          Rule findings, anomaly scores, and analyst decisions are tracked separately so generated briefs never alter detection priority.
        </p>
      )}
    </div>
  );
}
