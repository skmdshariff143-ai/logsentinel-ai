"use client";

import { useMemo } from "react";
import { Search } from "lucide-react";
import type { DetectionEvent, Severity } from "@/lib/detection/types";
import { SEVERITIES } from "@/lib/client/theme";
import { Card, Empty, SevBadge } from "@/components/dashboard/ui";
import { formatEventId } from "@/lib/investigation/eventId";
import { DEFAULT_RAW_VIEW, filterEvents, type RawView } from "@/lib/investigation/filters";

const PAGE = 25;

export default function TriageTab({
  events,
  view,
  onViewChange,
  onOpen,
}: {
  events: DetectionEvent[];
  view: RawView;
  onViewChange: (next: RawView) => void;
  onOpen: (e: DetectionEvent) => void;
}) {
  const { q, sev, flaggedOnly, page } = view;
  const rows = useMemo(() => filterEvents(events, { q, sev, flaggedOnly }), [events, q, sev, flaggedOnly]);
  const nothingFlagged = useMemo(() => flaggedOnly && !events.some((e) => e.isThreat), [events, flaggedOnly]);
  const update = (patch: Partial<RawView>) => onViewChange({ ...view, page: 0, ...patch });
  const setPage = (next: number) => onViewChange({ ...view, page: next });
  const chips = [
    q.trim() && `Search: “${q.trim()}”`,
    sev !== "all" && `Severity: ${sev}`,
    flaggedOnly && "Flagged events only",
  ].filter((c): c is string => Boolean(c));

  const pages = Math.max(1, Math.ceil(rows.length / PAGE));
  const cur = Math.min(page, pages - 1);
  const slice = rows.slice(cur * PAGE, cur * PAGE + PAGE);

  return (
    <Card>
      <div className="mb-3 flex flex-col gap-3 sm:flex-row sm:items-center">
        <label className="relative flex-1">
          <span className="sr-only">Search parsed events</span>
          <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
          <input
            value={q}
            onChange={(e) => update({ q: e.target.value })}
            data-testid="raw-search"
            placeholder="Search IP, user, path, rule ID, event ID or raw log..."
            className="min-h-11 w-full rounded-md border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 text-sm"
          />
        </label>
        <label className="flex items-center gap-2 text-sm text-slate-400">
          <span>Severity</span>
          <select
            value={sev}
            onChange={(e) => update({ sev: e.target.value as Severity | "all" })}
            className="min-h-11 rounded-md border border-slate-700 bg-slate-950 px-2 py-2 text-slate-100"
          >
            <option value="all">All</option>
            {SEVERITIES.map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </label>
        <label className="flex min-h-11 items-center gap-2 text-sm text-slate-300">
          <input
            type="checkbox"
            checked={flaggedOnly}
            onChange={(e) => update({ flaggedOnly: e.target.checked })}
            data-testid="raw-flagged-toggle"
            className="h-5 w-5 accent-sky-500"
          />
          Flagged only
        </label>
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-2 text-xs text-slate-400">
        <span role="status" data-testid="raw-count">
          Showing {rows.length} of {events.length} parsed events{chips.length > 0 ? " (filtered)" : ""}
        </span>
        {chips.length > 0 && (
          <>
            {chips.map((c) => (
              <span key={c} className="break-all rounded-full border border-slate-700 px-2 py-0.5 text-slate-200">
                {c}
              </span>
            ))}
            <button
              type="button"
              onClick={() => onViewChange(DEFAULT_RAW_VIEW)}
              data-testid="raw-reset"
              className="min-h-11 rounded-md border border-slate-700 px-3 text-slate-200 hover:border-sky-500"
            >
              Reset filters
            </button>
          </>
        )}
      </div>

      {rows.length === 0 ? (
        <Empty>
          {events.length === 0 ? "No events are loaded." : nothingFlagged ? "Nothing was flagged in this dataset." : "No events match these filters."}
        </Empty>
      ) : (
        <>
          <div className="scroll-thin overflow-x-auto">
            <table className="w-full min-w-[800px] text-left text-sm">
              <caption className="sr-only">Parsed events sorted by risk. Press Enter on a row to open details.</caption>
              <thead className="text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="px-3 py-2">Event ID</th>
                  <th className="px-3 py-2">Risk</th>
                  <th className="px-3 py-2">Severity</th>
                  <th className="px-3 py-2">Category</th>
                  <th className="px-3 py-2">Source IP</th>
                  <th className="px-3 py-2">Detail</th>
                </tr>
              </thead>
              <tbody>
                {slice.map((e) => (
                  <tr
                    key={e.id}
                    tabIndex={0}
                    onClick={() => onOpen(e)}
                    onKeyDown={(k) => {
                      if (k.key === "Enter" || k.key === " ") {
                        k.preventDefault();
                        onOpen(e);
                      }
                    }}
                    className="cursor-pointer border-t border-slate-800 hover:bg-slate-800/60 focus-visible:bg-slate-800/60"
                  >
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-xs">{formatEventId(e.log.lineNo)}</td>
                    <td className="px-3 py-2 font-mono font-semibold">{e.riskScore}</td>
                    <td className="px-3 py-2">
                      <SevBadge severity={e.severity} />
                    </td>
                    <td className="px-3 py-2">{e.category}</td>
                    <td className="px-3 py-2 font-mono text-xs">{e.log.ip ?? "—"}</td>
                    <td className="max-w-[360px] truncate px-3 py-2 font-mono text-xs text-slate-400">
                      {e.log.path ?? (e.log.username ? `user: ${e.log.username}` : e.log.raw)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="mt-3 flex items-center justify-end text-xs text-slate-400">
            <div className="flex items-center gap-2">
              <button disabled={cur === 0} onClick={() => setPage(cur - 1)} className="min-h-11 min-w-11 rounded border border-slate-700 px-2 py-1 disabled:opacity-40">
                Prev
              </button>
              <span>
                Page {cur + 1} / {pages}
              </span>
              <button disabled={cur >= pages - 1} onClick={() => setPage(cur + 1)} className="min-h-11 min-w-11 rounded border border-slate-700 px-2 py-1 disabled:opacity-40">
                Next
              </button>
            </div>
          </div>
        </>
      )}
    </Card>
  );
}
