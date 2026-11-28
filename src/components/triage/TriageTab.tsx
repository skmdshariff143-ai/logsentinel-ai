"use client";

import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import type { DetectionEvent, Severity } from "@/lib/detection/types";
import { SEVERITIES } from "@/lib/client/theme";
import { Card, Empty, SevBadge } from "@/components/dashboard/ui";
import DefenseExports from "./DefenseExports";

const PAGE = 25;

export default function TriageTab({ events, onOpen }: { events: DetectionEvent[]; onOpen: (e: DetectionEvent) => void }) {
  const [q, setQ] = useState("");
  const [sev, setSev] = useState<Severity | "all">("all");
  const [page, setPage] = useState(0);

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return events
      .filter((e) => e.isThreat && (sev === "all" || e.severity === sev))
      .filter(
        (e) =>
          !needle ||
          [e.log.ip, e.log.path, e.log.username, e.log.raw].some((v) => v?.toLowerCase().includes(needle)),
      )
      .sort((a, b) => b.riskScore - a.riskScore);
  }, [events, q, sev]);

  const pages = Math.max(1, Math.ceil(rows.length / PAGE));
  const cur = Math.min(page, pages - 1);
  const slice = rows.slice(cur * PAGE, cur * PAGE + PAGE);

  return (
    <div className="space-y-4">
    <Card>
      <DefenseExports events={events} />
    </Card>
    <Card>
      <div className="mb-4 flex flex-col gap-3 sm:flex-row">
        <label className="relative flex-1">
          <span className="sr-only">Search flagged events</span>
          <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />
          <input
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setPage(0);
            }}
            placeholder="Search IP, path, user or raw log..."
            className="w-full rounded-md border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 text-sm"
          />
        </label>
        <label className="flex items-center gap-2 text-sm text-slate-400">
          <span>Severity</span>
          <select
            value={sev}
            onChange={(e) => {
              setSev(e.target.value as Severity | "all");
              setPage(0);
            }}
            className="rounded-md border border-slate-700 bg-slate-950 px-2 py-2 text-slate-100"
          >
            <option value="all">All</option>
            {SEVERITIES.filter((s) => s !== "Benign").map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </label>
      </div>

      {rows.length === 0 ? (
        <Empty>No flagged events match your filters.</Empty>
      ) : (
        <>
          <div className="scroll-thin overflow-x-auto">
            <table className="w-full min-w-[720px] text-left text-sm">
              <caption className="sr-only">Flagged events sorted by risk. Press Enter on a row to open details.</caption>
              <thead className="text-xs uppercase tracking-wide text-slate-500">
                <tr>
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
          <div className="mt-3 flex items-center justify-between text-xs text-slate-400">
            <span>
              {rows.length} flagged event{rows.length === 1 ? "" : "s"}
            </span>
            <div className="flex items-center gap-2">
              <button disabled={cur === 0} onClick={() => setPage(cur - 1)} className="rounded border border-slate-700 px-2 py-1 disabled:opacity-40">
                Prev
              </button>
              <span>
                Page {cur + 1} / {pages}
              </span>
              <button disabled={cur >= pages - 1} onClick={() => setPage(cur + 1)} className="rounded border border-slate-700 px-2 py-1 disabled:opacity-40">
                Next
              </button>
            </div>
          </div>
        </>
      )}
    </Card>
    </div>
  );
}
