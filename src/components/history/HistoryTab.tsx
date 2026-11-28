"use client";

import { Fragment, useState } from "react";
import { Download, FileSpreadsheet, ShieldCheck, Trash } from "lucide-react";
import type { StoredScan } from "@/lib/storage/history";
import { downloadBlob, flaggedToCsv, safeName } from "@/lib/report/csv";
import { downloadPdf } from "@/lib/report/pdf";
import { Card, Empty } from "@/components/dashboard/ui";
import DefenseExports from "@/components/triage/DefenseExports";

export default function HistoryTab({ scans, onClear }: { scans: StoredScan[]; onClear: () => void }) {
  const [open, setOpen] = useState<string | null>(null);
  if (scans.length === 0) return <Empty>No scans saved yet. Run a demo preset or upload a log to start your history.</Empty>;

  return (
    <Card>
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold text-slate-300">{scans.length} saved scan{scans.length === 1 ? "" : "s"}</h2>
        <button
          onClick={() => window.confirm("Clear all saved scans?") && onClear()}
          className="flex items-center gap-1 rounded-md border border-rose-500/40 px-3 py-1.5 text-xs text-rose-300 hover:bg-rose-500/10"
        >
          <Trash size={13} /> Clear history
        </button>
      </div>
      <div className="scroll-thin overflow-x-auto">
        <table className="w-full min-w-[760px] text-left text-sm">
          <caption className="sr-only">Saved scans, newest first</caption>
          <thead className="text-xs uppercase tracking-wide text-slate-500">
            <tr>
              <th className="px-3 py-2">Source</th>
              <th className="px-3 py-2">Date</th>
              <th className="px-3 py-2 text-right">Events</th>
              <th className="px-3 py-2 text-right">Threats</th>
              <th className="px-3 py-2 text-right">Critical/High</th>
              <th className="px-3 py-2 text-right">Reports</th>
            </tr>
          </thead>
          <tbody>
            {scans.map((s) => (
              <Fragment key={s.id}>
              <tr className="border-t border-slate-800">
                <td className="max-w-[220px] truncate px-3 py-2 font-medium">{s.source}</td>
                <td className="whitespace-nowrap px-3 py-2 text-slate-400">{new Date(s.createdAt).toLocaleString()}</td>
                <td className="px-3 py-2 text-right font-mono">{s.summary.total}</td>
                <td className="px-3 py-2 text-right font-mono text-amber-300">{s.summary.threats}</td>
                <td className="px-3 py-2 text-right font-mono text-rose-300">
                  {s.summary.critical + s.summary.high}
                </td>
                <td className="px-3 py-2">
                  <div className="flex justify-end gap-2">
                    <button
                      onClick={() => downloadPdf(s)}
                      className="flex items-center gap-1 rounded border border-slate-600 px-2 py-1 text-xs hover:bg-slate-700"
                    >
                      <Download size={12} /> PDF
                    </button>
                    <button
                      onClick={() => downloadBlob(`flagged-${safeName(s.source)}-${s.createdAt.slice(0, 10)}.csv`, flaggedToCsv(s), "text/csv;charset=utf-8")}
                      className="flex items-center gap-1 rounded border border-slate-600 px-2 py-1 text-xs hover:bg-slate-700"
                    >
                      <FileSpreadsheet size={12} /> CSV
                    </button>
                    <button
                      onClick={() => setOpen(open === s.id ? null : s.id)}
                      aria-expanded={open === s.id}
                      className="flex items-center gap-1 rounded border border-slate-600 px-2 py-1 text-xs hover:bg-slate-700"
                    >
                      <ShieldCheck size={12} /> Defense
                    </button>
                  </div>
                </td>
              </tr>
              {open === s.id && (
                <tr>
                  <td colSpan={6} className="px-3 pb-4">
                    <DefenseExports events={s.flagged} />
                  </td>
                </tr>
              )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}
