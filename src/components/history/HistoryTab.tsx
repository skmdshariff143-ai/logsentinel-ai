"use client";

import { useState } from "react";
import { Download, FileSpreadsheet, Trash } from "lucide-react";
import type { StoredScan } from "@/lib/storage/history";
import { downloadBlob, flaggedToCsv, safeName } from "@/lib/report/csv";
import { downloadPdf } from "@/lib/report/pdf";
import { Card, Empty } from "@/components/dashboard/ui";

export default function HistoryTab({ scans, onClear }: { scans: StoredScan[]; onClear: () => void }) {
  const [confirming, setConfirming] = useState(false);

  if (scans.length === 0) return <Empty>No scans saved yet. Load the sample investigation or upload a log to start your history.</Empty>;

  return (
    <Card>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-slate-300">
          {scans.length} saved scan{scans.length === 1 ? "" : "s"}
        </h2>
        {confirming ? (
          <div className="flex items-center gap-2">
            <span className="text-xs text-rose-300">Clear all saved scans?</span>
            <button
              type="button"
              onClick={() => {
                setConfirming(false);
                onClear();
              }}
              className="rounded-md bg-rose-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-rose-500"
            >
              Confirm
            </button>
            <button
              type="button"
              onClick={() => setConfirming(false)}
              className="rounded-md border border-slate-700 px-2.5 py-1 text-xs text-slate-300 hover:bg-slate-800"
            >
              Cancel
            </button>
          </div>
        ) : (
          <button
            type="button"
            onClick={() => setConfirming(true)}
            className="flex items-center gap-1 rounded-md border border-rose-500/40 px-3 py-1.5 text-xs text-rose-300 hover:bg-rose-500/10"
          >
            <Trash size={13} aria-hidden="true" /> Clear history
          </button>
        )}
      </div>
      <p data-testid="history-export-help" className="mb-3 text-xs text-slate-400">
        CSV and PDF cover only the flagged events stored in history (up to 300 per scan, highest risk first; the PDF lists
        the top 100). Analyst decisions and notes are only in the per-investigation Markdown report.
      </p>
      <div className="scroll-thin overflow-x-auto">
        <table className="w-full min-w-[760px] text-left text-sm">
          <caption className="sr-only">Saved scans, newest first</caption>
          <thead className="text-xs text-slate-400">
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
              <tr key={s.id} className="border-t border-slate-800">
                <td className="max-w-[220px] truncate px-3 py-2 font-medium">{s.source}</td>
                <td className="whitespace-nowrap px-3 py-2 font-mono text-xs tabular-nums text-slate-400">
                  {new Date(s.createdAt).toLocaleString()}
                </td>
                <td className="px-3 py-2 text-right font-mono tabular-nums">{s.summary.total}</td>
                <td className="px-3 py-2 text-right font-mono tabular-nums text-amber-300">{s.summary.threats}</td>
                <td className="px-3 py-2 text-right font-mono tabular-nums text-rose-300">
                  {s.summary.critical + s.summary.high}
                </td>
                <td className="px-3 py-2">
                  <div className="flex justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => downloadPdf(s)}
                      className="flex items-center gap-1 rounded border border-slate-600 px-2 py-1 text-xs hover:bg-slate-700"
                    >
                      <Download size={12} aria-hidden="true" /> PDF
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        downloadBlob(
                          `flagged-${safeName(s.source)}-${s.createdAt.slice(0, 10)}.csv`,
                          flaggedToCsv(s),
                          "text/csv;charset=utf-8",
                        )
                      }
                      className="flex items-center gap-1 rounded border border-slate-600 px-2 py-1 text-xs hover:bg-slate-700"
                    >
                      <FileSpreadsheet size={12} aria-hidden="true" /> CSV
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}
