"use client";

import { Fragment } from "react";
import type { Decision, DecisionStatus, Queue } from "@/lib/client/investigateApi";
import { FOCUS, PRIORITY_STYLE, utc } from "./format";
import IncidentDetail from "./IncidentDetail";

const STATUS_STYLE: Record<DecisionStatus, string> = {
  New: "text-slate-300",
  Investigating: "text-amber-300",
  Closed: "text-emerald-300",
};

export default function IncidentQueue({
  incidents,
  openId,
  onToggle,
  onSaved,
}: {
  incidents: Queue["incidents"];
  openId: string | null;
  onToggle: (id: string) => void;
  onSaved: (id: string, d: Decision) => void;
}) {
  return (
    <div className="scroll-thin overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
      <table className="w-full min-w-[760px] text-left text-sm">
        <caption className="sr-only">Incidents ranked by priority, highest first</caption>
        <thead className="border-b border-slate-800 text-xs uppercase tracking-wide text-slate-400">
          <tr>
            {["Rank", "Priority", "Score", "Reason", "Account / source", "Time (UTC)", "Status"].map((h) => (
              <th key={h} scope="col" className="px-3 py-2 font-medium">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {incidents.map((inc, i) => {
            const open = openId === inc.id;
            return (
              <Fragment key={inc.id}>
                <tr className={`border-b border-slate-800/70 align-top hover:bg-slate-800/40 ${open ? "bg-slate-800/50" : ""}`}>
                  <td className="px-3 py-3 font-semibold text-slate-200">{i + 1}</td>
                  <td className="px-3 py-3">
                    <span className={`inline-block rounded border px-2 py-0.5 text-xs font-semibold ${PRIORITY_STYLE[inc.priority.label]}`}>{inc.priority.label}</span>
                  </td>
                  <td className="px-3 py-3 tabular-nums text-slate-200">{inc.priority.final}</td>
                  <td className="max-w-xs px-3 py-3">
                    <button
                      type="button"
                      aria-expanded={open}
                      aria-controls={`detail-${inc.id}`}
                      onClick={() => onToggle(inc.id)}
                      className={`break-words rounded text-left font-medium text-sky-300 underline-offset-2 hover:underline ${FOCUS}`}
                    >
                      {inc.title}
                      <span className="sr-only">{open ? " (hide details)" : " (show details)"}</span>
                    </button>
                  </td>
                  <td className="max-w-[14rem] break-words px-3 py-3 text-slate-300">
                    {[...inc.entities.users.slice(0, 3), ...(inc.entities.users.length > 3 ? [`+${inc.entities.users.length - 3} more`] : [])].join(", ")}
                    <span className="block font-mono text-xs text-slate-400">{inc.entities.sources.join(", ") || "unknown source"}</span>
                  </td>
                  <td className="whitespace-nowrap px-3 py-3 text-xs text-slate-300">{utc(inc.start)}</td>
                  <td className="max-w-[12rem] px-3 py-3">
                    <span className={`font-medium ${STATUS_STYLE[inc.decision.status]}`}>{inc.decision.status}</span>
                    {inc.decision.note && <span className="line-clamp-2 break-words text-xs text-slate-400">{inc.decision.note}</span>}
                  </td>
                </tr>
                {open && (
                  <tr id={`detail-${inc.id}`} className="border-b border-slate-800 bg-slate-950/40">
                    <td colSpan={7} className="p-0">
                      {/* sticky + viewport width keeps the panel on screen while the wide table scrolls on phones */}
                      <div className="sticky left-0 w-[calc(100vw-2.5rem)] max-w-full">
                        <IncidentDetail incident={inc} onSaved={(d) => onSaved(inc.id, d)} />
                      </div>
                    </td>
                  </tr>
                )}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
