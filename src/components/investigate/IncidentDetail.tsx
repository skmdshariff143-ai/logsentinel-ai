"use client";

import { useEffect, useMemo, useState } from "react";
import { fetchIncident, saveDecision, type AuthEvent, type Decision, type DecisionStatus, type Queue } from "@/lib/client/investigateApi";
import { suggestedCheck } from "@/lib/investigate/suggest";
import { FOCUS, RULE_NAME, utc } from "./format";

type Incident = Queue["incidents"][number];
const MAX_ROWS = 200;
const STATUSES: DecisionStatus[] = ["New", "Investigating", "Closed"];

function H({ children }: { children: React.ReactNode }) {
  return <h4 className="mb-2 text-sm font-semibold text-slate-200">{children}</h4>;
}

function Timeline({ inc }: { inc: Incident }) {
  const [events, setEvents] = useState<AuthEvent[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    fetchIncident(inc.id)
      .then((d) => live && setEvents(d.timeline))
      .catch((e) => live && setErr(e instanceof Error ? e.message : "Could not load the timeline."));
    return () => {
      live = false;
    };
  }, [inc.id]);
  const hitIds = useMemo(() => new Set(inc.hits.flatMap((h) => h.eventIds)), [inc]);
  const linkIds = useMemo(() => new Set(inc.successLinks.map((l) => l.eventId)), [inc]);

  if (err) return <p role="alert" className="text-sm text-rose-300">{err}</p>;
  if (!events) return <p className="text-sm text-slate-400">Loading timeline...</p>;
  const shown = events.slice(0, MAX_ROWS);
  return (
    <>
      <div className="scroll-thin max-h-96 overflow-auto rounded-lg border border-slate-800">
        <table className="w-full min-w-[620px] text-left text-xs">
          <caption className="sr-only">Events in this incident in time order</caption>
          <thead className="sticky top-0 bg-slate-900 text-slate-400">
            <tr>
              {["Time (UTC)", "User", "Source", "Outcome", "Role", "Event id"].map((h) => (
                <th key={h} scope="col" className="px-2 py-1.5 font-medium">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {shown.map((e) => {
              const link = linkIds.has(e.id);
              const hit = hitIds.has(e.id);
              return (
                <tr key={e.id} className={`border-t border-slate-800/70 ${link ? "bg-emerald-500/15" : hit ? "bg-amber-500/10" : ""}`}>
                  <td className="whitespace-nowrap px-2 py-1.5 text-slate-300">{utc(e.ts)}</td>
                  <td className="max-w-[10rem] break-all px-2 py-1.5 text-slate-200">{e.user}</td>
                  <td className="whitespace-nowrap px-2 py-1.5 font-mono text-slate-300">{e.srcIp ?? "unknown"}</td>
                  <td className={`px-2 py-1.5 font-semibold ${e.outcome === "success" ? "text-emerald-300" : "text-rose-300"}`}>{e.outcome === "success" ? "Success" : "Failure"}</td>
                  <td className="px-2 py-1.5 text-slate-300">{link ? "Linked success" : hit ? "Contributing failure" : "Related"}</td>
                  <td className="max-w-[9rem] break-all px-2 py-1.5 font-mono text-slate-400">{e.id}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {events.length > MAX_ROWS && <p className="mt-1 text-xs text-slate-400">Showing the first {MAX_ROWS} of {events.length} events.</p>}
    </>
  );
}

function Breakdown({ inc }: { inc: Incident }) {
  const p = inc.priority;
  const adj = p.anomalyAdjustment;
  const box = (label: string, value: string, hint?: string) => (
    <div className="min-w-0 rounded-lg border border-slate-800 bg-slate-900 p-3">
      <p className="text-xs text-slate-400">{label}</p>
      <p className="text-xl font-bold tabular-nums text-slate-100">{value}</p>
      {hint && <p className="text-xs text-slate-400">{hint}</p>}
    </div>
  );
  return (
    <>
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        {box("Rule points", String(p.rulePoints), "from thresholds crossed")}
        {box("Unusualness index", p.anomalyScore === null ? "n/a" : `${p.anomalyScore} / 100`, "50 is neutral")}
        {box("Anomaly adjustment", adj === null ? "none" : `${adj >= 0 ? "+" : ""}${adj}`, "range -15 to +15")}
        {box("Final priority score", String(p.final), p.label)}
      </div>
      <p className="mt-2 break-words font-mono text-xs text-slate-300">
        Final = rule points + anomaly adjustment, kept between 0 and 100 = {p.rulePoints} + {adj ?? 0} = {p.final}
      </p>
      <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-slate-300">
        {p.explanation.map((x, i) => (
          <li key={i} className="break-words">{x}</li>
        ))}
      </ul>
    </>
  );
}

function DecisionForm({ inc, onSaved }: { inc: Incident; onSaved: (d: Decision) => void }) {
  const [status, setStatus] = useState<DecisionStatus>(inc.decision.status);
  const [note, setNote] = useState(inc.decision.note);
  const [state, setState] = useState<"idle" | "saving" | "saved" | "error">("idle");
  const [err, setErr] = useState("");
  const save = async () => {
    setState("saving");
    try {
      const { decision } = await saveDecision(inc.id, status, note);
      onSaved(decision);
      setState("saved");
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Could not save.");
      setState("error");
    }
  };
  const field = `rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 ${FOCUS}`;
  return (
    <div className="grid gap-3 sm:grid-cols-[12rem_1fr]">
      <div className="flex flex-col gap-1">
        <label htmlFor={`status-${inc.id}`} className="text-xs font-medium text-slate-300">Status</label>
        <select id={`status-${inc.id}`} value={status} onChange={(e) => { setStatus(e.target.value as DecisionStatus); setState("idle"); }} className={field}>
          {STATUSES.map((s) => <option key={s}>{s}</option>)}
        </select>
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor={`note-${inc.id}`} className="text-xs font-medium text-slate-300">Analyst note ({note.length}/2000)</label>
        <textarea id={`note-${inc.id}`} rows={3} maxLength={2000} value={note} onChange={(e) => { setNote(e.target.value); setState("idle"); }} placeholder="What did you check and what did you decide?" className={field} />
      </div>
      <div className="flex items-center gap-3 sm:col-span-2">
        <button type="button" onClick={save} disabled={state === "saving"} className={`rounded-lg bg-sky-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-60 ${FOCUS}`}>
          {state === "saving" ? "Saving..." : "Save decision"}
        </button>
        <span role="status" aria-live="polite" className={`text-sm ${state === "error" ? "text-rose-300" : "text-emerald-300"}`}>
          {state === "saved" && "Saved. This decision is stored on this machine."}
          {state === "error" && err}
        </span>
      </div>
    </div>
  );
}

export default function IncidentDetail({ incident: inc, onSaved }: { incident: Incident; onSaved: (d: Decision) => void }) {
  const a = inc.anomaly;
  return (
    <div className="space-y-5 p-4">
      <section>
        <H>Why this was flagged</H>
        <ul className="space-y-2">
          {inc.hits.map((h, i) => (
            <li key={i} className="min-w-0 rounded-lg border border-slate-800 bg-slate-900 p-3 text-sm">
              <p className="font-medium text-slate-200">{RULE_NAME[h.rule]}</p>
              <p className="break-words text-slate-300">{h.text}</p>
              <p className="mt-1 text-xs text-slate-400">
                Threshold: {h.threshold} {h.rule === "source-spray" ? "distinct accounts" : "failures"} within {Math.round(h.windowMs / 60_000)} min. Observed: {h.observed}. Entity: <span className="break-all font-mono">{h.entity}</span>
              </p>
              <p className="mt-1 break-all font-mono text-xs text-slate-400">Events: {h.eventIds.join(", ")}</p>
            </li>
          ))}
        </ul>
        {inc.context.length > 0 && (
          <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-slate-300">
            {inc.context.map((c, i) => <li key={i} className="break-words">Context: {c}</li>)}
          </ul>
        )}
      </section>

      <section>
        <H>Timeline</H>
        <p className="mb-2 text-xs text-slate-400">Amber rows are the failures that crossed a threshold. The green row is a successful login linked to them.</p>
        <Timeline inc={inc} />
      </section>

      <section>
        <H>Anomaly check</H>
        {a.status === "insufficient-history" ? (
          <p className="rounded-lg border border-slate-700 bg-slate-900 p-3 text-sm text-slate-300">
            Not enough earlier activity for this account/source to build a baseline. Priority uses rules only.
          </p>
        ) : (
          <div className="space-y-2 text-sm text-slate-300">
            <p>Unusualness index: <span className="font-semibold text-slate-100">{a.score} / 100</span> (based on {a.historyEvents} earlier events over {a.historyDays} days)</p>
            <ul className="list-disc space-y-1 pl-5">
              {a.observations.map((o, i) => <li key={i} className="break-words">{o.text}</li>)}
            </ul>
            <p className="break-words text-slate-400">{a.note}</p>
          </div>
        )}
        <p className="mt-2 text-xs text-slate-400">The unusualness index compares this activity with earlier activity from the same account or source. It is not the probability of compromise.</p>
      </section>

      <section>
        <H>Priority breakdown</H>
        <Breakdown inc={inc} />
      </section>

      <section>
        <H>Suggested manual check</H>
        <p className="break-words rounded-lg border border-sky-500/30 bg-sky-500/10 p-3 text-sm text-slate-200">{suggestedCheck(inc)}</p>
      </section>

      <section>
        <H>Your decision</H>
        <DecisionForm inc={inc} onSaved={onSaved} />
      </section>
    </div>
  );
}
