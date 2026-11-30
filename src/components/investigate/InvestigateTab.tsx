"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { clearData, fetchQueue, importText, loadSample, MAX_UPLOAD_BYTES, type Decision, type ImportResponse, type Queue } from "@/lib/client/investigateApi";
import { Card, Empty } from "@/components/dashboard/ui";
import { FOCUS } from "./format";
import IncidentQueue from "./IncidentQueue";

const BTN = `rounded-lg px-4 py-2 text-sm font-semibold ${FOCUS}`;

function ImportSummary({ r }: { r: ImportResponse }) {
  const { report: p } = r;
  const warn = [
    p.warnings.missingIp > 0 && `${p.warnings.missingIp} event(s) have no valid source IP`,
    p.warnings.outOfOrder > 0 && `${p.warnings.outOfOrder} event(s) were out of time order (they were sorted)`,
    p.warnings.generatedId > 0 && `${p.warnings.generatedId} event(s) had no id, so one was generated`,
  ].filter(Boolean) as string[];
  const stat = (label: string, n: number) => (
    <div className="rounded-lg border border-slate-800 bg-slate-950/50 px-3 py-2">
      <p className="text-xs text-slate-400">{label}</p>
      <p className="text-lg font-bold tabular-nums text-slate-100">{n}</p>
    </div>
  );
  return (
    <Card title={`Import summary: ${r.label}`}>
      <div role="status" className="space-y-3 text-sm text-slate-300">
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          {stat("Lines read", p.total)}
          {stat("Accepted (new)", p.accepted)}
          {stat("Rejected", p.rejected)}
          {stat("Duplicates skipped", p.duplicates)}
        </div>
        {p.accepted === 0 && p.duplicates > 0 && <p>Nothing new: every valid line was already imported.</p>}
        {warn.length > 0 && (
          <ul className="list-disc pl-5 text-amber-300">
            {warn.map((w) => <li key={w}>Warning: {w}</li>)}
          </ul>
        )}
        {p.rejections.length > 0 && (
          <div>
            <p className="font-medium text-slate-200">Rejected lines{p.rejected > p.rejections.length ? ` (first ${p.rejections.length} of ${p.rejected})` : ""}:</p>
            <ul className="list-disc pl-5">
              {p.rejections.slice(0, 5).map((x) => <li key={x.lineNo} className="break-words">Line {x.lineNo}: {x.reason}</li>)}
            </ul>
          </div>
        )}
      </div>
    </Card>
  );
}

export default function InvestigateTab() {
  const [queue, setQueue] = useState<Queue | null>(null);
  const [report, setReport] = useState<ImportResponse | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  const [drag, setDrag] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const refresh = useCallback(async () => {
    setLoadError(null);
    try {
      setQueue(await fetchQueue());
    } catch (e) {
      setLoadError(e instanceof Error ? e.message : "Could not load incidents.");
    }
  }, []);
  useEffect(() => {
    let live = true;
    fetchQueue()
      .then((q) => live && setQueue(q))
      .catch((e) => live && setLoadError(e instanceof Error ? e.message : "Could not load incidents."));
    return () => {
      live = false;
    };
  }, []);

  const run = async (what: string, fn: () => Promise<ImportResponse | void>) => {
    setBusy(what);
    setError(null);
    try {
      const r = await fn();
      if (r) setReport(r);
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong.");
    } finally {
      setBusy(null);
    }
  };

  const onFile = (f: File | undefined) => {
    if (!f) return;
    if (!/\.(jsonl|json|txt)$/i.test(f.name)) return setError("Choose a .jsonl, .json or .txt file.");
    if (f.size > MAX_UPLOAD_BYTES) return setError("That file is larger than 2 MB. Split it and import the parts.");
    run("import", async () => importText(await f.text(), f.name));
  };

  const onClear = () => {
    if (!window.confirm("Delete all imported events, decisions and notes stored on this machine?")) return;
    run("clear", async () => {
      await clearData();
      setReport(null);
      setOpenId(null);
    });
  };

  const onSaved = (id: string, d: Decision) =>
    setQueue((q) => (q ? { ...q, incidents: q.incidents.map((i) => (i.id === id ? { ...i, decision: d } : i)) } : q));

  if (loadError) {
    return (
      <Card>
        <div role="alert" className="space-y-3 text-sm text-rose-300">
          <p>Could not load investigations: {loadError}</p>
          <button type="button" onClick={refresh} className={`${BTN} bg-slate-800 text-slate-100 hover:bg-slate-700`}>Try again</button>
        </div>
      </Card>
    );
  }
  if (!queue) return <p role="status" className="p-6 text-center text-sm text-slate-400">Loading investigations...</p>;

  const hasData = queue.eventCount > 0;
  const sampleBtn = (
    <button type="button" disabled={!!busy} onClick={() => run("sample", loadSample)} className={`${BTN} bg-sky-500 text-slate-950 hover:bg-sky-400 disabled:opacity-60`}>
      {busy === "sample" ? "Loading sample..." : "Load sample investigation"}
    </button>
  );
  const fileInput = (
    <>
      <input ref={fileRef} id="auth-file" type="file" accept=".jsonl,.json,.txt" className="hidden" tabIndex={-1} aria-hidden onChange={(e) => { onFile(e.target.files?.[0]); e.target.value = ""; }} />
      <button type="button" disabled={!!busy} onClick={() => fileRef.current?.click()} className={`${BTN} border border-slate-600 bg-slate-800 text-slate-100 hover:bg-slate-700 disabled:opacity-60`}>
        {busy === "import" ? "Importing..." : "Choose a file (.jsonl)"}
      </button>
    </>
  );

  return (
    <div className="space-y-4">
      {error && <p role="alert" className="break-words rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-300">{error}</p>}

      <div
        onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
        onDragLeave={() => setDrag(false)}
        onDrop={(e) => { e.preventDefault(); setDrag(false); onFile(e.dataTransfer.files[0]); }}
        className={`rounded-xl ${drag ? "ring-2 ring-sky-400" : ""}`}
      >
        {!hasData ? (
          <Empty>
            <p className="text-base font-medium text-slate-200">No authentication logs imported yet</p>
            <p className="mx-auto mt-2 max-w-xl">
              Import login events (one JSON object per line: id, ts, user, src_ip, outcome). The app finds repeated failed logins, ranks the incidents, and shows why each one was flagged. Everything stays on this machine.
            </p>
            <div className="mt-4 flex flex-wrap items-center justify-center gap-3">
              {sampleBtn}
              {fileInput}
            </div>
            <p className="mt-3 text-xs text-slate-400">or drag a .jsonl, .json or .txt file here (max 2 MB). The sample is synthetic demo data.</p>
          </Empty>
        ) : (
          <Card>
            <div className="flex flex-wrap items-center gap-3">
              <p className="mr-auto min-w-0 text-sm text-slate-300">
                {queue.eventCount.toLocaleString("en-US")} events stored · {queue.incidents.length} incident{queue.incidents.length === 1 ? "" : "s"} found. Drag a file here to add more.
              </p>
              {sampleBtn}
              {fileInput}
              <button type="button" disabled={!!busy} onClick={onClear} className={`${BTN} border border-rose-500/50 text-rose-300 hover:bg-rose-500/10 disabled:opacity-60`}>
                Clear data
              </button>
            </div>
          </Card>
        )}
      </div>

      {report && <ImportSummary r={report} />}

      {hasData && queue.incidents.length === 0 && (
        <Empty>
          <p className="text-base font-medium text-slate-200">No incidents found in this data</p>
          <p className="mx-auto mt-2 max-w-xl">
            No rule thresholds were crossed ({queue.config.userFailureThreshold} failures on one account, or failures against {queue.config.sprayDistinctAccounts} accounts from one source, within {Math.round(queue.config.windowMs / 60_000)} minutes). This does not mean the data is safe: it only means these two rules did not fire.
          </p>
        </Empty>
      )}

      {queue.incidents.length > 0 && (
        <>
          <p className="text-sm text-slate-400">
            Ranked highest priority first. Select a reason to see the timeline, why it was flagged, and to record your decision.
            {" "}({queue.stats.byLabel.High} High, {queue.stats.byLabel.Medium} Medium, {queue.stats.byLabel.Low} Low)
          </p>
          <IncidentQueue incidents={queue.incidents} openId={openId} onToggle={(id) => setOpenId((o) => (o === id ? null : id))} onSaved={onSaved} />
        </>
      )}

      {queue.imports.length > 0 && (
        <Card title="Import history">
          <ul className="space-y-1 text-xs text-slate-400">
            {[...queue.imports].reverse().slice(0, 5).map((i) => (
              <li key={`${i.at}-${i.label}`} className="break-words">
                {i.at.slice(0, 19).replace("T", " ")} UTC · {i.label} · {i.accepted} accepted, {i.rejected} rejected, {i.duplicates} duplicates
              </li>
            ))}
          </ul>
        </Card>
      )}
    </div>
  );
}
