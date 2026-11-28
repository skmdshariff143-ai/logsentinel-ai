"use client";

import { useState } from "react";
import { Check, Copy, Send } from "lucide-react";
import type { DetectionEvent } from "@/lib/detection/types";
import { bruteForceLines, buildSnippet, sqliLine, type SnippetShell } from "@/lib/client/curlSnippets";
import { postIngest } from "@/lib/client/liveApi";
import { Card } from "@/components/dashboard/ui";

function Snippet({ label, text }: { label: string; text: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* clipboard blocked: the text stays selectable */
    }
  };
  return (
    <div>
      <div className="mb-1 flex items-center justify-between text-xs text-slate-400">
        <span>{label}</span>
        <button type="button" onClick={copy} aria-label={`Copy ${label} snippet`} className="inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-1 text-slate-300 hover:border-slate-500">
          {copied ? <Check size={12} className="text-emerald-400" /> : <Copy size={12} />}
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="scroll-thin overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-xs text-slate-300">{text}</pre>
    </div>
  );
}

export default function TestAttackBox({
  origin,
  token,
  onDirect,
}: {
  origin: string;
  token: string;
  onDirect: (events: DetectionEvent[]) => void;
}) {
  const [shell, setShell] = useState<SnippetShell>("bash");
  const [stamp] = useState(() => new Date());
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const fire = async () => {
    setBusy(true);
    setMsg(null);
    try {
      const r = await postIngest([sqliLine(new Date())], "webhook", token);
      if (r.stored === "none") onDirect(r.events);
      setMsg("Test attack sent as a webhook event.");
    } catch (e) {
      setMsg(e instanceof Error ? e.message : "Request failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Send Test Attack">
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div role="group" aria-label="Snippet shell" className="inline-flex overflow-hidden rounded-lg border border-slate-700 text-xs">
          {(["bash", "powershell"] as const).map((s) => (
            <button
              key={s}
              type="button"
              aria-pressed={shell === s}
              onClick={() => setShell(s)}
              className={`px-3 py-1.5 ${shell === s ? "bg-sky-500/20 text-sky-300" : "text-slate-400 hover:text-slate-200"}`}
            >
              {s === "bash" ? "curl (bash)" : "PowerShell"}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={fire}
          disabled={busy}
          className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 px-3 py-1.5 text-xs font-semibold text-rose-300 hover:bg-rose-500/25 disabled:opacity-50"
        >
          <Send size={14} />
          {busy ? "Sending…" : "Fire test attack now"}
        </button>
        {msg && (
          <span role="status" className="text-xs text-slate-400">
            {msg}
          </span>
        )}
      </div>
      <div className="space-y-3">
        <Snippet label="Single SQL injection request" text={buildSnippet(shell, origin, sqliLine(stamp))} />
        <Snippet label="SSH brute-force batch (6 attempts)" text={buildSnippet(shell, origin, bruteForceLines(stamp))} />
      </div>
    </Card>
  );
}
