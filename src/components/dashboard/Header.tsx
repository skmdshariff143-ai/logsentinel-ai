"use client";

import { useState, useSyncExternalStore } from "react";
import { createPortal } from "react-dom";
import { KeyRound, Radar, SlidersHorizontal } from "lucide-react";
import type { Provider } from "@/lib/client/api";
import { getApiKey, subscribeKey } from "@/lib/client/apikey";
import type { CustomRule } from "@/lib/rules/types";
import ApiKeyModal from "./ApiKeyModal";
import RulesModal from "@/components/rules/RulesModal";

type Health = "checking" | "online" | "offline";

export default function Header({
  health,
  provider,
  onProvider,
  rules,
  onRules,
}: {
  health: Health;
  provider: Provider;
  onProvider: (p: Provider) => void;
  rules: CustomRule[];
  onRules: (r: CustomRule[]) => void;
}) {
  const [open, setOpen] = useState(false);
  const [rulesOpen, setRulesOpen] = useState(false);
  const hasKey = useSyncExternalStore(
    subscribeKey,
    () => getApiKey() !== "",
    () => false,
  );
  const pill = {
    online: ["Engine Online", "border-emerald-500/40 bg-emerald-500/10 text-emerald-300", "bg-emerald-400"],
    offline: ["Engine Offline", "border-rose-500/40 bg-rose-500/10 text-rose-300", "bg-rose-400"],
    checking: ["Checking engine", "border-slate-600 bg-slate-800 text-slate-300", "bg-slate-400"],
  }[health];

  return (
    <header className="border-b border-slate-800 bg-slate-950/60 backdrop-blur">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-6 gap-y-3 px-4 py-3">
        <div className="flex min-w-0 items-center gap-3">
          <div className="rounded-lg border border-sky-500/40 bg-sky-500/10 p-2 text-sky-400">
            <Radar size={22} />
          </div>
          <div className="min-w-0">
            <h1 className="text-lg font-bold leading-tight tracking-tight">LogSentinel AI</h1>
            <p className="truncate text-xs text-slate-400">Open-source SOC log analyzer &amp; incident responder</p>
          </div>
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <span role="status" className={`flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium ${pill[1]}`}>
            <span className={`h-2 w-2 rounded-full ${pill[2]} ${health === "online" ? "animate-pulse" : ""}`} />
            {pill[0]}
          </span>
          <label className="flex items-center gap-2 text-xs text-slate-400">
            <span className="sr-only sm:not-sr-only">AI provider</span>
            <select
              value={provider}
              onChange={(e) => onProvider(e.target.value as Provider)}
              className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1.5 text-sm text-slate-100"
            >
              <option value="auto">Auto</option>
              <option value="gemini">Gemini</option>
              <option value="groq">Groq</option>
              <option value="offline">Offline MITRE</option>
            </select>
          </label>
          <button
            onClick={() => setRulesOpen(true)}
            className="flex items-center gap-2 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm hover:bg-slate-800"
          >
            <SlidersHorizontal size={14} /> Custom Rules
            {rules.length > 0 && <span className="rounded bg-slate-700 px-1.5 text-xs">{rules.filter((r) => r.enabled).length}</span>}
          </button>
          <button
            onClick={() => setOpen(true)}
            className="flex items-center gap-2 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm hover:bg-slate-800"
          >
            <KeyRound size={14} /> API Key
            {hasKey && <span className="h-2 w-2 rounded-full bg-emerald-400" aria-label="key set" />}
          </button>
        </div>
      </div>
      {/* portal: the header's backdrop-blur would otherwise trap the fixed overlay inside it */}
      {open && createPortal(<ApiKeyModal onClose={() => setOpen(false)} />, document.body)}
      {rulesOpen && createPortal(<RulesModal rules={rules} onChange={onRules} onClose={() => setRulesOpen(false)} />, document.body)}
    </header>
  );
}
