"use client";

import { Shield } from "lucide-react";
import type { HealthResponse } from "@/lib/client/api";

type Health = "checking" | "online" | "offline";

export default function Header({
  health,
  aiHealth,
  onLoadSample,
  loading,
}: {
  health: Health;
  aiHealth?: HealthResponse["ai"] | null;
  onLoadSample: () => void;
  loading: boolean;
}) {
  const statusLabel =
    health === "online"
      ? (aiHealth?.statusLabel ?? "local engine ready")
      : health === "offline"
        ? "API offline · offline fallback active"
        : "Checking engine...";

  return (
    <header className="border-b border-slate-800 bg-slate-950/90 backdrop-blur">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-x-6 gap-y-2 px-4 py-3.5 md:flex-nowrap">
        <div className="flex min-w-0 items-center gap-2.5 shrink-0">
          <Shield size={20} className="shrink-0 text-sky-400" aria-hidden="true" />
          <span className="text-base font-bold tracking-tight text-slate-100 whitespace-nowrap">
            LogSentinel AI
          </span>
        </div>

        {/* Below md the status wraps onto its own row; title tooltips do not exist on touch, so the caveat is also text */}
        <p
          className="order-last w-full min-w-0 break-words text-xs text-slate-400 md:order-none md:w-auto"
          role="status"
          title="Configuration only. If an AI call fails or the server AI budget is spent, a local fallback is shown with the reason."
        >
          {statusLabel}
          {health === "online" && <span className="block text-slate-400">Configuration only</span>}
        </p>

        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            disabled={loading}
            onClick={onLoadSample}
            className="whitespace-nowrap rounded-lg bg-sky-600 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-sky-500 disabled:opacity-50"
          >
            {loading ? "Loading..." : "Load sample investigation"}
          </button>
        </div>
      </div>
    </header>
  );
}
