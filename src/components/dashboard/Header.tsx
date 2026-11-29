"use client";

import { Shield } from "lucide-react";
import type { HealthResponse } from "@/lib/client/api";

type Health = "checking" | "online" | "offline";

export default function Header({
  health,
  geminiConfigured,
  aiHealth,
  onLoadSample,
  loading,
}: {
  health: Health;
  geminiConfigured: boolean;
  aiHealth?: HealthResponse["ai"] | null;
  onLoadSample: () => void;
  loading: boolean;
}) {
  const statusLabel =
    health === "online"
      ? aiHealth
        ? `Engine ready · ${aiHealth.statusLabel}`
        : geminiConfigured
          ? "Engine ready · Gemini configured on server"
          : "Engine ready · offline fallback active"
      : health === "offline"
        ? "API offline · offline fallback active"
        : "Checking engine...";

  return (
    <header className="border-b border-slate-800 bg-slate-950/90 backdrop-blur">
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-6 px-4 py-3.5">
        <div className="flex min-w-0 items-center gap-2.5 shrink-0">
          <Shield size={20} className="shrink-0 text-sky-400" aria-hidden="true" />
          <span className="text-base font-bold tracking-tight text-slate-100 whitespace-nowrap">
            LogSentinel AI
          </span>
        </div>

        <p
          className="hidden truncate text-xs text-slate-400 md:block"
          role="status"
          title={aiHealth?.reason ?? undefined}
        >
          {statusLabel}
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
