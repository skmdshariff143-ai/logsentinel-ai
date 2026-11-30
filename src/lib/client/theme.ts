import type { Severity } from "@/lib/detection/types";

export const SEVERITIES: Severity[] = ["Critical", "High", "Medium", "Low", "Benign"];

export const SEV: Record<Severity, { hex: string; text: string; badge: string }> = {
  Critical: { hex: "#f43f5e", text: "text-rose-400", badge: "bg-rose-500/15 text-rose-300 border-rose-500/40" },
  High: { hex: "#f97316", text: "text-orange-400", badge: "bg-orange-500/15 text-orange-300 border-orange-500/40" },
  Medium: { hex: "#f59e0b", text: "text-amber-400", badge: "bg-amber-500/15 text-amber-300 border-amber-500/40" },
  Low: { hex: "#38bdf8", text: "text-sky-400", badge: "bg-sky-500/15 text-sky-300 border-sky-500/40" },
  Benign: { hex: "#10b981", text: "text-emerald-400", badge: "bg-emerald-500/15 text-emerald-300 border-emerald-500/40" },
};

export const pct = (n: number, digits = 1) => `${(n * 100).toFixed(digits)}%`;

/** Event-ID link buttons: at least a 44x44 CSS px touch target. */
export const EVENT_REF_BUTTON =
  "inline-flex min-h-11 min-w-11 items-center justify-center px-1 font-mono text-sky-400 underline-offset-2 hover:underline focus-visible:underline";
