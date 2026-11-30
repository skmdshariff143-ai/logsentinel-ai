import type { PriorityLabel } from "@/lib/investigate/types";

/** "2026-03-02T08:03:12.000Z" -> "2026-03-02 08:03:12 UTC" */
export const utc = (iso: string) => `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;

export const PRIORITY_STYLE: Record<PriorityLabel, string> = {
  High: "border-rose-500/50 bg-rose-500/15 text-rose-300",
  Medium: "border-amber-500/50 bg-amber-500/15 text-amber-300",
  Low: "border-sky-500/50 bg-sky-500/15 text-sky-300",
};

export const RULE_NAME = {
  "user-failures": "Repeated failures on one account",
  "source-spray": "One source failing against many accounts",
} as const;

export const FOCUS = "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400";
