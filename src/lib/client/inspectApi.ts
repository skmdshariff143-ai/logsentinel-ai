import type { InspectMode, InspectResult, Verdict } from "@/lib/inspector/types";
import { getApiKey } from "./apikey";

export const MAX_INPUT = 20000;
export const EVIDENCE_CAP = 300;

export async function inspectText(input: string, mode: InspectMode, explainWithAI: boolean): Promise<InspectResult> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  const key = explainWithAI ? getApiKey() : "";
  // header values must be Latin-1; otherwise the request simply runs offline
  if (key && /^[\u0000-ÿ]*$/.test(key)) headers["x-llm-api-key"] = key;
  const res = await fetch("/api/inspect", { method: "POST", headers, body: JSON.stringify({ input, mode, explainWithAI }) });
  if (res.ok) return res.json();
  let msg = `Request failed (${res.status})`;
  try {
    const j = await res.json();
    if (j && typeof j.error === "string") msg = j.error;
  } catch {
    /* non-JSON body */
  }
  throw new Error(msg);
}

/** Cuts evidence to `cap` chars; `cut` tells the UI to offer "show more". */
export function truncateEvidence(s: string, cap = EVIDENCE_CAP): { text: string; cut: boolean } {
  return s.length > cap ? { text: s.slice(0, cap), cut: true } : { text: s, cut: false };
}

const TONES = {
  Safe: { card: "border-emerald-500/40 bg-emerald-500/10", text: "text-emerald-300", hex: "#10b981" },
  Suspicious: { card: "border-amber-500/40 bg-amber-500/10", text: "text-amber-300", hex: "#f59e0b" },
  Dangerous: { card: "border-rose-500/40 bg-rose-500/10", text: "text-rose-300", hex: "#f43f5e" },
};

/** Tolerates unknown verdicts from remote data by treating them as Suspicious. */
export const verdictTone = (v: Verdict | string) => TONES[v as Verdict] ?? TONES.Suspicious;
