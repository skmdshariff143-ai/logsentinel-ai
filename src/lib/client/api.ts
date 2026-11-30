import type { AnalysisResult, DetectionEvent } from "@/lib/detection/types";
import { buildRedactedEvidence, redactSensitiveText } from "@/lib/investigation/localSummary";
import type { InvestigationBrief, InvestigationCase } from "@/lib/investigation/types";
import type { PlaybookInput, PlaybookResponse } from "@/lib/playbook/types";
import { getApiKey } from "./apikey";

export type Provider = "auto" | "gemini" | "groq" | "offline";

async function errorOf(res: Response): Promise<string> {
  try {
    const j = await res.json();
    if (j && typeof j.error === "string") return j.error;
  } catch {
    /* non-JSON body: the hosting platform or a proxy answered, not the app */
  }
  if (res.status === 413) return "The request was larger than the hosting platform or server accepts (413).";
  if (res.status === 429) return "Too many requests (429). Try again later.";
  return `Request failed (${res.status})`;
}

export async function analyzeText(text: string): Promise<AnalysisResult> {
  const res = await fetch("/api/analyze", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ text }),
  });
  if (!res.ok) throw new Error(await errorOf(res));
  return res.json();
}

// The raw log line is not sent on this path; free-text fields are redacted before leaving the browser.
export function toPlaybookInput(e: DetectionEvent): PlaybookInput {
  return {
    category: e.category,
    ip: e.log.ip && e.log.ip.slice(0, 64),
    severity: e.severity,
    riskScore: e.riskScore,
    path: e.log.path && redactSensitiveText(e.log.path, 300),
    username: e.log.username && redactSensitiveText(e.log.username, 64),
    ruleIds: e.rule.matches.slice(0, 10).map((m) => m.ruleId.slice(0, 32)),
    triggers: e.anomaly.triggers.slice(0, 10).map((t) => redactSensitiveText(t, 150)),
  };
}

export async function fetchPlaybook(e: DetectionEvent, provider: Provider): Promise<PlaybookResponse> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  const key = getApiKey();
  // header values must be Latin-1; otherwise fall back to the server/offline path instead of throwing
  if (key && /^[\x20-\xff]*$/.test(key)) headers["x-llm-api-key"] = key;
  const res = await fetch("/api/playbook", {
    method: "POST",
    headers,
    body: JSON.stringify({ event: toPlaybookInput(e), provider }),
  });
  if (!res.ok) throw new Error(await errorOf(res));
  return res.json();
}

export async function fetchInvestigationBrief(incident: InvestigationCase): Promise<InvestigationBrief> {
  const evidence = buildRedactedEvidence(incident);
  const res = await fetch("/api/brief", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ evidence }),
  });
  if (!res.ok) throw new Error(await errorOf(res));
  return res.json();
}

export interface HealthResponse {
  status: string;
  providers: { gemini: boolean; groq: boolean };
  ai?: {
    configuredEngine: "gemini" | "groq" | "offline";
    model: string | null;
    statusLabel: string;
  };
}

export async function fetchHealth(): Promise<HealthResponse | null> {
  try {
    const res = await fetch("/api/health", { cache: "no-store" });
    return res.ok ? await res.json() : null;
  } catch {
    return null;
  }
}
