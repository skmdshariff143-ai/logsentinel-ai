import type { AuthEvent, ImportReport } from "@/lib/investigate/types";
import type { Decision, DecisionStatus, IncidentDetail, Queue } from "@/lib/investigate/store";

export const MAX_UPLOAD_BYTES = 2_000_000;
export type ImportResponse = { report: ImportReport; label: string };
export type { AuthEvent, Decision, DecisionStatus, IncidentDetail, Queue };

async function call<T>(url: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(url, init);
  } catch {
    throw new Error("Could not reach the local server. Is the app still running?");
  }
  const body = (await res.json().catch(() => null)) as (T & { error?: string }) | null;
  if (!res.ok || !body) throw new Error(body?.error ?? `Request failed (${res.status})`);
  return body;
}
const jsonInit = (method: string, body: unknown): RequestInit => ({ method, headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

export const fetchQueue = () => call<Queue>("/api/investigate/incidents", { cache: "no-store" });
export const fetchIncident = (id: string) => call<IncidentDetail>(`/api/investigate/incidents/${encodeURIComponent(id)}`, { cache: "no-store" });
export const loadSample = () => call<ImportResponse>("/api/investigate/sample", { method: "POST" });
export const importText = (text: string, label: string) => call<ImportResponse>("/api/investigate/import", jsonInit("POST", { text, label }));
export const saveDecision = (id: string, status: DecisionStatus, note: string) =>
  call<{ decision: Decision }>(`/api/investigate/incidents/${encodeURIComponent(id)}/decision`, jsonInit("PUT", { status, note }));
export const clearData = () => call<{ ok: true }>("/api/investigate/reset", { method: "DELETE" });
