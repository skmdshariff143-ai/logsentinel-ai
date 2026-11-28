import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import type { AnalysisResult, AnalysisSummary, DetectionEvent } from "@/lib/detection/types";

export interface StoredScan {
  id: string;
  createdAt: string;
  source: string;
  summary: AnalysisSummary;
  flagged: DetectionEvent[];
}

const LS_KEY = "logsentinel.history";
const MAX_SCANS = 20;
const MAX_FLAGGED = 300;

let client: SupabaseClient | null | undefined;
function supabase(): SupabaseClient | null {
  if (client !== undefined) return client;
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const key = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
  client = url && key ? createClient(url, key) : null;
  return client;
}

function readLocal(): StoredScan[] {
  try {
    const v = JSON.parse(localStorage.getItem(LS_KEY) ?? "[]");
    return Array.isArray(v) ? v : [];
  } catch {
    return [];
  }
}

function writeLocal(scans: StoredScan[]) {
  let list = scans.slice(0, MAX_SCANS);
  // On quota errors drop the oldest scan until it fits.
  while (list.length) {
    try {
      localStorage.setItem(LS_KEY, JSON.stringify(list));
      return;
    } catch {
      list = list.slice(0, -1);
    }
  }
}

export function topFlagged(result: AnalysisResult): DetectionEvent[] {
  return result.events
    .filter((e) => e.isThreat)
    .sort((a, b) => b.riskScore - a.riskScore)
    .slice(0, MAX_FLAGGED);
}

export async function loadHistory(): Promise<StoredScan[]> {
  const sb = supabase();
  if (sb) {
    try {
      const { data, error } = await sb
        .from("scans")
        .select("id, created_at, source, summary, flagged")
        .order("created_at", { ascending: false })
        .limit(MAX_SCANS);
      if (!error && data) {
        return data.map((r) => ({ id: r.id, createdAt: r.created_at, source: r.source, summary: r.summary, flagged: r.flagged }));
      }
    } catch {
      /* fall back to local */
    }
  }
  return readLocal();
}

export async function saveScan(source: string, result: AnalysisResult): Promise<StoredScan> {
  const flagged = topFlagged(result);
  const scan: StoredScan = {
    id: crypto.randomUUID(),
    createdAt: new Date().toISOString(),
    source,
    summary: result.summary,
    flagged,
  };
  const sb = supabase();
  if (sb) {
    try {
      const { data, error } = await sb.from("scans").insert({ source, summary: scan.summary, flagged }).select("id, created_at").single();
      if (!error && data) return { ...scan, id: data.id, createdAt: data.created_at };
    } catch {
      /* fall back to local */
    }
  }
  writeLocal([scan, ...readLocal()]);
  return scan;
}

export async function clearHistory(): Promise<void> {
  const sb = supabase();
  if (sb) {
    try {
      await sb.from("scans").delete().not("id", "is", null);
    } catch {
      /* ignore */
    }
  }
  try {
    localStorage.removeItem(LS_KEY);
  } catch {
    /* ignore */
  }
}
