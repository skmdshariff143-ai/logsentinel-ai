import type { IngestFeedResponse, IngestPostResponse, IngestSource } from "@/lib/ingest/types";

const headers = (token: string): Record<string, string> => {
  const h: Record<string, string> = { "content-type": "application/json" };
  // header values must be Latin-1
  if (token && /^[ -ÿ]*$/.test(token)) h["x-ingest-token"] = token;
  return h;
};

async function check(res: Response) {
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

export async function postIngest(logLine: string[], source: IngestSource, token: string): Promise<IngestPostResponse> {
  return check(await fetch("/api/ingest", { method: "POST", headers: headers(token), body: JSON.stringify({ logLine, source }) }));
}

const SEVERITIES = ["Critical", "High", "Medium", "Low", "Benign"];

/** Drops stored rows whose event is malformed, so renderers can trust severity and log. */
export function validFeed(feed: IngestFeedResponse): IngestFeedResponse {
  const ok = (r: unknown) => {
    const e = (r as { event?: Record<string, unknown> } | null)?.event;
    return !!e && typeof e === "object" && SEVERITIES.includes(e.severity as string) && typeof e.riskScore === "number" && !!e.log && typeof e.log === "object";
  };
  return { ...feed, events: Array.isArray(feed.events) ? feed.events.filter(ok) : [] };
}

export async function fetchFeed(since: number | "latest", token: string, limit = 50): Promise<IngestFeedResponse> {
  return validFeed(await check(await fetch(`/api/ingest?since=${since}&limit=${limit}`, { headers: headers(token), cache: "no-store" })));
}
