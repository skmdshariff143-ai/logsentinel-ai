import { createHash, timingSafeEqual } from 'node:crypto';
import { connection } from 'next/server';
import { analyzeLogs } from '../../../lib/detection';
import { getIngestStore } from '../../../lib/ingest/store';
import type { IngestFeedResponse, IngestPostResponse, IngestSource } from '../../../lib/ingest/types';

const MAX_LINES = 500;
const MAX_LINE_CHARS = 8000;
const MAX_FEED_LIMIT = 500;

const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST, OPTIONS',
  'access-control-allow-headers': 'content-type, x-ingest-token',
};
const json = (body: unknown, status = 200) => Response.json(body, { status, headers: CORS });
const digest = (s: string) => createHash('sha256').update(s).digest();
const unauthorized = (request: Request): boolean => {
  const token = process.env.INGEST_TOKEN;
  return !!token && !timingSafeEqual(digest(request.headers.get('x-ingest-token') ?? ''), digest(token));
};

export function OPTIONS(): Response {
  return new Response(null, { status: 204, headers: CORS });
}

export async function POST(request: Request): Promise<Response> {
  if (unauthorized(request)) return json({ error: 'Invalid or missing x-ingest-token' }, 401);

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return json({ error: 'Request body must be valid JSON' }, 400);
  }
  const b = (body && typeof body === 'object' ? body : {}) as { logLine?: unknown; logLines?: unknown; source?: unknown };
  const raw = b.logLines !== undefined ? b.logLines : b.logLine;
  const input = typeof raw === 'string' ? [raw] : raw;
  if (!Array.isArray(input) || !input.every((l) => typeof l === 'string')) return json({ error: 'Provide "logLine" (string or string[]) or "logLines" (string[])' }, 400);
  const source: IngestSource = b.source === undefined ? 'webhook' : (b.source as IngestSource);
  if (source !== 'webhook' && source !== 'live-feed') return json({ error: '"source" must be "live-feed" or "webhook"' }, 400);

  const lines = (input as string[]).flatMap((l) => l.split(/\r?\n/)).filter((l) => l.trim());
  if (!lines.length) return json({ error: 'No non-empty log lines provided' }, 400);
  if (lines.length > MAX_LINES) return json({ error: `At most ${MAX_LINES} lines per request` }, 413);
  if (lines.some((l) => l.length > MAX_LINE_CHARS)) return json({ error: `Each line must be at most ${MAX_LINE_CHARS} characters` }, 413);

  const t0 = performance.now();
  const { events } = analyzeLogs(lines.join('\n'));
  const latencyMs = performance.now() - t0;

  const store = getIngestStore();
  let stored: IngestPostResponse['stored'] = 'none';
  try {
    await store.push(events, source);
    stored = store.lastBackend;
  } catch {
    // storage must never fail the request
  }
  const res: IngestPostResponse = { events, latencyMs, stored };
  return json(res);
}

export async function GET(request: Request): Promise<Response> {
  await connection(); // feed is per-request data
  if (unauthorized(request)) return json({ error: 'Invalid or missing x-ingest-token' }, 401);
  const params = new URL(request.url).searchParams;
  const since = params.get('since') ?? '0';
  if (since === 'latest') return json(await getIngestStore().latest());
  const limit = params.get('limit') ?? '100';
  if (!/^\d+$/.test(since)) return json({ error: '"since" must be a non-negative integer' }, 400);
  if (!/^\d+$/.test(limit) || +limit < 1 || +limit > MAX_FEED_LIMIT) return json({ error: `"limit" must be an integer between 1 and ${MAX_FEED_LIMIT}` }, 400);
  const feed: IngestFeedResponse = await getIngestStore().since(+since, +limit);
  return json(feed);
}
