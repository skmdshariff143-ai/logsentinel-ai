import { ImportError, MAX_TEXT_CHARS } from '@/lib/investigate';
import { StoreError } from '@/lib/investigate/store';

// Local-only app: no auth. Raw logs stay on this machine; nothing here calls out.
export const MAX_BODY_CHARS = MAX_TEXT_CHARS + 100_000; // JSON envelope and escaping headroom
export const json = (body: unknown, status = 200) => Response.json(body, { status });

/** Maps known failures to safe messages; anything unexpected becomes a generic 500 with no details. */
export function fail(e: unknown): Response {
  if (e instanceof ImportError) return json({ error: e.message }, 413);
  if (e instanceof StoreError) return json({ error: e.message }, e.code === 'not-found' ? 404 : 400);
  return json({ error: 'Internal error' }, 500);
}

/** Reads a JSON object body, enforcing a size cap before parsing. Returns a Response on failure. */
export async function readBody(request: Request, max = MAX_BODY_CHARS): Promise<Record<string, unknown> | Response> {
  const declared = Number(request.headers.get('content-length'));
  if (declared > max) return json({ error: 'Request body is too large' }, 413);
  const raw = await request.text();
  if (raw.length > max) return json({ error: 'Request body is too large' }, 413);
  try {
    const b: unknown = JSON.parse(raw);
    if (b && typeof b === 'object' && !Array.isArray(b)) return b as Record<string, unknown>;
  } catch {
    // fall through
  }
  return json({ error: 'Request body must be a JSON object' }, 400);
}
