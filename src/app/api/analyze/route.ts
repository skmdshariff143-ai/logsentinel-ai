import { analyzeIpLimiter, analyzeGlobalLimiter, rateLimitResponse } from '../../../lib/ai/rateLimit';
import { analyzeLogs } from '../../../lib/detection';
import { limitError, MAX_CHARS } from '../../../lib/detection/lines';
import { readCappedBody } from '../../../lib/http/readCappedBody';

// JSON may encode one UTF-16 unit in at most 6 bytes (\uXXXX: control characters, or any non-ASCII from an
// ASCII-only encoder), so no text within MAX_CHARS can exceed this; 1 KiB covers the {"text":""} wrapper.
export const MAX_ANALYZE_BODY_BYTES = 6 * MAX_CHARS + 1024;

export async function POST(request: Request): Promise<Response> {
  // Peek at both limits before recording in either, so a rejected request uses up nobody's allowance.
  // There is no await in between, so concurrent requests cannot pass the peek together.
  const now = Date.now();
  const perIp = analyzeIpLimiter.check(request, now, false);
  if (!perIp.allowed) {
    return rateLimitResponse(perIp, '/api/analyze', `Too many log analyses from your network (the limit is ${perIp.limit} a minute). Wait ${perIp.retryAfterSeconds} seconds and try again.`);
  }
  const overall = analyzeGlobalLimiter.check(request, now, false);
  if (!overall.allowed) {
    return rateLimitResponse(overall, '/api/analyze', `The server is receiving too many log analyses right now. Wait ${overall.retryAfterSeconds} seconds and try again.`);
  }
  analyzeIpLimiter.check(request, now);
  analyzeGlobalLimiter.check(request, now);

  let body: unknown;
  try {
    const raw = await readCappedBody(request, MAX_ANALYZE_BODY_BYTES);
    if (raw === null) {
      return Response.json({ error: 'The upload is too large for the server to accept. Upload a smaller excerpt.' }, { status: 413 });
    }
    body = JSON.parse(raw);
  } catch {
    return Response.json({ error: 'Request body must be valid JSON' }, { status: 400 });
  }
  const text = body && typeof body === 'object' ? (body as { text?: unknown }).text : undefined;
  if (typeof text !== 'string') return Response.json({ error: 'Field "text" must be a string' }, { status: 400 });
  const tooBig = limitError(text);
  if (tooBig) return Response.json({ error: tooBig }, { status: 413 });
  return Response.json(analyzeLogs(text));
}
