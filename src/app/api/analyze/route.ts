import { analyzeLogs } from '../../../lib/detection';
import { MAX_LINES } from '../../../lib/investigation/eventId';


const MAX_CHARS = 2_000_000;

export async function POST(request: Request): Promise<Response> {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: 'Request body must be valid JSON' }, { status: 400 });
  }
  const text = body && typeof body === 'object' ? (body as { text?: unknown }).text : undefined;
  if (typeof text !== 'string') return Response.json({ error: 'Field "text" must be a string' }, { status: 400 });
  if (text.length > MAX_CHARS) return Response.json({ error: `Input exceeds ${MAX_CHARS} characters` }, { status: 413 });
  let lines = 1;
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) lines++;
  if (lines > MAX_LINES) return Response.json({ error: `Input exceeds ${MAX_LINES} lines` }, { status: 413 });
  return Response.json(analyzeLogs(text));
}
