import { analyzeLogs } from '../../../lib/detection';
import { limitError } from '../../../lib/detection/lines';

export async function POST(request: Request): Promise<Response> {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: 'Request body must be valid JSON' }, { status: 400 });
  }
  const text = body && typeof body === 'object' ? (body as { text?: unknown }).text : undefined;
  if (typeof text !== 'string') return Response.json({ error: 'Field "text" must be a string' }, { status: 400 });
  const tooBig = limitError(text);
  if (tooBig) return Response.json({ error: tooBig }, { status: 413 });
  return Response.json(analyzeLogs(text));
}
