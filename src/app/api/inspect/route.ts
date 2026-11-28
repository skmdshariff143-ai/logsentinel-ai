import { enhanceExplanation, type ExplainProvider } from '../../../lib/inspector/explain';
import { inspect } from '../../../lib/inspector';
import { MAX_INPUT, type InspectMode } from '../../../lib/inspector/types';

const MODES: InspectMode[] = ['auto', 'url', 'message', 'command'];
const PROVIDERS: ExplainProvider[] = ['auto', 'gemini', 'groq'];

export async function POST(request: Request): Promise<Response> {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: 'Request body must be valid JSON' }, { status: 400 });
  }
  const b = (body && typeof body === 'object' && !Array.isArray(body) ? body : {}) as Record<string, unknown>;
  if (typeof b.input !== 'string' || !b.input.trim()) return Response.json({ error: '"input" must be a non-empty string' }, { status: 400 });
  if (b.input.length > MAX_INPUT) return Response.json({ error: `"input" must be at most ${MAX_INPUT} characters` }, { status: 413 });
  const mode = b.mode ?? 'auto';
  if (!MODES.includes(mode as InspectMode)) return Response.json({ error: 'Invalid "mode"' }, { status: 400 });
  const provider = b.provider ?? 'auto';
  if (!PROVIDERS.includes(provider as ExplainProvider)) return Response.json({ error: 'Invalid "provider"' }, { status: 400 });
  if (b.explainWithAI !== undefined && typeof b.explainWithAI !== 'boolean') return Response.json({ error: 'Invalid "explainWithAI"' }, { status: 400 });

  const result = inspect(b.input, mode as InspectMode);
  if (b.explainWithAI !== true) return Response.json(result);
  // The key is only forwarded to the chosen provider; it is never logged or returned.
  const apiKey = request.headers.get('x-llm-api-key') ?? undefined;
  return Response.json(await enhanceExplanation(result, b.input, { provider: provider as ExplainProvider, apiKey }));
}
