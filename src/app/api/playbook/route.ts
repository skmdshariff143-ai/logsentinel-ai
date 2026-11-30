import { readCappedBody } from '../../../lib/http/readCappedBody';
import { playbookRateLimiter, rateLimitResponse } from '../../../lib/ai/rateLimit';
import { generatePlaybook } from '../../../lib/playbook/llm';
import type { AttackCategory, Severity } from '../../../lib/detection/types';
import type { PlaybookInput, Provider } from '../../../lib/playbook/types';


const CATEGORIES: AttackCategory[] = ['SQL Injection', 'Cross-Site Scripting', 'Path Traversal', 'Command Injection', 'Brute Force', 'Credential Stuffing', 'Vulnerability Scanner', 'Anomalous Behavior', 'Benign'];
const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Benign'];
const PROVIDERS: Provider[] = ['auto', 'gemini', 'groq', 'offline'];

const str = (v: unknown, max: number) => (typeof v === 'string' ? v.slice(0, max) : undefined);
const strList = (v: unknown, n: number, max: number) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string').slice(0, n).map((x) => x.slice(0, max)) : undefined);

function toInput(e: unknown): PlaybookInput | null {
  if (!e || typeof e !== 'object') return null;
  const o = e as Record<string, unknown>;
  if (!CATEGORIES.includes(o.category as AttackCategory) || !SEVERITIES.includes(o.severity as Severity)) return null;
  if (typeof o.riskScore !== 'number' || !Number.isFinite(o.riskScore)) return null;
  return {
    category: o.category as AttackCategory,
    severity: o.severity as Severity,
    riskScore: o.riskScore,
    ip: str(o.ip, 64) ?? null,
    path: str(o.path, 500),
    username: str(o.username, 100),
    ruleIds: strList(o.ruleIds, 10, 32),
    triggers: strList(o.triggers, 10, 200),
  };
}

// Largest input toPlaybookInput can build: ip 64 + path 300 + username 64 + 10 rule IDs x 32 + 10 triggers x 150
// = 2,248 UTF-16 units at <= 6 JSON bytes each = 13.5 KB, plus under 0.5 KB of keys. Measured (body-caps.test.ts):
// worst case 13,707 bytes (multibyte 6,963). 32 KiB leaves over 25% headroom.
export const MAX_PLAYBOOK_BODY_BYTES = 32 * 1024;

export async function POST(request: Request): Promise<Response> {
  const rl = playbookRateLimiter.check(request);
  if (!rl.allowed) {
    return rateLimitResponse(rl, '/api/playbook');
  }

  let body: unknown;
  try {
    const raw = await readCappedBody(request, MAX_PLAYBOOK_BODY_BYTES);
    if (raw === null) {
      return Response.json({ error: 'The playbook request is too large for the server to accept.' }, { status: 413 });
    }
    body = JSON.parse(raw);
  } catch {
    return Response.json({ error: 'Request body must be valid JSON' }, { status: 400 });
  }
  const b = (body && typeof body === 'object' ? body : {}) as { event?: unknown; provider?: unknown };
  const input = toInput(b.event);
  if (!input) return Response.json({ error: 'Invalid "event"' }, { status: 400 });
  const provider = b.provider ?? 'auto';
  if (!PROVIDERS.includes(provider as Provider)) return Response.json({ error: 'Invalid "provider"' }, { status: 400 });
  // The key is only forwarded to the chosen provider; it is never logged or returned.
  const apiKey = request.headers.get('x-llm-api-key') ?? undefined;
  return Response.json(await generatePlaybook(input, { provider: provider as Provider, apiKey }), {
    headers: {
      'X-RateLimit-Limit': String(rl.limit),
      'X-RateLimit-Remaining': String(rl.remaining),
    },
  });
}
