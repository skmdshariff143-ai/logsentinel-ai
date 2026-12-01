import { connection } from 'next/server';
import { investigationWriteLimiter, rateLimitResponse } from '@/lib/ai/rateLimit';
import {
  adoptLegacyStore,
  isServerStorageEnabled,
  isValidWorkspaceId,
  MAX_NOTE_LENGTH,
  readAllAnalystRecords,
  sanitizeAnalystRecord,
  upsertAnalystRecord,
  workspaceLimitReached,
} from '@/lib/storage/investigations-server';

const WORKSPACE_COOKIE = 'ls_workspace';
const MAX_BODY_BYTES = 64 * 1024;

function readWorkspaceCookie(request: Request): string | undefined {
  const match = /(?:^|;\s*)ls_workspace=([^;]+)/.exec(request.headers.get('cookie') ?? '');
  return match?.[1];
}

export async function GET(request: Request): Promise<Response> {
  await connection();
  if (!isServerStorageEnabled()) return Response.json({ records: {}, enabled: false });
  const workspaceId = readWorkspaceCookie(request);
  const records = isValidWorkspaceId(workspaceId) ? await readAllAnalystRecords(workspaceId) : {};
  return Response.json({ records });
}

export async function PUT(request: Request): Promise<Response> {
  const limit = investigationWriteLimiter.check(request);
  if (!limit.allowed) return rateLimitResponse(limit, 'PUT /api/investigations');
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) {
    return Response.json({ error: 'Request body too large' }, { status: 413 });
  }
  let body: unknown;
  try {
    body = JSON.parse(text);
  } catch {
    return Response.json({ error: 'Request body must be valid JSON' }, { status: 400 });
  }
  const rawRecord = body && typeof body === 'object' && 'record' in body ? (body as { record: unknown }).record : body;
  if (
    rawRecord &&
    typeof rawRecord === 'object' &&
    typeof (rawRecord as { note?: unknown }).note === 'string' &&
    (rawRecord as { note: string }).note.length > MAX_NOTE_LENGTH
  ) {
    return Response.json({ error: `Note exceeds ${MAX_NOTE_LENGTH} characters` }, { status: 413 });
  }
  const record = sanitizeAnalystRecord(rawRecord);
  if (!record) {
    return Response.json({ error: 'Invalid analyst record payload' }, { status: 400 });
  }
  if (!isServerStorageEnabled()) {
    return Response.json({ record, persistedToDisk: false, disabled: true });
  }

  const existing = readWorkspaceCookie(request);
  if (!isValidWorkspaceId(existing) && (await workspaceLimitReached())) {
    return Response.json({ error: 'Server workspace limit reached; the note was not stored on the server.' }, { status: 503 });
  }
  const workspaceId = isValidWorkspaceId(existing) ? existing : crypto.randomUUID();
  if (workspaceId !== existing) await adoptLegacyStore(workspaceId);
  const saved = await upsertAnalystRecord(workspaceId, record);
  const response = Response.json({ ...saved, workspace: workspaceId === existing ? 'existing' : 'created' });
  if (workspaceId !== existing) {
    const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
    response.headers.append(
      'set-cookie',
      `${WORKSPACE_COOKIE}=${workspaceId}; Path=/; Max-Age=31536000; HttpOnly; SameSite=Lax${secure}`,
    );
  }
  return response;
}
