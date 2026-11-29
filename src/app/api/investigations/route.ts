import { connection } from 'next/server';
import {
  readAllAnalystRecords,
  sanitizeAnalystRecord,
  upsertAnalystRecord,
} from '@/lib/storage/investigations-server';

export async function GET(): Promise<Response> {
  await connection();
  const records = await readAllAnalystRecords();
  return Response.json({ records });
}

export async function PUT(request: Request): Promise<Response> {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: 'Request body must be valid JSON' }, { status: 400 });
  }
  const rawRecord = body && typeof body === 'object' && 'record' in body ? (body as { record: unknown }).record : body;
  const record = sanitizeAnalystRecord(rawRecord);
  if (!record) {
    return Response.json({ error: 'Invalid analyst record payload' }, { status: 400 });
  }
  const saved = await upsertAnalystRecord({ ...record, updatedAt: new Date().toISOString() });
  return Response.json(saved);
}
