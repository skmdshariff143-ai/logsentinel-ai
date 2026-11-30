import { connection } from 'next/server';
import { getStore } from '@/lib/investigate/store';
import { fail, json } from '../../_lib';

export async function GET(_request: Request, { params }: { params: Promise<{ id: string }> }): Promise<Response> {
  await connection();
  try {
    const { id } = await params;
    const detail = await getStore().getIncident(id);
    return detail ? json(detail) : json({ error: 'Incident not found' }, 404);
  } catch (e) {
    return fail(e);
  }
}
