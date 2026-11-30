import { getStore, type DecisionStatus } from '@/lib/investigate/store';
import { fail, json, readBody } from '../../../_lib';

export async function PUT(request: Request, { params }: { params: Promise<{ id: string }> }): Promise<Response> {
  try {
    const body = await readBody(request, 10_000);
    if (body instanceof Response) return body;
    const { id } = await params;
    const decision = await getStore().setDecision(id, { status: body.status as DecisionStatus, note: body.note as string });
    return json({ decision });
  } catch (e) {
    return fail(e);
  }
}
