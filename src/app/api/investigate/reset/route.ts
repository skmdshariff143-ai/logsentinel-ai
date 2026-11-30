import { getStore } from '@/lib/investigate/store';
import { fail, json } from '../_lib';

export async function DELETE(): Promise<Response> {
  try {
    await getStore().reset();
    return json({ ok: true });
  } catch (e) {
    return fail(e);
  }
}
