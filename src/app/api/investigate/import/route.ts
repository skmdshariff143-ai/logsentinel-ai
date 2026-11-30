import { MAX_TEXT_CHARS } from '@/lib/investigate';
import { getStore } from '@/lib/investigate/store';
import { fail, json, readBody } from '../_lib';

export async function POST(request: Request): Promise<Response> {
  try {
    const body = await readBody(request);
    if (body instanceof Response) return body;
    const { text, label } = body;
    if (typeof text !== 'string' || !text.trim()) return json({ error: '"text" must be a non-empty string of JSON lines' }, 400);
    if (text.length > MAX_TEXT_CHARS) return json({ error: `Input is larger than ${MAX_TEXT_CHARS.toLocaleString('en-US')} characters` }, 413);
    return json(await getStore().importText(text, typeof label === 'string' ? label : undefined));
  } catch (e) {
    return fail(e);
  }
}
