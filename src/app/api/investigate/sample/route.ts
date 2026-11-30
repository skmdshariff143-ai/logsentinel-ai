import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { getStore } from '@/lib/investigate/store';
import { fail, json } from '../_lib';

export async function POST(): Promise<Response> {
  try {
    const text = await readFile(path.join(process.cwd(), 'data', 'samples', 'auth-demo.jsonl'), 'utf8');
    return json(await getStore().importText(text, 'auth-demo.jsonl (sample)'));
  } catch (e) {
    return fail(e);
  }
}
