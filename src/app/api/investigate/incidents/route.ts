import { connection } from 'next/server';
import { getStore } from '@/lib/investigate/store';
import { fail, json } from '../_lib';

export async function GET(): Promise<Response> {
  await connection(); // reads the local store per request
  try {
    return json(await getStore().getQueue());
  } catch (e) {
    return fail(e);
  }
}
