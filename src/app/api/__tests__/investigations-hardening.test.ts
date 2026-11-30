import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { investigationWriteLimiter } from '@/lib/ai/rateLimit';
import type { AnalystRecord } from '@/lib/investigation/types';
import { GET as invGet, PUT as invPut } from '../investigations/route';

vi.mock('next/server', () => ({
  connection: async () => undefined,
}));

const record = (caseKey: string, note = 'n'): AnalystRecord => ({
  caseKey,
  status: 'Investigating',
  disposition: 'Unreviewed',
  note,
  updatedAt: new Date().toISOString(),
});

function put(rec: AnalystRecord, headers: Record<string, string> = {}): Promise<Response> {
  return invPut(
    new Request('http://localhost/api/investigations', {
      method: 'PUT',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({ record: rec }),
    }),
  );
}

function cookieOf(res: Response): string {
  return /ls_workspace=[^;]+/.exec(res.headers.get('set-cookie') ?? '')![0];
}

describe('/api/investigations abuse limits', () => {
  let tmpDir: string;

  beforeEach(() => {
    investigationWriteLimiter.reset();
    tmpDir = mkdtempSync(join(tmpdir(), 'logsentinel-hard-'));
    vi.stubEnv('LOGSENTINEL_STORE_FILE', join(tmpDir, 'investigations.json'));
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('rate limits PUT per IP with 429 and Retry-After, leaving other IPs alone', async () => {
    const cookie = cookieOf(await put(record('case-0'), { 'x-forwarded-for': '203.0.113.9' }));
    for (let i = 1; i < 60; i++) {
      expect((await put(record('case-0'), { 'x-forwarded-for': '203.0.113.9', cookie })).status).toBe(200);
    }
    const blocked = await put(record('case-0'), { 'x-forwarded-for': '203.0.113.9', cookie });
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers.get('retry-after'))).toBeGreaterThan(0);
    expect((await put(record('case-0'), { 'x-forwarded-for': '203.0.113.10', cookie })).status).toBe(200);
  });

  it('refuses to create workspaces beyond MAX_WORKSPACES with 503 but keeps serving existing ones', async () => {
    vi.stubEnv('MAX_WORKSPACES', '2');
    const a = await put(record('case-1'));
    const b = await put(record('case-1'));
    expect([a.status, b.status]).toEqual([200, 200]);
    const refused = await put(record('case-1'));
    expect(refused.status).toBe(503);
    expect((await refused.json()).error).toMatch(/workspace limit/i);
    expect(refused.headers.get('set-cookie')).toBeNull();
    const again = await put(record('case-2'), { cookie: cookieOf(a) });
    expect(again.status).toBe(200);
  });

  it('reports whether the workspace was created or already existed', async () => {
    const first = await put(record('case-1'));
    expect((await first.json()).workspace).toBe('created');
    const second = await put(record('case-1'), { cookie: cookieOf(first) });
    expect((await second.json()).workspace).toBe('existing');
  });

  it('two simultaneous first saves from one browser land in one workspace', async () => {
    const jar = new Map<string, string>();
    vi.stubGlobal('window', { localStorage: { getItem: () => null, setItem: () => undefined, removeItem: () => undefined } });
    vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
      const headers: Record<string, string> = { 'content-type': 'application/json' };
      if (jar.size) headers.cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
      const req = new Request(`http://localhost${url}`, { ...init, headers: { ...headers, ...(init?.headers as Record<string, string>) } });
      const res = init?.method === 'PUT' ? await invPut(req) : await invGet(req);
      const set = res.headers.get('set-cookie');
      const m = set && /^([^=]+)=([^;]+)/.exec(set);
      if (m) jar.set(m[1], m[2]);
      return res;
    });
    vi.resetModules();
    const { saveAnalystRecord } = await import('@/lib/storage/investigations');

    const [one, two] = await Promise.all([saveAnalystRecord(record('case-a', 'first')), saveAnalystRecord(record('case-b', 'second'))]);
    expect([one.state, two.state]).toEqual(['saved', 'saved']);

    const finalCookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
    const read = await invGet(new Request('http://localhost/api/investigations', { headers: { cookie: finalCookie } }));
    const { records } = (await read.json()) as { records: Record<string, AnalystRecord> };
    expect(Object.keys(records).sort()).toEqual(['case-a', 'case-b']);
  });
});
