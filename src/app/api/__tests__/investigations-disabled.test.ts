import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { GET, PUT } from '../investigations/route';

vi.mock('next/server', () => ({ connection: async () => undefined }));

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe('PUT /api/investigations with INVESTIGATION_STORAGE=browser', () => {
  it('receives the note but writes nothing to disk or memory, sets no cookie and logs nothing', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'ls-off-'));
    vi.stubEnv('LOGSENTINEL_STORE_FILE', join(dir, 'store.json'));
    vi.stubEnv('INVESTIGATION_STORAGE', 'browser');
    const logs = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) => vi.spyOn(console, m).mockImplementation(() => undefined));
    const cookie = 'ls_workspace=11111111-2222-3333-4444-555555555555';
    const url = 'http://localhost/api/investigations';
    const record = { caseKey: 'case-off', status: 'New', disposition: 'Unreviewed', note: 'synthetic note', updatedAt: '2026-11-28T10:00:00.000Z' };

    for (const headers of [{}, { cookie }] as Record<string, string>[]) {
      const res = await PUT(new Request(url, { method: 'PUT', headers, body: JSON.stringify({ record }) }));
      expect(await res.json()).toMatchObject({ persistedToDisk: false, disabled: true, record: { note: 'synthetic note' } });
      expect(res.headers.get('set-cookie')).toBeNull();
    }
    expect(await (await GET(new Request(url, { headers: { cookie } }))).json()).toEqual({ records: {}, enabled: false });
    expect(await readdir(dir)).toEqual([]);
    // Turning storage back on would expose any disk or memory copy
    vi.stubEnv('INVESTIGATION_STORAGE', '');
    expect(await (await GET(new Request(url, { headers: { cookie } }))).json()).toEqual({ records: {} });
    for (const spy of logs) expect(spy).not.toHaveBeenCalled();
    await rm(dir, { recursive: true, force: true });
  });
});
