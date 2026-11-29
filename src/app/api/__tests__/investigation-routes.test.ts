import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readFileSync } from 'node:fs';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { briefRateLimiter } from '@/lib/ai/rateLimit';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '@/lib/investigation/builder';
import { buildRedactedEvidence } from '@/lib/investigation/brief';
import { mergeAnalystRecords } from '@/lib/storage/investigations';
import { POST as briefPost } from '../brief/route';
import { GET as invGet, PUT as invPut } from '../investigations/route';

vi.mock('next/server', () => ({
  connection: async () => undefined,
}));

const sampleLog = readFileSync(join(process.cwd(), 'public', 'samples', 'sample-investigation.log'), 'utf8');

describe('/api/brief and /api/investigations routes', () => {
  let tmpDir: string;

  beforeEach(() => {
    briefRateLimiter.reset();
    tmpDir = mkdtempSync(join(tmpdir(), 'logsentinel-store-'));
    vi.stubEnv('LOGSENTINEL_STORE_FILE', join(tmpDir, 'investigations.json'));
    vi.stubEnv('GEMINI_API_KEY', '');
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('POST /api/brief validates payload and returns Local evidence summary when no server key exists', async () => {
    const bad = await briefPost(new Request('http://localhost/api/brief', { method: 'POST', body: JSON.stringify({}) }));
    expect(bad.status).toBe(400);

    const analysis = analyzeLogs(sampleLog, { referenceYear: 2026 });
    const { incidents } = buildInvestigations(analysis, { datasetSource: 'Sample Investigation (Synthetic SSH)' });
    const evidence = buildRedactedEvidence(incidents[0]);

    const res = await briefPost(
      new Request('http://localhost/api/brief', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ evidence }),
      }),
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.mode).toBe('local');
    expect(body.label).toBe('Local evidence summary');
    expect(body.citationCheck.valid).toBe(true);
  });

  it('POST /api/brief enforces 10 req/min per-IP rate limit with 429 and Retry-After', async () => {
    const analysis = analyzeLogs(sampleLog, { referenceYear: 2026 });
    const { incidents } = buildInvestigations(analysis, { datasetSource: 'Sample Investigation (Synthetic SSH)' });
    const evidence = buildRedactedEvidence(incidents[0]);

    for (let i = 0; i < 10; i++) {
      const r = await briefPost(
        new Request('http://localhost/api/brief', {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.50' },
          body: JSON.stringify({ evidence }),
        }),
      );
      expect(r.status).toBe(200);
    }

    const blocked = await briefPost(
      new Request('http://localhost/api/brief', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.50' },
        body: JSON.stringify({ evidence }),
      }),
    );
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers.get('retry-after'))).toBeGreaterThan(0);

    const otherIp = await briefPost(
      new Request('http://localhost/api/brief', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.51' },
        body: JSON.stringify({ evidence }),
      }),
    );
    expect(otherIp.status).toBe(200);
  });

  it('PUT and GET /api/investigations persist analyst notes, status, and disposition across re-import', async () => {
    const firstImport = buildInvestigations(analyzeLogs(sampleLog, { referenceYear: 2026 }), {
      datasetSource: 'sample-investigation.log',
    });
    const topKey = firstImport.incidents[0].caseKey;

    const putRes = await invPut(
      new Request('http://localhost/api/investigations', {
        method: 'PUT',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          record: {
            caseKey: topKey,
            status: 'Investigating',
            disposition: 'Needs further review',
            note: 'Checked SSH logs; awaiting host owner confirmation.',
            updatedAt: '2026-11-28T19:10:00.000Z',
          },
        }),
      }),
    );
    expect(putRes.status).toBe(200);
    const putJson = await putRes.json();
    expect(putJson.persistedToDisk).toBe(true);

    // Simulate re-importing the exact same sample log and reading persisted records back
    const reImport = buildInvestigations(analyzeLogs(sampleLog, { referenceYear: 2026 }), {
      datasetSource: 'sample-investigation.log',
    });
    const getRes = await invGet();
    expect(getRes.status).toBe(200);
    const { records } = await getRes.json();

    const restored = records[reImport.incidents[0].caseKey];
    expect(restored).toBeDefined();
    expect(restored.status).toBe('Investigating');
    expect(restored.disposition).toBe('Needs further review');
    expect(restored.note).toBe('Checked SSH logs; awaiting host owner confirmation.');

    // Verify merge keeps newest record across local and server stores
    const merged = mergeAnalystRecords(
      {
        [topKey]: {
          caseKey: topKey,
          status: 'New',
          disposition: 'Unreviewed',
          note: 'Older note',
          updatedAt: '2026-11-28T18:00:00.000Z',
        },
      },
      records,
    );
    expect(merged[topKey].note).toBe('Checked SSH logs; awaiting host owner confirmation.');
  });
});
