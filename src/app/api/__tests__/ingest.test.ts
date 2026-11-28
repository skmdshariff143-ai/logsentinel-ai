import { describe, it, expect, beforeEach, vi } from 'vitest';
import { GET, POST, OPTIONS } from '../ingest/route';
import { resetMemoryIngestStore } from '@/lib/ingest/store';
import type { IngestFeedResponse, IngestPostResponse } from '@/lib/ingest/types';

vi.mock('next/server', () => ({ connection: async () => {} }));

const post = (body: unknown, headers: Record<string, string> = {}, raw = false) =>
  POST(new Request('http://localhost/api/ingest', { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: raw ? (body as string) : JSON.stringify(body) }));
const feed = (qs = '', headers: Record<string, string> = {}) => GET(new Request(`http://localhost/api/ingest${qs}`, { headers }));

const SQLI = '203.0.113.5 - - [10/Oct/2023:13:55:36 +0000] "GET /p?id=1%27%20UNION%20SELECT%20password%20FROM%20users-- HTTP/1.1" 200 5 "-" "Mozilla/5.0"';
const BENIGN = '198.51.100.2 - - [10/Oct/2023:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"';
const sshFail = (s: number) => `Oct 10 13:55:${String(s).padStart(2, '0')} web01 sshd[1234]: Failed password for root from 203.0.113.9 port 4${s} ssh2`;

beforeEach(() => {
  vi.stubEnv('INGEST_TOKEN', '');
  vi.stubEnv('NEXT_PUBLIC_SUPABASE_URL', '');
  vi.stubEnv('NEXT_PUBLIC_SUPABASE_ANON_KEY', '');
  resetMemoryIngestStore();
});

describe('POST /api/ingest detection', () => {
  it('flags a single SQLi line', async () => {
    const r = await post({ logLine: SQLI });
    expect(r.status).toBe(200);
    const j: IngestPostResponse = await r.json();
    expect(j.events).toHaveLength(1);
    expect(j.events[0].isThreat).toBe(true);
    expect(['Critical', 'High']).toContain(j.events[0].severity);
    expect(j.stored).toBe('memory');
  });
  it('detects Brute Force across a batch of 6 SSH failures', async () => {
    const j: IngestPostResponse = await (await post({ logLines: [0, 5, 10, 15, 20, 25].map(sshFail), source: 'live-feed' })).json();
    expect(j.events).toHaveLength(6);
    expect(j.events.some((e) => e.category === 'Brute Force')).toBe(true);
  });
  it('accepts logLine as an array', async () => {
    const j: IngestPostResponse = await (await post({ logLine: [SQLI, BENIGN] })).json();
    expect(j.events).toHaveLength(2);
  });
  it('scores a benign line Benign', async () => {
    const j: IngestPostResponse = await (await post({ logLine: BENIGN })).json();
    expect(j.events[0].severity).toBe('Benign');
    expect(j.events[0].isThreat).toBe(false);
  });
  it('single-line latency is under 20ms', async () => {
    await post({ logLine: BENIGN });
    const j: IngestPostResponse = await (await post({ logLine: SQLI })).json();
    console.log(`ingest latencyMs=${j.latencyMs}`);
    expect(j.latencyMs).toBeLessThan(20);
  });
});

describe('POST /api/ingest validation', () => {
  it.each([[{}], [{ logLine: 5 }], [{ logLine: '' }], [{ logLines: [] }], [{ logLines: [1] }], [{ logLine: BENIGN, source: 'x' }], [[]]])('400 on %j', async (b) => {
    const r = await post(b);
    expect(r.status).toBe(400);
    expect(await r.json()).toHaveProperty('error');
  });
  it('400 on invalid JSON', async () => {
    expect((await post('{bad', {}, true)).status).toBe(400);
  });
  it('413 on more than 500 lines', async () => {
    expect((await post({ logLines: Array(501).fill(BENIGN) })).status).toBe(413);
  });
  it('413 on a line over 8000 chars', async () => {
    expect((await post({ logLine: 'a'.repeat(8001) })).status).toBe(413);
  });
});

describe('INGEST_TOKEN', () => {
  it('rejects missing or wrong token and accepts the right one', async () => {
    vi.stubEnv('INGEST_TOKEN', 's3cret');
    expect((await post({ logLine: BENIGN })).status).toBe(401);
    expect((await post({ logLine: BENIGN }, { 'x-ingest-token': 'wrong' })).status).toBe(401);
    expect((await post({ logLine: BENIGN }, { 'x-ingest-token': 's3cret' })).status).toBe(200);
  });
});

describe('INGEST_TOKEN on GET', () => {
  it('requires x-ingest-token when set', async () => {
    vi.stubEnv('INGEST_TOKEN', 's3cret');
    expect((await feed()).status).toBe(401);
    expect((await feed('', { 'x-ingest-token': 'wrong' })).status).toBe(401);
    expect((await feed('', { 'x-ingest-token': 's3cret' })).status).toBe(200);
  });
});

describe('GET /api/ingest?since=latest', () => {
  it('returns no events and the newest cursor', async () => {
    const empty: IngestFeedResponse = await (await feed('?since=latest')).json();
    expect(empty).toMatchObject({ events: [], cursor: 0, store: 'memory' });
    await post({ logLines: [SQLI, BENIGN, SQLI] });
    const j: IngestFeedResponse = await (await feed('?since=latest')).json();
    expect(j.events).toHaveLength(0);
    expect(j.cursor).toBe(3);
    expect(((await (await feed(`?since=${j.cursor}`)).json()) as IngestFeedResponse).events).toHaveLength(0);
  });
});

describe('GET /api/ingest', () => {
  it('returns only events newer than the cursor', async () => {
    await post({ logLine: SQLI });
    const first: IngestFeedResponse = await (await feed()).json();
    expect(first.store).toBe('memory');
    expect(first.events).toHaveLength(1);
    expect(first.events[0].source).toBe('webhook');
    await post({ logLine: BENIGN, source: 'live-feed' });
    const next: IngestFeedResponse = await (await feed(`?since=${first.cursor}`)).json();
    expect(next.events).toHaveLength(1);
    expect(next.events[0].source).toBe('live-feed');
    expect(next.cursor).toBeGreaterThan(first.cursor);
    expect((await (await feed(`?since=${next.cursor}`)).json() as IngestFeedResponse).events).toHaveLength(0);
  });
  it('honours limit and rejects bad params', async () => {
    await post({ logLines: [SQLI, BENIGN, SQLI] });
    expect(((await (await feed('?limit=2')).json()) as IngestFeedResponse).events).toHaveLength(2);
    expect((await feed('?since=abc')).status).toBe(400);
    expect((await feed('?limit=0')).status).toBe(400);
    expect((await feed('?limit=1000')).status).toBe(400);
  });
  it('truncates stored raw lines to 2000 chars', async () => {
    await post({ logLine: `${BENIGN} ${'a'.repeat(3000)}` });
    const j: IngestFeedResponse = await (await feed()).json();
    expect(j.events[0].event.log.raw.length).toBeLessThanOrEqual(2000);
  });
});

describe('OPTIONS /api/ingest', () => {
  it('answers CORS preflight; POST carries CORS headers', async () => {
    const o = OPTIONS();
    expect(o.status).toBe(204);
    expect(o.headers.get('access-control-allow-origin')).toBe('*');
    expect((await post({ logLine: BENIGN })).headers.get('access-control-allow-origin')).toBe('*');
  });
});

describe('POST /api/ingest JSON lines', () => {
  const ssrf = JSON.stringify({ time: '2024-03-05T08:00:00.000Z', level: 'info', msg: 'request completed', ip: '203.0.113.9', method: 'GET', path: '/api/fetch?url=http://169.254.169.254/latest/meta-data/', status: 200 });
  const ok = JSON.stringify({ time: '2024-03-05T08:00:01.000Z', level: 'info', msg: 'request completed', ip: '198.51.100.2', method: 'GET', path: '/api/items', status: 200 });
  it('flags a single JSON line', async () => {
    const j: IngestPostResponse = await (await post({ logLine: ssrf })).json();
    expect(j.events).toHaveLength(1);
    expect(j.events[0].category).toBe('SSRF');
    expect(j.events[0].isThreat).toBe(true);
  });
  it('handles a batch of JSON lines mixed with Apache', async () => {
    const j: IngestPostResponse = await (await post({ logLines: [ok, ssrf, BENIGN] })).json();
    expect(j.events.map((e) => e.isThreat)).toEqual([false, true, false]);
  });
});
