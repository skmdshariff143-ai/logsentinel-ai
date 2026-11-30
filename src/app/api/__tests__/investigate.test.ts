import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtemp, rm, readFile, readdir } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { POST as importPost } from '../investigate/import/route';
import { POST as samplePost } from '../investigate/sample/route';
import { GET as queueGet } from '../investigate/incidents/route';
import { GET as detailGet } from '../investigate/incidents/[id]/route';
import { PUT as decisionPut } from '../investigate/incidents/[id]/decision/route';
import { DELETE as resetDelete } from '../investigate/reset/route';
import { InvestigateStore } from '@/lib/investigate/store';

vi.mock('next/server', () => ({ connection: async () => {} }));

let root: string;
beforeEach(async () => {
  root = await mkdtemp(path.join(os.tmpdir(), 'ls-api-'));
  vi.stubEnv('LOGSENTINEL_DATA_DIR', path.join(root, 'd'));
});
afterEach(async () => {
  vi.unstubAllEnvs();
  await rm(root, { recursive: true, force: true });
});

const req = (url: string, method: string, body?: unknown, raw = false) =>
  new Request(`http://localhost${url}`, { method, headers: { 'content-type': 'application/json' }, body: body === undefined ? undefined : raw ? (body as string) : JSON.stringify(body) });
const imp = (body: unknown, raw = false) => importPost(req('/api/investigate/import', 'POST', body, raw));
const ctx = (id: string) => ({ params: Promise.resolve({ id }) });
const queue = async () => (await queueGet()).json();
const GOOD = '{"id":"a1","ts":"2026-03-02T08:00:00Z","user":"alice","src_ip":"192.0.2.1","outcome":"success"}';

describe('POST /api/investigate/import', () => {
  it('imports valid lines and reports counts', async () => {
    const r = await imp({ text: `${GOOD}\nnot json`, label: 'x.jsonl' });
    expect(r.status).toBe(200);
    const j = await r.json();
    expect(j.report).toMatchObject({ total: 2, accepted: 1, rejected: 1 });
    expect(j.report.rejections[0]).toMatchObject({ lineNo: 2 });
  });
  it('400 on invalid JSON body, missing text and empty text', async () => {
    expect((await imp('{bad', true)).status).toBe(400);
    expect((await imp({})).status).toBe(400);
    expect((await imp({ text: 5 })).status).toBe(400);
    expect((await imp({ text: '  \n ' })).status).toBe(400);
  });
  it('413 when text exceeds 2,000,000 characters', async () => {
    const r = await imp({ text: 'a'.repeat(2_000_001) });
    expect(r.status).toBe(413);
    expect(await r.json()).toHaveProperty('error');
  });
  it('413 when the engine rejects too many events', async () => {
    const r = await imp({ text: Array(50_001).fill('{}').join('\n') });
    expect(r.status).toBe(413);
  });
  it('413 when the request body is far over the limit, without parsing it', async () => {
    const r = await importPost(req('/api/investigate/import', 'POST', JSON.stringify({ text: 'a'.repeat(2_100_000) }), true));
    expect(r.status).toBe(413);
  });
  it('error bodies never leak stack traces or paths', async () => {
    const s = JSON.stringify(await (await imp('{bad', true)).json());
    expect(s).not.toMatch(/\bat \w|node_modules|[A-Z]:\\/);
  });
});

describe('POST /api/investigate/sample', () => {
  it('imports the demo and is idempotent', async () => {
    const first = await (await samplePost()).json();
    expect(first.report).toMatchObject({ total: 471, accepted: 468, rejected: 1, duplicates: 2 });
    expect(first.report.warnings.missingIp).toBe(1);
    const second = await (await samplePost()).json();
    expect(second.report.accepted).toBe(0);
    expect((await queue()).incidents).toHaveLength(1);
  });
});

describe('GET /api/investigate/incidents', () => {
  it('is empty before any import', async () => {
    const q = await queue();
    expect(q).toMatchObject({ incidents: [], imports: [], eventCount: 0 });
    expect(q.config).toHaveProperty('userFailureThreshold');
  });
});

describe('incident detail and decision', () => {
  it('404 for an unknown incident on GET and PUT', async () => {
    await samplePost();
    expect((await detailGet(req('/x', 'GET'), ctx('nope'))).status).toBe(404);
    expect((await decisionPut(req('/x', 'PUT', { status: 'Closed', note: '' }), ctx('nope'))).status).toBe(404);
  });
  it('PUT validates body, status and note', async () => {
    await samplePost();
    const id = (await queue()).incidents[0].id;
    expect((await decisionPut(req('/x', 'PUT', '{bad', true), ctx(id))).status).toBe(400);
    expect((await decisionPut(req('/x', 'PUT', { status: 'Nope', note: '' }), ctx(id))).status).toBe(400);
    expect((await decisionPut(req('/x', 'PUT', { status: 'New', note: 'a'.repeat(2001) }), ctx(id))).status).toBe(400);
    expect((await decisionPut(req('/x', 'PUT', { status: 'New', note: 7 }), ctx(id))).status).toBe(400);
  });
});

describe('DELETE /api/investigate/reset', () => {
  it('clears everything', async () => {
    await samplePost();
    expect((await resetDelete()).status).toBe(200);
    expect(await queue()).toMatchObject({ incidents: [], imports: [], eventCount: 0 });
  });
});

describe('main analyst workflow', () => {
  it('load sample -> top incident -> timeline -> decision -> survives restart', async () => {
    await samplePost();
    const q = await queue();
    const top = q.incidents[0];
    expect(top.entities.sources).toContain('198.51.100.77');
    expect(top.priority.label).toBe('High');

    const d = await (await detailGet(req('/x', 'GET'), ctx(top.id))).json();
    const ids: string[] = d.timeline.map((e: { id: string }) => e.id);
    const times: number[] = d.timeline.map((e: { tsMs: number }) => e.tsMs);
    expect(times).toEqual([...times].sort((a, b) => a - b));
    for (const hit of top.hits) for (const id of hit.eventIds) expect(ids).toContain(id);
    expect(top.successLinks.length).toBeGreaterThan(0);
    for (const l of top.successLinks) expect(ids).toContain(l.eventId);

    const put = await decisionPut(req('/x', 'PUT', { status: 'Investigating', note: 'called the user' }), ctx(top.id));
    expect(put.status).toBe(200);

    const restarted = await new InvestigateStore(path.join(root, 'd')).getQueue();
    expect(restarted.incidents[0].decision).toMatchObject({ status: 'Investigating', note: 'called the user' });
    const onDisk = JSON.parse(await readFile(path.join(root, 'd', 'investigate.json'), 'utf8'));
    expect(onDisk.decisions[top.id].note).toBe('called the user');
    expect(await readdir(path.join(root, 'd'))).toEqual(['investigate.json']);
  });
});
