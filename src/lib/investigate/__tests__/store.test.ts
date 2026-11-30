import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtemp, rm, readFile, writeFile, readdir } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { InvestigateStore, StoreError, sanitizeLabel, sanitizeNote } from '../store';

const SAMPLE = path.join(process.cwd(), 'data', 'samples', 'auth-demo.jsonl');
let root: string;
let dir: string;

beforeEach(async () => {
  root = await mkdtemp(path.join(os.tmpdir(), 'ls-inv-'));
  dir = path.join(root, 'data');
});
afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

const sample = () => readFile(SAMPLE, 'utf8');

describe('InvestigateStore import', () => {
  it('imports the demo sample into one High incident from 198.51.100.77', async () => {
    const s = new InvestigateStore(dir);
    const { report } = await s.importText(await sample(), 'auth-demo.jsonl');
    expect(report).toMatchObject({ total: 471, accepted: 468, rejected: 1, duplicates: 2 });
    expect(report.warnings.missingIp).toBe(1);
    const q = await s.getQueue();
    expect(q.incidents).toHaveLength(1);
    expect(q.incidents[0].entities.sources).toContain('198.51.100.77');
    expect(q.incidents[0].priority.label).toBe('High');
    expect(q.incidents[0].decision.status).toBe('New');
    expect(q.imports).toHaveLength(1);
  });

  it('re-importing the same file adds no events and keeps incident ids', async () => {
    const s = new InvestigateStore(dir);
    const text = await sample();
    await s.importText(text, 'a');
    const before = (await s.getQueue()).incidents.map((i) => i.id);
    const { report } = await s.importText(text, 'a');
    expect(report.accepted).toBe(0);
    expect(report.duplicates).toBe(470);
    const q = await s.getQueue();
    expect(q.incidents.map((i) => i.id)).toEqual(before);
    expect(q.eventCount).toBe(468);
  });

  it('keeps only the last 20 import records', async () => {
    const s = new InvestigateStore(dir);
    for (let i = 0; i < 22; i++) await s.importText(`{"id":"x${i}","ts":"2026-03-02T08:00:00Z","user":"a","src_ip":"192.0.2.1","outcome":"success"}`, `f${i}`);
    const q = await s.getQueue();
    expect(q.imports).toHaveLength(20);
    expect(q.imports[q.imports.length - 1].label).toBe('f21');
  });

  it('concurrent imports do not corrupt the file or lose events', async () => {
    const s = new InvestigateStore(dir);
    const line = (i: number) => `{"id":"c${i}","ts":"2026-03-02T08:00:${String(i).padStart(2, '0')}Z","user":"u${i}","src_ip":"192.0.2.1","outcome":"success"}`;
    await Promise.all(Array.from({ length: 25 }, (_, i) => s.importText(line(i), `f${i}`)));
    const raw = JSON.parse(await readFile(path.join(dir, 'investigate.json'), 'utf8'));
    expect(raw.events).toHaveLength(25);
    expect(await readdir(dir)).toEqual(['investigate.json']);
  });
});

describe('InvestigateStore decisions', () => {
  it('persists a decision across a new store instance (restart)', async () => {
    const s = new InvestigateStore(dir);
    await s.importText(await sample(), 'x');
    const id = (await s.getQueue()).incidents[0].id;
    await s.setDecision(id, { status: 'Investigating', note: 'asked the user' });
    const s2 = new InvestigateStore(dir);
    const top = (await s2.getQueue()).incidents[0];
    expect(top.decision).toMatchObject({ status: 'Investigating', note: 'asked the user' });
    expect(typeof top.decision.updatedAt).toBe('string');
  });

  it('rejects an invalid status, a long note and an unknown incident', async () => {
    const s = new InvestigateStore(dir);
    await s.importText(await sample(), 'x');
    const id = (await s.getQueue()).incidents[0].id;
    await expect(s.setDecision(id, { status: 'Done' as never, note: '' })).rejects.toMatchObject({ code: 'invalid' });
    await expect(s.setDecision(id, { status: 'New', note: 'a'.repeat(2001) })).rejects.toMatchObject({ code: 'invalid' });
    await expect(s.setDecision(id, { status: 'New', note: 5 as never })).rejects.toMatchObject({ code: 'invalid' });
    await expect(s.setDecision('nope', { status: 'New', note: '' })).rejects.toBeInstanceOf(StoreError);
    await expect(s.setDecision('nope', { status: 'New', note: '' })).rejects.toMatchObject({ code: 'not-found' });
  });

  it('strips control characters from notes but keeps newlines', () => {
    expect(sanitizeNote('a\u0000b\u001b[31m\nc\u007f\td')).toBe('ab[31m\ncd');
  });
});

describe('InvestigateStore detail', () => {
  it('returns the ordered timeline of the incident events', async () => {
    const s = new InvestigateStore(dir);
    await s.importText(await sample(), 'x');
    const inc = (await s.getQueue()).incidents[0];
    const d = await s.getIncident(inc.id);
    expect(d).not.toBeNull();
    expect(d!.timeline.map((e) => e.id).sort()).toEqual([...inc.eventIds].sort());
    const ts = d!.timeline.map((e) => e.tsMs);
    expect(ts).toEqual([...ts].sort((a, b) => a - b));
    expect(await s.getIncident('missing')).toBeNull();
  });
});

describe('InvestigateStore robustness', () => {
  it('starts empty on a corrupt file and keeps a .bak', async () => {
    const s = new InvestigateStore(dir);
    await s.importText(await sample(), 'x');
    await writeFile(path.join(dir, 'investigate.json'), '{not json', 'utf8');
    const q = await new InvestigateStore(dir).getQueue();
    expect(q.incidents).toEqual([]);
    expect(q.eventCount).toBe(0);
    const files = await readdir(dir);
    expect(files.some((f) => f.startsWith('investigate.json.bak'))).toBe(true);
    const bak = files.find((f) => f.startsWith('investigate.json.bak'))!;
    expect(await readFile(path.join(dir, bak), 'utf8')).toBe('{not json');
  });

  it('tolerates a missing file and a wrong-shaped file', async () => {
    expect((await new InvestigateStore(dir).getQueue()).incidents).toEqual([]);
    await new InvestigateStore(dir).importText('{"id":"a","ts":"2026-03-02T08:00:00Z","user":"a","outcome":"success"}', 'x');
    await writeFile(path.join(dir, 'investigate.json'), '{"version":9,"events":"nope"}', 'utf8');
    expect((await new InvestigateStore(dir).getQueue()).eventCount).toBe(0);
  });

  it('reset clears events, decisions and imports', async () => {
    const s = new InvestigateStore(dir);
    await s.importText(await sample(), 'x');
    await s.reset();
    const q = await new InvestigateStore(dir).getQueue();
    expect(q).toMatchObject({ incidents: [], imports: [], eventCount: 0 });
  });
});

describe('label sanitization', () => {
  it('uses the label for display only and never as a path', async () => {
    expect(sanitizeLabel('../../etc/passwd')).toBe('....etcpasswd');
    expect(sanitizeLabel('a\u0000b\\c/d'.padEnd(200, 'z')).length).toBe(80);
    expect(sanitizeLabel(undefined)).toBe('upload');
    expect(sanitizeLabel('///')).toBe('upload');
    const s = new InvestigateStore(dir);
    await s.importText('{"id":"a","ts":"2026-03-02T08:00:00Z","user":"a","outcome":"success"}', '../../escape.txt');
    expect(existsSync(path.join(root, 'escape.txt'))).toBe(false);
    expect(existsSync(path.resolve(dir, '..', '..', 'escape.txt'))).toBe(false);
    expect(await readdir(dir)).toEqual(['investigate.json']);
    expect((await s.getQueue()).imports[0].label).toBe('....escape.txt');
  });
});
