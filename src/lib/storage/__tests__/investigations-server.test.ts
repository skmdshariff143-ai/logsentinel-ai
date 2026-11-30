import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  activeWriteLockCount,
  readAllAnalystRecords,
  sanitizeAnalystRecord,
  upsertAnalystRecord,
} from '../investigations-server';
import type { AnalystRecord } from '@/lib/investigation/types';

const WS_A = '11111111-1111-4111-8111-111111111111';
const WS_B = '22222222-2222-4222-8222-222222222222';

function rec(caseKey: string, note: string, updatedAt: string): AnalystRecord {
  return { caseKey, status: 'Investigating', disposition: 'Unreviewed', note, updatedAt };
}

describe('server analyst record store', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = mkdtempSync(join(tmpdir(), 'logsentinel-srv-'));
    vi.stubEnv('LOGSENTINEL_STORE_FILE', join(tmpDir, 'investigations.json'));
  });

  afterEach(() => {
    vi.unstubAllEnvs();
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('keeps every record when saves for different cases run in parallel', async () => {
    const keys = Array.from({ length: 25 }, (_, i) => `case-${i}`);
    await Promise.all(keys.map((k) => upsertAnalystRecord(WS_A, rec(k, `note ${k}`, '2026-11-28T10:00:00.000Z'))));
    const all = await readAllAnalystRecords(WS_A);
    expect(Object.keys(all).sort()).toEqual([...keys].sort());
  });

  it('ignores a stale write and returns the newer stored record', async () => {
    await upsertAnalystRecord(WS_A, rec('case-1', 'newer', '2026-11-28T10:00:02.000Z'));
    const res = await upsertAnalystRecord(WS_A, rec('case-1', 'older', '2026-11-28T10:00:01.000Z'));
    expect(res.stale).toBe(true);
    expect(res.record.note).toBe('newer');
    expect((await readAllAnalystRecords(WS_A))['case-1'].note).toBe('newer');
  });

  it('preserves the client updatedAt and clamps far-future timestamps', async () => {
    const ok = await upsertAnalystRecord(WS_A, rec('case-1', 'x', '2026-11-28T10:00:00.000Z'));
    expect(ok.record.updatedAt).toBe('2026-11-28T10:00:00.000Z');
    const future = await upsertAnalystRecord(WS_A, rec('case-2', 'y', '2999-01-01T00:00:00.000Z'));
    expect(Date.parse(future.record.updatedAt)).toBeLessThan(Date.now() + 10 * 60_000);
  });

  it('does not keep an in-memory copy when the disk write succeeds', async () => {
    await upsertAnalystRecord(WS_A, rec('case-1', 'on disk', '2026-11-28T10:00:00.000Z'));
    rmSync(tmpDir, { recursive: true, force: true });
    expect(await readAllAnalystRecords(WS_A)).toEqual({});
  });

  it('falls back to memory when the disk write fails', async () => {
    writeFileSync(join(tmpDir, 'blocked'), 'x');
    vi.stubEnv('LOGSENTINEL_STORE_FILE', join(tmpDir, 'blocked', 'investigations.json'));
    const res = await upsertAnalystRecord(WS_A, rec('case-1', 'kept', '2026-11-28T10:00:00.000Z'));
    expect(res.persistedToDisk).toBe(false);
    expect((await readAllAnalystRecords(WS_A))['case-1'].note).toBe('kept');
  });

  it('releases the per-file write lock once the queue drains', async () => {
    await Promise.all([1, 2, 3].map((i) => upsertAnalystRecord(WS_A, rec(`case-${i}`, 'x', '2026-11-28T10:00:00.000Z'))));
    await new Promise((r) => setTimeout(r, 0));
    expect(activeWriteLockCount()).toBe(0);
  });

  it('isolates workspaces from each other', async () => {
    await upsertAnalystRecord(WS_A, rec('case-1', 'secret of A', '2026-11-28T10:00:00.000Z'));
    expect(await readAllAnalystRecords(WS_B)).toEqual({});
    await upsertAnalystRecord(WS_B, rec('case-1', 'note of B', '2026-11-28T10:00:00.000Z'));
    expect((await readAllAnalystRecords(WS_A))['case-1'].note).toBe('secret of A');
  });

  it('rejects malformed or overlong case keys and oversized notes', () => {
    expect(sanitizeAnalystRecord({ caseKey: 'bad key/../x', note: '' })).toBeNull();
    expect(sanitizeAnalystRecord({ caseKey: 'a'.repeat(129), note: '' })).toBeNull();
    expect(sanitizeAnalystRecord({ caseKey: 'case-ok', note: 'n'.repeat(4001) })).toBeNull();
    expect(sanitizeAnalystRecord({ caseKey: 'case-ok', note: 'n'.repeat(4000) })?.note).toHaveLength(4000);
  });
});
