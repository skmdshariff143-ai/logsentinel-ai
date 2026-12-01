import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  clearLocalAnalystRecords,
  LS_RECORDS_KEY,
  mergeAnalystRecords,
  normalizeAnalystRecord,
  parseLocalAnalystRecords,
  readLocalAnalystRecords,
  removeLocalAnalystRecord,
  saveAnalystRecord,
  upsertLocalAnalystRecord,
} from '../investigations';
import type { AnalystRecord } from '@/lib/investigation/types';

function createMockLocalStorage() {
  const store = new Map<string, string>();
  return {
    getItem: (k: string) => (store.has(k) ? store.get(k)! : null),
    setItem: (k: string, v: string) => {
      store.set(k, String(v));
    },
    removeItem: (k: string) => {
      store.delete(k);
    },
    clear: () => store.clear(),
  };
}

describe('localStorage investigation state persistence', () => {
  const originalWindow = globalThis.window;

  beforeEach(() => {
    const mockStorage = createMockLocalStorage();
    Object.defineProperty(globalThis, 'window', {
      value: { localStorage: mockStorage },
      configurable: true,
      writable: true,
    });
  });

  afterEach(() => {
    Object.defineProperty(globalThis, 'window', {
      value: originalWindow,
      configurable: true,
      writable: true,
    });
  });

  it('persists investigation status, disposition, and notes across simulated sessions', () => {
    const rec: AnalystRecord = {
      caseKey: 'case-incident-ssh-198.51.100.44-deadbeef',
      status: 'Investigating',
      disposition: 'Needs further review',
      note: 'Confirmed 14 failed root logins followed by accepted login EVT-0022.',
      updatedAt: '2026-11-28T19:00:00.000Z',
    };

    upsertLocalAnalystRecord(rec);

    // Simulate a fresh page load reading directly from localStorage
    const raw = window.localStorage.getItem(LS_RECORDS_KEY);
    expect(raw).toBeTruthy();
    const restored = readLocalAnalystRecords();
    expect(restored[rec.caseKey]).toEqual(rec);
  });

  it('updates status, disposition, and note cleanly and supports deletion and clearing', () => {
    const key = 'case-incident-ssh-203.0.113.88-12345678';
    upsertLocalAnalystRecord({
      caseKey: key,
      status: 'New',
      disposition: 'Unreviewed',
      note: 'Initial triage',
      updatedAt: '2026-11-28T19:00:00.000Z',
    });

    upsertLocalAnalystRecord({
      caseKey: key,
      status: 'Closed',
      disposition: 'Confirmed malicious',
      note: 'Blocked source IP on perimeter firewall.',
      updatedAt: '2026-11-28T19:05:00.000Z',
    });

    const loaded = readLocalAnalystRecords();
    expect(loaded[key].status).toBe('Closed');
    expect(loaded[key].disposition).toBe('Confirmed malicious');
    expect(loaded[key].note).toBe('Blocked source IP on perimeter firewall.');

    removeLocalAnalystRecord(key);
    expect(readLocalAnalystRecords()[key]).toBeUndefined();

    upsertLocalAnalystRecord({
      caseKey: 'case-benign-ssh-10.10.4.25-abcdef01',
      status: 'Closed',
      disposition: 'Expected activity',
      note: 'Office NAT gateway.',
      updatedAt: '2026-11-28T19:06:00.000Z',
    });
    clearLocalAnalystRecords();
    expect(readLocalAnalystRecords()).toEqual({});
  });

  it('sanitizes malformed JSON, preserves custom qualitative dispositions, and defaults blank dispositions', () => {
    expect(parseLocalAnalystRecords('{broken-json')).toEqual({});
    expect(parseLocalAnalystRecords('[]')).toEqual({});

    const custom = normalizeAnalystRecord(
      {
        caseKey: 'case-1',
        status: 'InvalidStatus',
        disposition: '  Authorized office NAT traffic  ',
        note: 'Valid analyst note',
        updatedAt: 'not-a-date',
      },
      'case-1',
    );
    expect(custom).not.toBeNull();
    expect(custom!.status).toBe('New');
    expect(custom!.disposition).toBe('Authorized office NAT traffic');
    expect(custom!.note).toBe('Valid analyst note');

    const blank = normalizeAnalystRecord(
      {
        caseKey: 'case-2',
        status: 'Investigating',
        disposition: '   ',
        note: '',
      },
      'case-2',
    );
    expect(blank!.disposition).toBe('Unreviewed');
  });

  it('merges local and remote records by keeping the newest timestamp', () => {
    const key = 'case-incident-ssh-198.51.100.44-deadbeef';
    const merged = mergeAnalystRecords(
      {
        [key]: {
          caseKey: key,
          status: 'Closed',
          disposition: 'Confirmed malicious',
          note: 'Newer local note',
          updatedAt: '2026-11-28T20:00:00.000Z',
        },
      },
      {
        [key]: {
          caseKey: key,
          status: 'Investigating',
          disposition: 'Needs further review',
          note: 'Older remote note',
          updatedAt: '2026-11-28T19:00:00.000Z',
        },
      },
    );
    expect(merged[key].status).toBe('Closed');
    expect(merged[key].note).toBe('Newer local note');
  });
});

describe('saveAnalystRecord save states and ordering', () => {
  const originalWindow = globalThis.window;
  const base: AnalystRecord = {
    caseKey: 'case-1',
    status: 'New',
    disposition: 'Unreviewed',
    note: '',
    updatedAt: '',
  };

  beforeEach(() => {
    Object.defineProperty(globalThis, 'window', {
      value: { localStorage: createMockLocalStorage() },
      configurable: true,
      writable: true,
    });
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    Object.defineProperty(globalThis, 'window', { value: originalWindow, configurable: true, writable: true });
  });

  const json = (body: unknown, status = 200) =>
    Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }));

  it('reports saved when the server persisted the record', async () => {
    vi.stubGlobal('fetch', (_u: string, init: RequestInit) =>
      json({ record: JSON.parse(String(init.body)).record, persistedToDisk: true }),
    );
    expect((await saveAnalystRecord({ ...base, note: 'a' })).state).toBe('saved');
  });

  it('separates a server that did not persist from one that is unreachable', async () => {
    vi.stubGlobal('fetch', (_u: string, init: RequestInit) =>
      json({ record: JSON.parse(String(init.body)).record, persistedToDisk: false }),
    );
    expect((await saveAnalystRecord({ ...base, note: 'a' })).state).toBe('server-memory');
    vi.stubGlobal('fetch', () => Promise.reject(new Error('offline')));
    expect((await saveAnalystRecord({ ...base, note: 'b' })).state).toBe('unconfirmed');
  });

  it('reports refused when the server rejects the record, failed when nothing could be stored', async () => {
    vi.stubGlobal('fetch', () => json({ error: 'too big' }, 413));
    expect((await saveAnalystRecord({ ...base, note: 'a' })).state).toBe('refused-413');
    Object.defineProperty(globalThis, 'window', {
      value: { localStorage: { ...createMockLocalStorage(), setItem: () => { throw new Error('quota'); } } },
      configurable: true,
      writable: true,
    });
    vi.stubGlobal('fetch', () => Promise.reject(new Error('offline')));
    expect((await saveAnalystRecord({ ...base, note: 'b' })).state).toBe('failed');
  });

  it('reports conflict, not saved, when the server holds a newer record, and keeps the local edit', async () => {
    const newer = { ...base, note: 'server copy', updatedAt: '2999-01-01T00:00:00.000Z' };
    vi.stubGlobal('fetch', () => json({ record: newer, persistedToDisk: true, stale: true }));
    const out = await saveAnalystRecord({ ...base, note: 'my edit' });
    expect(out.state).toBe('conflict');
    expect(out.conflictAt).toBe(newer.updatedAt);
    expect(out.record.note).toBe('my edit');
    expect(readLocalAnalystRecords()['case-1'].note).toBe('my edit');
  });

  it('reports refused when the server refuses a new workspace (503)', async () => {
    vi.stubGlobal('fetch', () => json({ error: 'Server workspace limit reached' }, 503));
    expect((await saveAnalystRecord({ ...base, note: 'a' })).state).toBe('refused-503');
  });

  it('a late response for an older save never overwrites a newer local note', async () => {
    let releaseOld!: () => void;
    const gate = new Promise<void>((r) => { releaseOld = r; });
    vi.stubGlobal('fetch', async (_u: string, init: RequestInit) => {
      const rec = JSON.parse(String(init.body)).record as AnalystRecord;
      if (rec.note === 'old') await gate;
      return new Response(JSON.stringify({ record: rec, persistedToDisk: true, workspace: 'existing' }), { status: 200 });
    });
    await saveAnalystRecord({ ...base, note: 'warm-up' });
    const oldSave = saveAnalystRecord({ ...base, note: 'old' });
    await new Promise((r) => setTimeout(r, 5));
    await saveAnalystRecord({ ...base, note: 'new' });
    releaseOld();
    await oldSave;
    expect(readLocalAnalystRecords()['case-1'].note).toBe('new');
  });
});
