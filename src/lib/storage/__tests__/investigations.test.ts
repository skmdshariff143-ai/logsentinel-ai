import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  clearLocalAnalystRecords,
  LS_RECORDS_KEY,
  mergeAnalystRecords,
  normalizeAnalystRecord,
  parseLocalAnalystRecords,
  readLocalAnalystRecords,
  removeLocalAnalystRecord,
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
