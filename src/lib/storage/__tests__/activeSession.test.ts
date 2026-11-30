import { beforeEach, describe, expect, it, vi } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '@/lib/investigation/builder';
import { LS_ACTIVE_SESSION_KEY, loadActiveSession, loadActiveSessionNotice, saveActiveSession, SESSION_NOT_RESTORED } from '../investigations';

const store = new Map<string, string>();
let quota = Infinity;
beforeEach(() => {
  store.clear();
  quota = Infinity;
  vi.stubGlobal('window', {
    localStorage: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => {
        if (v.length > quota) throw new Error('QuotaExceededError');
        store.set(k, v);
      },
      removeItem: (k: string) => void store.delete(k),
    },
  });
});

const two = (n: number) => String(n).padStart(2, '0');
const log = (n: number) =>
  Array.from(
    { length: n },
    (_, i) => `Mar 14 ${two(Math.floor(i / 3600))}:${two(Math.floor(i / 60) % 60)}:${two(i % 60)} host sshd[1]: Failed password for root from 203.0.113.${1 + (i % 7)} port 4000 ssh2`,
  ).join('\n');
const session = (n: number) => ({ source: `up-${n}.log`, isSynthetic: false, loadedAt: '2026-03-14T00:00:00Z', result: analyzeLogs(log(n), { referenceYear: 2026 }) });
const cases = (s: ReturnType<typeof session>) =>
  buildInvestigations(s.result, { datasetSource: s.source, isSynthetic: false }).allCases.map((c) => [c.caseKey, c.counts]);

describe('active session restore', () => {
  it('restores a 1,500-line upload completely, with identical cases', () => {
    const s = session(1500);
    saveActiveSession(s);
    const restored = loadActiveSession()!;
    expect(restored.result.events).toHaveLength(1500);
    expect(cases(restored)).toEqual(cases(s));
    expect(loadActiveSessionNotice()).toBeNull();
  });

  it('never partially restores a 20,000-line upload and drops the older session', () => {
    saveActiveSession(session(10));
    saveActiveSession(session(20_000));
    expect(loadActiveSession()).toBeNull();
    expect(loadActiveSessionNotice()).toBe(SESSION_NOT_RESTORED);
    expect(store.get(LS_ACTIVE_SESSION_KEY)!.length).toBeLessThan(500);
  }, 60_000);

  it('removes the stale session when the quota write fails', () => {
    saveActiveSession(session(10));
    quota = 0;
    saveActiveSession(session(20));
    expect(store.has(LS_ACTIVE_SESSION_KEY)).toBe(false);
  });

  it('refuses a truncated session written by the earlier version', () => {
    const s = session(30);
    store.set(LS_ACTIVE_SESSION_KEY, JSON.stringify({ ...s, result: { ...s.result, events: s.result.events.slice(0, 5) } }));
    expect(loadActiveSession()).toBeNull();
    expect(loadActiveSessionNotice()).toBe(SESSION_NOT_RESTORED);
  });
});
