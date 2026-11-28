import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { loadRules, RULES_KEY, saveRules } from './storage';
import type { CustomRule } from './types';

const good: CustomRule = {
  id: 'abc123',
  name: 'n',
  pattern: 'wp-admin',
  flags: 'i',
  target: 'path',
  category: 'Vulnerability Scanner',
  severity: 'High',
  enabled: true,
  createdAt: '2026-03-04T00:00:00Z',
};

let store: Record<string, string>;
beforeEach(() => {
  store = {};
  vi.stubGlobal('localStorage', {
    getItem: (k: string) => store[k] ?? null,
    setItem: (k: string, v: string) => void (store[k] = v),
  });
});
afterEach(() => vi.unstubAllGlobals());

describe('rule storage', () => {
  it('round-trips rules', () => {
    saveRules([good]);
    expect(Object.keys(store)).toEqual(['logsentinel.customRules']);
    expect(loadRules()).toEqual([good]);
  });

  it('drops invalid entries on load', () => {
    store[RULES_KEY] = JSON.stringify([good, { ...good, id: 'x', pattern: '(a+)+' }, { ...good, id: 'y', target: 'bogus' }, { ...good, id: 'z', category: 'Nope' }, null, 5]);
    expect(loadRules()).toEqual([good]);
  });

  it('returns [] for corrupt JSON or non-arrays', () => {
    store[RULES_KEY] = '{oops';
    expect(loadRules()).toEqual([]);
    store[RULES_KEY] = '{"a":1}';
    expect(loadRules()).toEqual([]);
  });

  it('does not throw when storage is unavailable', () => {
    vi.stubGlobal('localStorage', {
      getItem: () => {
        throw new Error('blocked');
      },
      setItem: () => {
        throw new Error('quota');
      },
    });
    expect(loadRules()).toEqual([]);
    expect(() => saveRules([good])).not.toThrow();
  });
});
