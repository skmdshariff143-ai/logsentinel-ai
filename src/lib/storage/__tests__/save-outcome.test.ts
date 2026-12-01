import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AnalystRecord } from '@/lib/investigation/types';
import { readLocalAnalystRecords } from '../investigations';
import { canRetry, outcomeText, readStoredOutcomes, resolveSaveStates, SAVE_OUTCOMES_KEY, savedWhere, type SaveState } from '../save-outcome';

const base: AnalystRecord = { caseKey: 'case-1', status: 'New', disposition: 'Unreviewed', note: 'synthetic-secret-note', updatedAt: '' };

function storage(failWrites = false) {
  const map = new Map<string, string>();
  return {
    getItem: (k: string) => map.get(k) ?? null,
    setItem: (k: string, v: string) => {
      if (failWrites) throw new Error('quota');
      map.set(k, v);
    },
    removeItem: (k: string) => void map.delete(k),
  };
}
const useStorage = (s = storage()) => vi.stubGlobal('window', { localStorage: s });
const sent = (init: RequestInit) => JSON.parse(String(init.body)).record as AnalystRecord;
const reply = (body: unknown, status = 200) => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status });
const answer = (extra: object) => async (_u: string, init: RequestInit) => reply({ record: sent(init), ...extra });
const hang = (_u: string, init: RequestInit) =>
  new Promise<Response>((_r, reject) => init.signal?.addEventListener('abort', () => reject(init.signal!.reason)));

// A fresh module per call so the workspace bootstrap queue never leaks between cases
async function freshSave() {
  vi.resetModules();
  return (await import('../investigations')).saveAnalystRecord;
}
async function save(fetchImpl: unknown) {
  vi.stubGlobal('fetch', fetchImpl);
  return (await freshSave())(base);
}

/** What a newly loaded page shows: only localStorage survives. */
const afterReload = () => resolveSaveStates(readLocalAnalystRecords(), {}, readStoredOutcomes(), readLocalAnalystRecords())['case-1'];

type Case = [name: string, fetchImpl: unknown, browserOk: SaveState, browserFailed: SaveState];
const CASES: Case[] = [
  ['durable', answer({ persistedToDisk: true }), 'saved', 'saved-server-only'],
  ['memory fallback', answer({ persistedToDisk: false }), 'server-memory', 'failed'],
  ['storage off', answer({ persistedToDisk: false, disabled: true }), 'server-off', 'failed'],
  ['network error', async () => Promise.reject(new TypeError('network')), 'unconfirmed', 'failed'],
  ['unreadable 2xx', async () => reply('<html>'), 'unconfirmed', 'failed'],
  ['2xx null', async () => reply('null'), 'unconfirmed', 'failed'],
  ['2xx without persistedToDisk', answer({}), 'unconfirmed', 'failed'],
  ...[408, 502, 504].map((s): Case => [`gateway ${s}`, async () => reply('gateway', s), 'unconfirmed', 'failed']),
  ...([400, 413, 429, 500, 503] as const).map((s): Case => [`refused ${s}`, async () => reply({ error: 'no' }, s), `refused-${s}`, 'failed']),
];

beforeEach(() => void useStorage());
afterEach(() => void vi.unstubAllGlobals());

describe('the failed wording', () => {
  it('does not state that nothing was saved, because a lost reply leaves the server outcome unknown', async () => {
    const { outcomeText } = await import('../save-outcome');
    expect(outcomeText('failed')).toBe('No save confirmed. Your text is kept on this page until you reload or close it.');
  });

  it('never promises held text survives a reload', async () => {
    const { outcomeText } = await import('../save-outcome');
    for (const state of ['failed', 'conflict'] as const) {
      expect(outcomeText(state)).toContain('until you reload or close it');
      expect(outcomeText(state)).not.toContain('kept here.');
    }
  });
});

describe('save outcome mapping', () => {
  it.each(CASES)('%s', async (_name, fetchImpl, browserOk, browserFailed) => {
    expect((await save(fetchImpl)).state).toBe(browserOk);
    expect(afterReload()).toBe(browserOk);
    useStorage(storage(true));
    expect((await save(fetchImpl)).state).toBe(browserFailed);
    expect(readStoredOutcomes()).toEqual({});
  });

  it('a hung request times out as unconfirmed and unblocks the first-save queue', async () => {
    let calls = 0;
    vi.stubGlobal('fetch', (u: string, init: RequestInit) => (++calls === 1 ? hang(u, init) : answer({ persistedToDisk: true })(u, init)));
    const saveRecord = await freshSave();
    const [first, second] = await Promise.all([
      saveRecord(base, { timeoutMs: 20 }),
      saveRecord({ ...base, caseKey: 'case-2' }, { timeoutMs: 20 }),
    ]);
    expect([first.state, second.state]).toEqual(['unconfirmed', 'saved']);
  });

  it('writes unconfirmed before sending, without any note text', async () => {
    let during: string | undefined;
    let raw = '';
    await save(async (u: string, init: RequestInit) => {
      during = afterReload();
      raw = window.localStorage.getItem(SAVE_OUTCOMES_KEY) ?? '';
      return answer({ persistedToDisk: true })(u, init);
    });
    expect(during).toBe('unconfirmed');
    expect(raw).toContain('case-1');
    expect(raw).not.toContain('synthetic-secret-note');
    expect(afterReload()).toBe('saved');
  });

  it('never shows an outcome for a different version', async () => {
    await save(answer({ persistedToDisk: true }));
    const records = { 'case-1': { ...readLocalAnalystRecords()['case-1'], updatedAt: '2026-01-01T00:00:00.000Z' } };
    expect(resolveSaveStates(records, {}, readStoredOutcomes(), records)['case-1']).toBe('unrecorded');
    const session = { 'case-1': { state: 'saved' as const, updatedAt: '2025-01-01T00:00:00.000Z' } };
    expect(resolveSaveStates(records, session, {}, records)['case-1']).toBe('unrecorded');
  });

  it('a late older response does not overwrite the newer version outcome', async () => {
    let release!: () => void;
    const held = new Promise<void>((r) => { release = r; });
    let calls = 0;
    vi.stubGlobal('fetch', async (u: string, init: RequestInit) => {
      const call = ++calls;
      if (call === 2) await held;
      return answer({ persistedToDisk: call !== 3, workspace: 'existing' })(u, init);
    });
    const saveRecord = await freshSave();
    await saveRecord(base, { updatedAt: '2026-01-01T00:00:00.000Z' });
    const older = saveRecord(base, { updatedAt: '2026-01-02T00:00:00.000Z' });
    await saveRecord(base, { updatedAt: '2026-01-03T00:00:00.000Z' });
    release();
    await older;
    expect(afterReload()).toBe('server-memory');
  });

  it('a GET after reload does not upgrade the outcome', async () => {
    await save(async () => reply('gateway', 504));
    const copy = readLocalAnalystRecords()['case-1'];
    vi.stubGlobal('fetch', async () => reply({ records: { 'case-1': copy } }));
    const { loadAnalystRecords } = await import('../investigations');
    await loadAnalystRecords();
    expect(afterReload()).toBe('unconfirmed');
  });

  it.each([
    ['no browser copy', {}],
    ['only an older browser copy', { 'case-1': { ...base, updatedAt: '2025-01-01T00:00:00.000Z' } }],
  ])('claims no browser copy for a server record with %s when browser writes fail', async (_name, copy) => {
    const map = storage();
    map.setItem('logsentinel.investigations.v1', JSON.stringify(copy));
    useStorage({ ...map, setItem: () => { throw new Error('quota'); } });
    const server = { 'case-1': { ...base, updatedAt: '2026-01-01T00:00:00.000Z' } };
    vi.stubGlobal('fetch', async () => reply({ records: server }));
    const { loadAnalystRecords } = await import('../investigations');
    const state = resolveSaveStates(await loadAnalystRecords(), {}, readStoredOutcomes(), readLocalAnalystRecords())['case-1'];
    expect(state).toBe('server-copy');
    expect(outcomeText(state)).toBe('Loaded from the server; this browser has no copy of this version.');
    expect(savedWhere(state)).toBe('loaded from the server; no browser copy of this version');
    expect(canRetry(state)).toBe(false);
  });

  it('a save made while the GET is in flight is not rolled back by it', async () => {
    vi.stubGlobal('fetch', async () => {
      window.localStorage.setItem('logsentinel.investigations.v1', JSON.stringify({ 'case-1': { ...base, updatedAt: '2026-01-01T00:00:00.000Z' } }));
      return reply({ records: {} });
    });
    const { loadAnalystRecords } = await import('../investigations');
    expect((await loadAnalystRecords())['case-1']).toBeDefined();
    expect(readLocalAnalystRecords()['case-1']).toBeDefined();
  });

  it('uses honest copy and offers Retry only where it could succeed', () => {
    expect(outcomeText('unconfirmed')).toBe('Saved in this browser; server save unconfirmed.');
    expect(outcomeText('server-memory')).toBe(
      'Saved in this browser. The server could not save it to disk; it received the note and may keep a temporary copy.',
    );
    expect(outcomeText('server-off')).toBe('Saved in this browser. Server storage is off: the note was sent to the server but not stored.');
    expect(outcomeText('saved-server-only')).toBe('Saved on server. This browser could not keep a copy.');
    expect(outcomeText('unrecorded')).toBe('Saved in this browser; server status not recorded.');
    expect(outcomeText('refused-413')).toBe('Saved in this browser. The server did not save it: the record is too large.');
    for (const s of ['unconfirmed', 'refused-429', 'refused-500', 'refused-503', 'failed', 'conflict'] as const) {
      expect(canRetry(s)).toBe(true);
    }
    for (const s of ['saved', 'saved-server-only', 'server-memory', 'server-off', 'unrecorded', 'refused-400', 'refused-413', 'saving'] as const) {
      expect(canRetry(s)).toBe(false);
    }
  });
});
