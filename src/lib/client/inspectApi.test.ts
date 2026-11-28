import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

let key = '';
vi.mock('./apikey', () => ({ getApiKey: () => key }));

import { inspectText, truncateEvidence, verdictTone } from './inspectApi';

const ok = (body: unknown, status = 200) => ({ ok: status < 400, status, json: async () => body }) as Response;
let fetchMock: ReturnType<typeof vi.fn>;
const sentHeaders = () => fetchMock.mock.calls[0][1].headers as Record<string, string>;

beforeEach(() => {
  key = 'sk-test';
  fetchMock = vi.fn().mockResolvedValue(ok({ verdict: 'Safe' }));
  vi.stubGlobal('fetch', fetchMock);
});
afterEach(() => vi.unstubAllGlobals());

describe('inspectText', () => {
  it('sends the key only when explainWithAI is true', async () => {
    await inspectText('x', 'auto', true);
    expect(sentHeaders()['x-llm-api-key']).toBe('sk-test');
    fetchMock.mockClear();
    await inspectText('x', 'auto', false);
    expect(sentHeaders()['x-llm-api-key']).toBeUndefined();
  });
  it('does not send a non-Latin-1 key', async () => {
    key = 'ключ';
    await inspectText('x', 'url', true);
    expect(sentHeaders()['x-llm-api-key']).toBeUndefined();
  });
  it('posts input, mode and flag as JSON', async () => {
    await inspectText('hi', 'command', false);
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ input: 'hi', mode: 'command', explainWithAI: false });
  });
  it('maps JSON errors and falls back to status text', async () => {
    fetchMock.mockResolvedValueOnce(ok({ error: 'Input too large' }, 413));
    await expect(inspectText('x', 'auto', false)).rejects.toThrow('Input too large');
    fetchMock.mockResolvedValueOnce({ ok: false, status: 500, json: async () => { throw new Error('bad'); } } as unknown as Response);
    await expect(inspectText('x', 'auto', false)).rejects.toThrow('Request failed (500)');
  });
});

describe('helpers', () => {
  it('truncates only long evidence', () => {
    expect(truncateEvidence('abc', 5)).toEqual({ text: 'abc', cut: false });
    expect(truncateEvidence('abcdefg', 5)).toEqual({ text: 'abcde', cut: true });
  });
  it('maps verdicts to tones with a safe fallback', () => {
    expect(verdictTone('Safe').text).toContain('emerald');
    expect(verdictTone('Dangerous').text).toContain('rose');
    expect(verdictTone('weird')).toBe(verdictTone('Suspicious'));
  });
});
