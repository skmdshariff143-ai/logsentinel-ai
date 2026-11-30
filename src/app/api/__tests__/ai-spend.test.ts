import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resetAllRateLimiters } from '@/lib/ai/rateLimit';
import { buildRedactedEvidence } from '@/lib/investigation/brief';
import { buildInvestigations } from '@/lib/investigation/builder';
import { analyzeLogs } from '@/lib/detection';
import { GET as health } from '../health/route';
import { POST as brief } from '../brief/route';
import { POST as playbook } from '../playbook/route';

// Every provider call is recorded with the key its client was built with. All keys here are fake.
const sdk = vi.hoisted(() => ({
  calls: [] as { provider: string; key: string }[],
  options: [] as { provider: string; opts: Record<string, unknown> }[],
  fail: false,
}));
const call = vi.hoisted(() => (provider: string, key: string) => async () => {
  sdk.calls.push({ provider, key });
  if (sdk.fail) throw new Error('boom');
  return { text: '{}', choices: [] };
});
vi.mock('next/server', () => ({ connection: async () => undefined }));
vi.mock('@google/genai', () => ({
  GoogleGenAI: class {
    models: unknown;
    constructor(opts: { apiKey: string }) {
      sdk.options.push({ provider: 'gemini', opts });
      this.models = { generateContent: call('gemini', opts.apiKey) };
    }
  },
  Type: {},
}));
vi.mock('groq-sdk', () => ({
  default: class {
    chat: unknown;
    constructor(opts: { apiKey: string }) {
      sdk.options.push({ provider: 'groq', opts });
      this.chat = { completions: { create: call('groq', opts.apiKey) } };
    }
  },
}));

const fetchSpy = vi.fn(async () => {
  throw new Error('no network in tests');
});
beforeEach(() => {
  resetAllRateLimiters();
  sdk.calls.length = 0;
  sdk.options.length = 0;
  sdk.fail = false;
  fetchSpy.mockClear();
  vi.stubGlobal('fetch', fetchSpy);
  vi.stubEnv('GEMINI_API_KEY', 'server-gemini');
  vi.stubEnv('GROQ_API_KEY', 'server-groq');
  vi.stubEnv('AI_MINUTE_LIMIT', '');
  vi.stubEnv('AI_DAILY_LIMIT', '');
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

const evidence = (() => {
  const log = Array.from(
    { length: 6 },
    (_, i) => `Mar 14 10:00:0${i} w sshd[${i}]: Failed password for alice from 198.51.100.77 port 22 ssh2`,
  ).join('\n');
  return buildRedactedEvidence(buildInvestigations(analyzeLogs(log), { datasetSource: 'test', isSynthetic: true }).incidents[0]);
})();
const event = { category: 'Brute Force', ip: '203.0.113.7', severity: 'High', riskScore: 88 };
const PROVIDERS = ['auto', 'gemini', 'groq', 'offline'];
let ip = 0;
const post = (path: string, body: unknown, key?: string) =>
  new Request(`http://t${path}`, {
    method: 'POST',
    body: JSON.stringify(body),
    headers: { 'x-real-ip': `10.9.${ip >> 8}.${ip++ & 255}`, ...(key === undefined ? {} : { 'x-llm-api-key': key }) },
  });
const askBrief = async (key?: string) => (await brief(post('/api/brief', { evidence }, key))).json();
const askPlaybook = async (provider: string, key?: string) =>
  (await playbook(post('/api/playbook', { event, provider }, key))).json();

describe('provider calls with a zero server budget', () => {
  it('GET /api/health never calls a provider and only reports configuration', async () => {
    const body = await (await health()).json();
    expect(sdk.options).toEqual([]);
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(body.ai.statusLabel).toBe('local engine ready · Gemini key configured (reachability not checked)');
  });

  it.each(['AI_MINUTE_LIMIT', 'AI_DAILY_LIMIT'])('%s=0: no route spends a server key', async (name) => {
    vi.stubEnv(name, '0');
    await health();
    for (const key of [undefined, '', '   ']) {
      const b = await askBrief(key);
      expect(b.mode).toBe('local');
      expect(b.fallbackReason).toMatch(/^AI request budget reached/);
      for (const provider of PROVIDERS) {
        const p = await askPlaybook(provider, key);
        expect(p.engine).toBe('offline');
        if (provider !== 'offline') expect(p.fallbackReason).toMatch(/^AI request budget reached/);
      }
    }
    expect(sdk.calls).toEqual([]);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it.each([false, true])('a caller key is the only key used (provider failing: %s), with no server fallback', async (fail) => {
    vi.stubEnv('AI_MINUTE_LIMIT', '0');
    sdk.fail = fail;
    for (const provider of PROVIDERS) await askPlaybook(provider, 'caller-key');
    // The brief route ignores caller keys, so it stays on the (empty) server budget.
    await askBrief('caller-key');
    expect(sdk.calls).toEqual([
      { provider: 'gemini', key: 'caller-key' },
      { provider: 'gemini', key: 'caller-key' },
      { provider: 'groq', key: 'caller-key' },
    ]);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('25 concurrent requests with a budget of 5 make exactly 5 provider calls', async () => {
    vi.stubEnv('AI_MINUTE_LIMIT', '5');
    await Promise.all(Array.from({ length: 25 }, (_, i) => (i % 2 ? askBrief() : askPlaybook('groq'))));
    expect(sdk.calls).toHaveLength(5);
  });

  it('failed provider calls still count against the budget', async () => {
    vi.stubEnv('AI_MINUTE_LIMIT', '2');
    sdk.fail = true;
    await askPlaybook('groq');
    await askBrief();
    expect((await askPlaybook('gemini')).fallbackReason).toMatch(/^AI request budget reached/);
    expect(sdk.calls).toHaveLength(2);
  });
});

describe('one budget reservation is at most one HTTP request', () => {
  it('disables Groq SDK retries', async () => {
    await askPlaybook('groq');
    expect(sdk.options).toEqual([{ provider: 'groq', opts: { apiKey: 'server-groq', maxRetries: 0 } }]);
  });

  it('never opts Gemini into retries', async () => {
    await askPlaybook('gemini');
    await askBrief();
    expect(sdk.options).toHaveLength(2);
    for (const { opts } of sdk.options) expect(opts.httpOptions).not.toHaveProperty('retryOptions');
  });
});
