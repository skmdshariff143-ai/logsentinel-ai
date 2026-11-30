import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const geminiGenerate = vi.fn();
const groqCreate = vi.fn();

vi.mock('next/server', () => ({
  connection: async () => undefined,
}));

vi.mock('@google/genai', () => ({
  GoogleGenAI: class {
    models = { generateContent: geminiGenerate };
  },
}));

vi.mock('groq-sdk', () => ({
  default: class {
    chat = { completions: { create: groqCreate } };
  },
}));

import {
  classifyProviderError,
  DEFAULT_GEMINI_MODEL,
  DEFAULT_GROQ_MODEL,
  getConfiguredAiEngine,
  getGeminiModel,
  getGroqModel,
} from '../config';
import { createRateLimiter, extractClientIp } from '../rateLimit';
import { GET as healthGet } from '@/app/api/health/route';

describe('shared AI config (src/lib/ai/config.ts)', () => {
  beforeEach(() => {
    vi.stubEnv('GEMINI_API_KEY', '');
    vi.stubEnv('GROQ_API_KEY', '');
    vi.stubEnv('GEMINI_MODEL', '');
    vi.stubEnv('GROQ_MODEL', '');
  });
  afterEach(() => vi.unstubAllEnvs());

  it('reads GEMINI_MODEL and GROQ_MODEL from env with free-tier defaults', () => {
    expect(getGeminiModel()).toBe(DEFAULT_GEMINI_MODEL);
    expect(getGeminiModel()).not.toMatch(/gemini-2\.5/i);
    expect(getGroqModel()).toBe(DEFAULT_GROQ_MODEL);

    vi.stubEnv('GEMINI_MODEL', 'gemini-custom-flash-001');
    vi.stubEnv('GROQ_MODEL', 'llama-3.1-8b-instant');
    expect(getGeminiModel()).toBe('gemini-custom-flash-001');
    expect(getGroqModel()).toBe('llama-3.1-8b-instant');
  });

  it('reports configured engine priority (gemini -> groq -> offline)', () => {
    expect(getConfiguredAiEngine()).toEqual({
      engine: 'offline',
      model: null,
      providers: { gemini: false, groq: false },
    });

    vi.stubEnv('GROQ_API_KEY', 'gsk_test');
    expect(getConfiguredAiEngine()).toEqual({
      engine: 'groq',
      model: DEFAULT_GROQ_MODEL,
      providers: { gemini: false, groq: true },
    });

    vi.stubEnv('GEMINI_API_KEY', 'AIza_test');
    expect(getConfiguredAiEngine()).toEqual({
      engine: 'gemini',
      model: DEFAULT_GEMINI_MODEL,
      providers: { gemini: true, groq: true },
    });
  });

  it('classifies 429, RESOURCE_EXHAUSTED, and 404 without leaking secrets', () => {
    const quota1 = classifyProviderError(
      Object.assign(new Error('429 Too Many Requests key=AIzaSECRET'), { status: 429 }),
      { provider: 'Gemini', fallbackTarget: 'local evidence summary', timeoutSeconds: 14 },
    );
    expect(quota1.code).toBe('quota');
    expect(quota1.message).toBe('Gemini quota reached, showing local evidence summary');
    expect(quota1.message).not.toContain('AIzaSECRET');

    const quota2 = classifyProviderError(new Error('RESOURCE_EXHAUSTED: quota exceeded'), {
      provider: 'Gemini',
      fallbackTarget: 'local evidence summary',
      timeoutSeconds: 14,
    });
    expect(quota2.code).toBe('quota');
    expect(quota2.message).toBe('Gemini quota reached, showing local evidence summary');

    const notFound = classifyProviderError(
      Object.assign(new Error('404 NOT_FOUND: model retired'), { status: 404 }),
      { provider: 'Gemini', fallbackTarget: 'local evidence summary', timeoutSeconds: 14 },
    );
    expect(notFound.code).toBe('model_not_found');
    expect(notFound.message).toBe('Gemini model unavailable (404), showing local evidence summary');
  });
});

describe('AI health and GET /api/health (configuration only)', () => {
  beforeEach(() => {
    geminiGenerate.mockReset();
    groqCreate.mockReset();
    vi.stubEnv('GEMINI_API_KEY', '');
    vi.stubEnv('GROQ_API_KEY', '');
    vi.stubEnv('GEMINI_MODEL', '');
    vi.stubEnv('GROQ_MODEL', '');
  });
  afterEach(() => vi.unstubAllEnvs());

  it.each([
    ['', '', 'offline', null, 'local engine ready · no AI key configured'],
    ['AIza_test', '', 'gemini', DEFAULT_GEMINI_MODEL, 'local engine ready · Gemini key configured (reachability not checked)'],
    ['', 'gsk_test', 'groq', DEFAULT_GROQ_MODEL, 'local engine ready · Groq key configured (reachability not checked)'],
  ])('reports configuration without calling a provider (%s/%s)', async (gemini, groq, engine, model, statusLabel) => {
    vi.stubEnv('GEMINI_API_KEY', gemini);
    vi.stubEnv('GROQ_API_KEY', groq);
    const res = await healthGet();
    expect(res.status).toBe(200);
    const body = await res.json();
    const providers = { gemini: Boolean(gemini), groq: Boolean(groq) };
    expect(body).toEqual({ status: 'ok', providers, ai: { configuredEngine: engine, model, providers, statusLabel } });
    expect(geminiGenerate).not.toHaveBeenCalled();
    expect(groqCreate).not.toHaveBeenCalled();
  });
});

describe('in-memory per-IP rate limiter (src/lib/ai/rateLimit.ts)', () => {
  it('enforces sliding window per IP and recovers once window expires', () => {
    const limiter = createRateLimiter({ limit: 2, windowMs: 60_000, maxEntries: 10 });
    const makeReq = (ip: string) =>
      new Request('http://localhost/api/brief', {
        method: 'POST',
        headers: { 'x-forwarded-for': `${ip}, 10.0.0.1` },
      });

    expect(extractClientIp(makeReq('192.0.2.5'))).toBe('192.0.2.5');

    const t0 = 1_700_000_000_000;
    expect(limiter.check(makeReq('192.0.2.5'), t0).allowed).toBe(true);
    expect(limiter.check(makeReq('192.0.2.5'), t0 + 1_000).allowed).toBe(true);

    const third = limiter.check(makeReq('192.0.2.5'), t0 + 2_000);
    expect(third.allowed).toBe(false);
    expect(third.retryAfterSeconds).toBe(58);

    // Another IP is independent
    expect(limiter.check(makeReq('192.0.2.6'), t0 + 2_000).allowed).toBe(true);

    // After 60s window expires, original IP is allowed again
    expect(limiter.check(makeReq('192.0.2.5'), t0 + 60_001).allowed).toBe(true);
  });
});
