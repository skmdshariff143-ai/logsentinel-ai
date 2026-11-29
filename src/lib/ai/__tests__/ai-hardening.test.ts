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
import { checkAiHealth, HEALTH_CACHE_TTL_MS, resetHealthProbeCache } from '../health';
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

describe('AI health probe and GET /api/health (10-minute cache)', () => {
  beforeEach(() => {
    geminiGenerate.mockReset();
    groqCreate.mockReset();
    resetHealthProbeCache();
    vi.stubEnv('GEMINI_API_KEY', '');
    vi.stubEnv('GROQ_API_KEY', '');
    vi.stubEnv('GEMINI_MODEL', '');
    vi.stubEnv('GROQ_MODEL', '');
  });
  afterEach(() => vi.unstubAllEnvs());

  it('reports offline fallback active with zero network calls when no keys are configured', async () => {
    const res = await healthGet();
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.status).toBe('ok');
    expect(body.providers).toEqual({ gemini: false, groq: false });
    expect(body.ai.configuredEngine).toBe('offline');
    expect(body.ai.probeOk).toBe(false);
    expect(body.ai.offlineFallbackActive).toBe(true);
    expect(body.ai.statusLabel).toBe('offline fallback active');
    expect(geminiGenerate).not.toHaveBeenCalled();
    expect(groqCreate).not.toHaveBeenCalled();
  });

  it('caches a successful Gemini test call for 10 minutes and refreshes after TTL', async () => {
    vi.stubEnv('GEMINI_API_KEY', 'AIza_live_test');
    geminiGenerate.mockResolvedValue({ text: 'OK' });

    const t0 = 1_700_000_000_000;
    const first = await checkAiHealth({ now: t0 });
    expect(first.configuredEngine).toBe('gemini');
    expect(first.model).toBe(DEFAULT_GEMINI_MODEL);
    expect(first.probeOk).toBe(true);
    expect(first.offlineFallbackActive).toBe(false);
    expect(first.cached).toBe(false);
    expect(geminiGenerate).toHaveBeenCalledTimes(1);

    // 5 minutes later -> served from cache without another SDK call
    const second = await checkAiHealth({ now: t0 + 5 * 60 * 1000 });
    expect(second.probeOk).toBe(true);
    expect(second.cached).toBe(true);
    expect(geminiGenerate).toHaveBeenCalledTimes(1);

    // After 10-minute TTL -> probes again
    const third = await checkAiHealth({ now: t0 + HEALTH_CACHE_TTL_MS + 1 });
    expect(third.cached).toBe(false);
    expect(geminiGenerate).toHaveBeenCalledTimes(2);
  });

  it('reports offline fallback active when probe fails with 429/RESOURCE_EXHAUSTED or 404', async () => {
    vi.stubEnv('GEMINI_API_KEY', 'AIza_quota_key');
    geminiGenerate.mockRejectedValue(Object.assign(new Error('RESOURCE_EXHAUSTED'), { status: 429 }));

    const res = await healthGet();
    const body = await res.json();
    expect(body.ai.configuredEngine).toBe('gemini');
    expect(body.ai.probeOk).toBe(false);
    expect(body.ai.offlineFallbackActive).toBe(true);
    expect(body.ai.statusLabel).toBe('offline fallback active');
    expect(body.ai.reason).toBe('Gemini quota reached, showing local evidence summary');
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
