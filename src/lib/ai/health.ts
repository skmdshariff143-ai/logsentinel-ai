import { createHash } from 'node:crypto';
import { GoogleGenAI } from '@google/genai';
import Groq from 'groq-sdk';
import {
  classifyProviderError,
  GEMINI_HTTP_OPTIONS,
  getConfiguredAiEngine,
  getGeminiApiKey,
  getGroqApiKey,
  type ConfiguredAiEngine,
} from './config';

export const HEALTH_CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const PROBE_TIMEOUT_MS = 5_000;

export interface AiHealthStatus {
  configuredEngine: ConfiguredAiEngine;
  model: string | null;
  providers: {
    gemini: boolean;
    groq: boolean;
  };
  probeOk: boolean;
  offlineFallbackActive: boolean;
  statusLabel: string;
  reason?: string;
  checkedAt: string;
  cached: boolean;
}

interface CacheEntry {
  cacheKey: string;
  expiresAt: number;
  result: Omit<AiHealthStatus, 'cached'>;
}

let cachedProbe: CacheEntry | null = null;
let inflightProbe: { cacheKey: string; promise: Promise<Omit<AiHealthStatus, 'cached'>> } | null = null;

function keyFingerprint(secret: string | undefined): string {
  if (!secret) return 'none';
  return createHash('sha256').update(secret).digest('hex').slice(0, 12);
}

async function withProbeTimeout<T>(run: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const ac = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, rej) => {
    timer = setTimeout(() => {
      ac.abort();
      rej(new Error(`Health check timed out after ${PROBE_TIMEOUT_MS / 1000}s`));
    }, PROBE_TIMEOUT_MS);
  });
  try {
    return await Promise.race([run(ac.signal), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

async function runLiveProbe(
  engine: 'gemini' | 'groq',
  model: string,
  apiKey: string,
  providers: { gemini: boolean; groq: boolean },
): Promise<Omit<AiHealthStatus, 'cached'>> {
  const checkedAt = new Date().toISOString();
  try {
    if (engine === 'gemini') {
      const ai = new GoogleGenAI({ apiKey, httpOptions: GEMINI_HTTP_OPTIONS });
      const res = await withProbeTimeout((abortSignal) =>
        ai.models.generateContent({
          model,
          contents: 'Reply with OK',
          config: { abortSignal },
        }),
      );
      if (!res.text?.trim()) {
        return {
          configuredEngine: engine,
          model,
          providers,
          probeOk: false,
          offlineFallbackActive: true,
          statusLabel: 'offline fallback active',
          reason: 'Gemini health check returned an empty response, showing local evidence summary',
          checkedAt,
        };
      }
    } else {
      const client = new Groq({ apiKey });
      const res = await withProbeTimeout((signal) =>
        client.chat.completions.create(
          {
            model,
            max_tokens: 4,
            messages: [{ role: 'user', content: 'Reply with OK' }],
          },
          { signal },
        ),
      );
      if (!res.choices[0]?.message?.content?.trim()) {
        return {
          configuredEngine: engine,
          model,
          providers,
          probeOk: false,
          offlineFallbackActive: true,
          statusLabel: 'offline fallback active',
          reason: 'Groq health check returned an empty response, showing offline playbook',
          checkedAt,
        };
      }
    }

    return {
      configuredEngine: engine,
      model,
      providers,
      probeOk: true,
      offlineFallbackActive: false,
      statusLabel: `${engine === 'gemini' ? 'Gemini' : 'Groq'} (${model}) ready`,
      checkedAt,
    };
  } catch (err) {
    const classified = classifyProviderError(err, {
      provider: engine === 'gemini' ? 'Gemini' : 'Groq',
      fallbackTarget: engine === 'gemini' ? 'local evidence summary' : 'offline playbook',
      timeoutSeconds: PROBE_TIMEOUT_MS / 1000,
    });
    return {
      configuredEngine: engine,
      model,
      providers,
      probeOk: false,
      offlineFallbackActive: true,
      statusLabel: 'offline fallback active',
      reason: classified.message,
      checkedAt,
    };
  }
}

export async function checkAiHealth(opts: { forceRefresh?: boolean; now?: number } = {}): Promise<AiHealthStatus> {
  const now = opts.now ?? Date.now();
  const configured = getConfiguredAiEngine();

  if (configured.engine === 'offline' || !configured.model) {
    return {
      configuredEngine: 'offline',
      model: null,
      providers: configured.providers,
      probeOk: false,
      offlineFallbackActive: true,
      statusLabel: 'offline fallback active',
      reason: 'No server AI API key configured',
      checkedAt: new Date(now).toISOString(),
      cached: false,
    };
  }

  const activeKey = configured.engine === 'gemini' ? getGeminiApiKey() : getGroqApiKey();
  const cacheKey = `${configured.engine}:${configured.model}:${keyFingerprint(activeKey)}`;

  if (!opts.forceRefresh && cachedProbe && cachedProbe.cacheKey === cacheKey && now < cachedProbe.expiresAt) {
    return { ...cachedProbe.result, cached: true };
  }

  if (!opts.forceRefresh && inflightProbe && inflightProbe.cacheKey === cacheKey) {
    const res = await inflightProbe.promise;
    return { ...res, cached: false };
  }

  const promise = runLiveProbe(configured.engine, configured.model, activeKey!, configured.providers);
  inflightProbe = { cacheKey, promise };
  try {
    const result = await promise;
    cachedProbe = {
      cacheKey,
      expiresAt: now + HEALTH_CACHE_TTL_MS,
      result,
    };
    return { ...result, cached: false };
  } finally {
    if (inflightProbe?.cacheKey === cacheKey) {
      inflightProbe = null;
    }
  }
}

export function resetHealthProbeCache(): void {
  cachedProbe = null;
  inflightProbe = null;
}
