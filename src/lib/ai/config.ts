/**
 * Single shared AI model and provider configuration module.
 *
 * Replace `DEFAULT_GEMINI_MODEL` here (or set `GEMINI_MODEL` in `.env.local`)
 * to change the default Gemini model across both investigation briefs and
 * MITRE ATT&CK playbooks.
 */
export const DEFAULT_GEMINI_MODEL = 'gemini-4-hydrogen';
export const DEFAULT_GROQ_MODEL = 'llama-3.3-70b-versatile';

export const GEMINI_HTTP_OPTIONS = {
  headers: {
    'User-Agent': 'aistudio-build',
  },
} as const;

export type ConfiguredAiEngine = 'gemini' | 'groq' | 'offline';

export interface ConfiguredAiInfo {
  engine: ConfiguredAiEngine;
  model: string | null;
  providers: {
    gemini: boolean;
    groq: boolean;
  };
}

export function getGeminiModel(): string {
  return process.env.GEMINI_MODEL?.trim() || DEFAULT_GEMINI_MODEL;
}

export function getGroqModel(): string {
  return process.env.GROQ_MODEL?.trim() || DEFAULT_GROQ_MODEL;
}

export function getGeminiApiKey(): string | undefined {
  return process.env.GEMINI_API_KEY?.trim() || undefined;
}

export function getGroqApiKey(): string | undefined {
  return process.env.GROQ_API_KEY?.trim() || undefined;
}

export function getConfiguredAiEngine(): ConfiguredAiInfo {
  const gemini = Boolean(getGeminiApiKey());
  const groq = Boolean(getGroqApiKey());
  if (gemini) {
    return {
      engine: 'gemini',
      model: getGeminiModel(),
      providers: { gemini, groq },
    };
  }
  if (groq) {
    return {
      engine: 'groq',
      model: getGroqModel(),
      providers: { gemini, groq },
    };
  }
  return {
    engine: 'offline',
    model: null,
    providers: { gemini, groq },
  };
}

export type ProviderErrorCode = 'quota' | 'model_not_found' | 'auth' | 'timeout' | 'error';

export interface ClassifiedProviderError {
  code: ProviderErrorCode;
  message: string;
}

/**
 * Classifies upstream LLM errors into safe, user-facing fallback messages
 * without ever echoing raw upstream error bodies or API keys.
 */
export function classifyProviderError(
  err: unknown,
  opts: {
    provider: 'Gemini' | 'Groq' | 'Provider';
    fallbackTarget: string;
    timeoutSeconds: number;
  },
): ClassifiedProviderError {
  const status = (err as { status?: number; statusCode?: number })?.status
    ?? (err as { status?: number; statusCode?: number })?.statusCode;
  const code = String((err as { code?: string; error?: { status?: string; code?: number } })?.error?.status ?? (err as { code?: string })?.code ?? '');
  const msg = err instanceof Error ? err.message : String(err ?? '');
  const combined = `${code} ${msg}`;

  if (
    status === 429 ||
    /\b429\b|RESOURCE_EXHAUSTED|quota|rate.?limit/i.test(combined)
  ) {
    return {
      code: 'quota',
      message: `${opts.provider} quota reached, showing ${opts.fallbackTarget}`,
    };
  }

  if (
    status === 404 ||
    /\b404\b|NOT_FOUND|model.*not.?found|is not found|no longer available|retired/i.test(combined)
  ) {
    return {
      code: 'model_not_found',
      message: `${opts.provider} model unavailable (404), showing ${opts.fallbackTarget}`,
    };
  }

  if (
    status === 401 ||
    status === 403 ||
    /API_KEY_INVALID|PERMISSION_DENIED|api.?key|unauthor|permission/i.test(combined)
  ) {
    return {
      code: 'auth',
      message: `${opts.provider} API key was rejected, showing ${opts.fallbackTarget}`,
    };
  }

  if (
    (err instanceof Error && err.name === 'AbortError') ||
    /timed out|timeout|AbortError/i.test(combined)
  ) {
    return {
      code: 'timeout',
      message: `${opts.provider} request timed out after ${opts.timeoutSeconds}s, showing ${opts.fallbackTarget}`,
    };
  }

  return {
    code: 'error',
    message: `${opts.provider} request failed, showing ${opts.fallbackTarget}`,
  };
}
