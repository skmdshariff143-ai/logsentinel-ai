export interface RateLimitConfig {
  limit: number;
  windowMs: number;
  maxEntries?: number;
  /** Bucket key for a request; defaults to the client IP. */
  key?: (request: Request) => string;
}

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
  ip: string;
}

export interface RateLimiter {
  /** With record=false, only reports whether the request would be allowed; nothing is stored. */
  check(request: Request, now?: number, record?: boolean): RateLimitResult;
  reset(): void;
  size(): number;
}

const DEFAULT_MAX_ENTRIES = 2_000;

/**
 * Extracts a normalized, bounded client identifier from proxy headers, falling back to "local".
 * Every one of these headers can be spoofed off Vercel (or without a proxy that overwrites them),
 * so per-IP limits are best-effort there; the global caps are the backstop.
 */
export function extractClientIp(request: Request): string {
  // x-vercel-forwarded-for means something only behind Vercel; elsewhere it is whatever the client sent.
  const headers = ['x-real-ip', 'x-forwarded-for'];
  if (process.env.VERCEL) headers.unshift('x-vercel-forwarded-for');
  for (const header of headers) {
    const first = request.headers.get(header)?.split(',')[0]?.trim();
    const ip = first?.replace(/[^a-zA-Z0-9.:_-]/g, '').slice(0, 64);
    if (ip) return ip;
  }
  return 'local';
}

/**
 * Simple in-memory sliding-window rate limiter keyed by client IP with bounded map size
 * so spoofed headers cannot exhaust server memory.
 */
export function createRateLimiter(config: RateLimitConfig): RateLimiter {
  const { limit, windowMs, maxEntries = DEFAULT_MAX_ENTRIES, key = extractClientIp } = config;
  const buckets = new Map<string, number[]>();

  const prune = (now: number) => {
    const cutoff = now - windowMs;
    for (const [key, stamps] of buckets.entries()) {
      const fresh = stamps.filter((t) => t > cutoff);
      if (fresh.length === 0) {
        buckets.delete(key);
      } else if (fresh.length !== stamps.length) {
        buckets.set(key, fresh);
      }
    }
    // Enforce hard cap on tracked IPs (evict oldest inserted entries first)
    while (buckets.size >= maxEntries) {
      const oldestKey = buckets.keys().next().value;
      if (oldestKey === undefined) break;
      buckets.delete(oldestKey);
    }
  };

  return {
    check(request: Request, now = Date.now(), record = true): RateLimitResult {
      const ip = key(request);
      // Make room before adding a new key, so the map never exceeds maxEntries.
      if (record && buckets.size >= maxEntries && !buckets.has(ip)) {
        prune(now);
      }

      const cutoff = now - windowMs;
      const existing = buckets.get(ip) ?? [];
      const recent = existing.filter((t) => t > cutoff);

      if (recent.length >= limit) {
        const oldestInWindow = recent[0];
        const retryAfterMs = Math.max(1_000, oldestInWindow + windowMs - now);
        if (record) buckets.set(ip, recent);
        return {
          allowed: false,
          limit,
          remaining: 0,
          retryAfterSeconds: Math.ceil(retryAfterMs / 1_000),
          ip,
        };
      }

      if (record) {
        recent.push(now);
        // Refresh insertion order for LRU-like eviction when capped
        buckets.delete(ip);
        buckets.set(ip, recent);
      }

      return {
        allowed: true,
        limit,
        remaining: Math.max(0, limit - recent.length),
        retryAfterSeconds: 0,
        ip,
      };
    },
    reset() {
      buckets.clear();
    },
    size: () => buckets.size,
  };
}

export function rateLimitResponse(
  result: RateLimitResult,
  routeLabel: string,
  message = `Rate limit exceeded on ${routeLabel} (${result.limit} requests/min per IP). Retry in ${result.retryAfterSeconds}s or use the offline local fallback.`,
): Response {
  return Response.json(
    {
      error: message,
      retryAfterSeconds: result.retryAfterSeconds,
    },
    {
      status: 429,
      headers: {
        'Retry-After': String(result.retryAfterSeconds),
        'X-RateLimit-Limit': String(result.limit),
        'X-RateLimit-Remaining': '0',
      },
    },
  );
}

export const AI_RATE_LIMIT_PER_MIN = 10;
export const AI_RATE_LIMIT_WINDOW_MS = 60_000;

export const briefRateLimiter = createRateLimiter({
  limit: AI_RATE_LIMIT_PER_MIN,
  windowMs: AI_RATE_LIMIT_WINDOW_MS,
});

export const playbookRateLimiter = createRateLimiter({
  limit: AI_RATE_LIMIT_PER_MIN,
  windowMs: AI_RATE_LIMIT_WINDOW_MS,
});

export const investigationWriteLimiter = createRateLimiter({ limit: 60, windowMs: 60_000 });

// The Shared Wi-Fi demo makes 2 calls per click, and a classroom may share one NAT address.
export const analyzeIpLimiter = createRateLimiter({ limit: 60, windowMs: 60_000 });
export const analyzeGlobalLimiter = createRateLimiter({ limit: 300, windowMs: 60_000, key: () => 'global' });

const aiCalls: number[] = [];

const envLimit = (name: string, fallback: number): number => {
  const value = process.env[name]?.trim() ?? '';
  return /^\d+$/.test(value) ? Number(value) : fallback;
};

/**
 * Global budget for calls that spend a server provider key; call it right before the provider request.
 * Returns null and records the call when allowed, otherwise the reason to show with the local fallback.
 * In memory, so each server instance has its own budget.
 */
export function consumeAiBudget(now = Date.now()): string | null {
  const perMinute = envLimit('AI_MINUTE_LIMIT', 30);
  const perDay = envLimit('AI_DAILY_LIMIT', 200);
  while (aiCalls.length && aiCalls[0] <= now - 86_400_000) aiCalls.shift();
  const spent = (cap: string) => `AI request budget reached for this server (${cap})`;
  if (aiCalls.length >= perDay) return spent(`${perDay} per day`);
  if (aiCalls.filter((t) => t > now - 60_000).length >= perMinute) return spent(`${perMinute} per minute`);
  aiCalls.push(now);
  return null;
}

export function resetAllRateLimiters(): void {
  analyzeIpLimiter.reset();
  analyzeGlobalLimiter.reset();
  aiCalls.length = 0;
  investigationWriteLimiter.reset();
  briefRateLimiter.reset();
  playbookRateLimiter.reset();
}
