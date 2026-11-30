export interface RateLimitConfig {
  limit: number;
  windowMs: number;
  maxEntries?: number;
}

export interface RateLimitResult {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
  ip: string;
}

export interface RateLimiter {
  check(request: Request, now?: number): RateLimitResult;
  reset(): void;
}

const DEFAULT_MAX_ENTRIES = 2_000;

/**
 * Extracts a normalized, bounded client identifier from standard proxy headers.
 * Falls back to "local" when no proxy header is present (e.g., local dev / unit tests).
 */
export function extractClientIp(request: Request): string {
  const xff = request.headers.get('x-forwarded-for');
  if (xff) {
    const first = xff.split(',')[0]?.trim();
    if (first) return first.replace(/[^a-zA-Z0-9.:_-]/g, '').slice(0, 64) || 'local';
  }
  const realIp = request.headers.get('x-real-ip')?.trim();
  if (realIp) {
    return realIp.replace(/[^a-zA-Z0-9.:_-]/g, '').slice(0, 64) || 'local';
  }
  return 'local';
}

/**
 * Simple in-memory sliding-window rate limiter keyed by client IP with bounded map size
 * so spoofed headers cannot exhaust server memory.
 */
export function createRateLimiter(config: RateLimitConfig): RateLimiter {
  const { limit, windowMs, maxEntries = DEFAULT_MAX_ENTRIES } = config;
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
    while (buckets.size > maxEntries) {
      const oldestKey = buckets.keys().next().value;
      if (oldestKey === undefined) break;
      buckets.delete(oldestKey);
    }
  };

  return {
    check(request: Request, now = Date.now()): RateLimitResult {
      const ip = extractClientIp(request);
      if (buckets.size >= maxEntries) {
        prune(now);
      }

      const cutoff = now - windowMs;
      const existing = buckets.get(ip) ?? [];
      const recent = existing.filter((t) => t > cutoff);

      if (recent.length >= limit) {
        const oldestInWindow = recent[0];
        const retryAfterMs = Math.max(1_000, oldestInWindow + windowMs - now);
        buckets.set(ip, recent);
        return {
          allowed: false,
          limit,
          remaining: 0,
          retryAfterSeconds: Math.ceil(retryAfterMs / 1_000),
          ip,
        };
      }

      recent.push(now);
      // Refresh insertion order for LRU-like eviction when capped
      buckets.delete(ip);
      buckets.set(ip, recent);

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
  };
}

export function rateLimitResponse(result: RateLimitResult, routeLabel: string): Response {
  return Response.json(
    {
      error: `Rate limit exceeded on ${routeLabel} (${result.limit} requests/min per IP). Retry in ${result.retryAfterSeconds}s or use the offline local fallback.`,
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

export function resetAllRateLimiters(): void {
  investigationWriteLimiter.reset();
  briefRateLimiter.reset();
  playbookRateLimiter.reset();
}
