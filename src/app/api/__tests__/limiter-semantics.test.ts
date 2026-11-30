import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  analyzeGlobalLimiter,
  analyzeIpLimiter,
  briefRateLimiter,
  consumeAiBudget,
  extractClientIp,
  playbookRateLimiter,
  resetAllRateLimiters,
} from '@/lib/ai/rateLimit';
import { POST as analyze } from '../analyze/route';

const T0 = 1_700_000_000_000;
beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(T0);
  vi.stubEnv('AI_MINUTE_LIMIT', '');
  vi.stubEnv('AI_DAILY_LIMIT', '');
  vi.stubEnv('VERCEL', '');
  resetAllRateLimiters();
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
});

const req = (ip: string) =>
  new Request('http://t/api/analyze', { method: 'POST', body: '{"text":"x"}', headers: { 'x-real-ip': ip } });
const at = (ms: number) => vi.setSystemTime(T0 + ms);
const burst = async (n: number, ip: string) => {
  let ok = 0;
  for (let i = 0; i < n; i++) if ((await analyze(req(ip))).status === 200) ok++;
  return ok;
};
const fillGlobal = async () => {
  for (let i = 1; i <= 5; i++) expect(await burst(60, `10.0.0.${i}`)).toBe(60);
};

describe('analyze limits', () => {
  it('slides: still closed at 59.999s, open at 60.000s, and rejections do not extend it', async () => {
    expect(await burst(60, 'a')).toBe(60);
    at(30_000);
    expect(await burst(20, 'a')).toBe(0);
    at(59_999);
    expect(await burst(1, 'a')).toBe(0);
    at(60_000);
    expect(await burst(61, 'a')).toBe(60);
  });

  it('caps 5 IPs at 300 a minute with the same window boundaries', async () => {
    await fillGlobal();
    at(59_999);
    expect(await burst(1, '10.0.0.9')).toBe(0);
    at(60_000);
    expect(await burst(1, '10.0.0.9')).toBe(1);
  });

  it('one IP sending 1,000 requests gets 60 and leaves the other 240 for others', async () => {
    expect(await burst(1_000, 'noisy')).toBe(60);
    let others = 0;
    for (let i = 0; i < 240; i++) others += await burst(1, `10.2.0.${i}`);
    expect(others).toBe(240);
  });

  it('a globally rejected request consumes no slot in either limiter', async () => {
    await fillGlobal();
    at(1_000);
    expect(await burst(100, 'late')).toBe(0);
    expect(analyzeIpLimiter.size()).toBe(5);
    // The full per-IP allowance is still there once the global window clears.
    at(60_000);
    expect(await burst(61, 'late')).toBe(60);
  });

  it('a per-IP rejected request consumes no global slot', async () => {
    await burst(500, 'noisy');
    // 300 - 60 accepted, and the peek itself reports without recording.
    expect(analyzeGlobalLimiter.check(req('x'), Date.now(), false).remaining).toBe(240);
    expect(analyzeGlobalLimiter.check(req('x'), Date.now(), false).remaining).toBe(240);
  });

  it('a restart (reset) forgets every window', async () => {
    await fillGlobal();
    resetAllRateLimiters();
    expect(await burst(1, '10.0.0.1')).toBe(1);
  });
});

describe.each([
  ['brief', briefRateLimiter],
  ['playbook', playbookRateLimiter],
])('AI %s route limit', (_name, limiter) => {
  const ok = (now: number) => limiter.check(req('a'), now).allowed;
  it('allows 10 a minute per IP and reopens at exactly 60s', () => {
    for (let i = 0; i < 10; i++) expect(ok(T0)).toBe(true);
    expect(ok(T0 + 59_999)).toBe(false);
    expect(limiter.check(req('b'), T0).allowed).toBe(true);
    expect(ok(T0 + 60_000)).toBe(true);
  });
});

describe('server AI budget', () => {
  const spend = (n: number, now: number) => Array.from({ length: n }, () => consumeAiBudget(now)).filter((r) => r === null).length;

  it('30 a minute, reopening at exactly 60s; rejections do not extend it', () => {
    expect(spend(31, T0)).toBe(30);
    expect(spend(50, T0 + 59_999)).toBe(0);
    expect(spend(31, T0 + 60_000)).toBe(30);
  });

  it('200 in a rolling 24h, reopening at exactly 24h', () => {
    vi.stubEnv('AI_MINUTE_LIMIT', '200');
    expect(spend(201, T0)).toBe(200);
    expect(spend(1, T0 + 86_399_999)).toBe(0);
    expect(spend(201, T0 + 86_400_000)).toBe(200);
  });

  it('a restart (reset) forgets what was spent', () => {
    spend(30, T0);
    resetAllRateLimiters();
    expect(spend(1, T0)).toBe(1);
  });
});

describe('x-vercel-forwarded-for', () => {
  const r = new Request('http://t', { headers: { 'x-vercel-forwarded-for': '192.0.2.1', 'x-real-ip': '192.0.2.2' } });
  it('is ignored off Vercel', () => {
    expect(extractClientIp(r)).toBe('192.0.2.2');
  });
  it('is read when VERCEL is set', () => {
    vi.stubEnv('VERCEL', '1');
    expect(extractClientIp(r)).toBe('192.0.2.1');
  });
});
