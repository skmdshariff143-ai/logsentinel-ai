import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  analyzeGlobalLimiter,
  consumeAiBudget,
  createRateLimiter,
  extractClientIp,
  resetAllRateLimiters,
} from '@/lib/ai/rateLimit';
import { generateInvestigationBrief, buildRedactedEvidence } from '@/lib/investigation/brief';
import { buildInvestigations } from '@/lib/investigation/builder';
import { generatePlaybook } from '@/lib/playbook/llm';
import { analyzeLogs } from '@/lib/detection';
import { MAX_CHARS } from '@/lib/detection/lines';
import { MAX_ANALYZE_BODY_BYTES, POST as analyze } from '../analyze/route';

const gemini = vi.hoisted(() => vi.fn());
const groq = vi.hoisted(() => vi.fn());
vi.mock('@google/genai', () => ({
  GoogleGenAI: class {
    models = { generateContent: gemini };
  },
  Type: {},
}));
vi.mock('groq-sdk', () => ({
  default: class {
    chat = { completions: { create: groq } };
  },
}));

beforeEach(() => {
  resetAllRateLimiters();
  gemini.mockReset().mockResolvedValue({ text: '{}' });
  groq.mockReset().mockResolvedValue({ choices: [] });
  vi.stubEnv('GEMINI_API_KEY', 'server-key');
  vi.stubEnv('GROQ_API_KEY', '');
  vi.stubEnv('AI_MINUTE_LIMIT', '');
  vi.stubEnv('AI_DAILY_LIMIT', '');
});
afterEach(() => {
  vi.unstubAllEnvs();
});

const event = { category: 'Brute Force' as const, ip: '203.0.113.7', severity: 'High' as const, riskScore: 88 };
const packet = () => {
  const log = Array.from(
    { length: 6 },
    (_, i) => `Mar 14 10:00:0${i} w sshd[${i}]: Failed password for alice from 198.51.100.77 port 22 ssh2`,
  ).join('\n');
  const { incidents } = buildInvestigations(analyzeLogs(log), { datasetSource: 'test', isSynthetic: true });
  return buildRedactedEvidence(incidents[0]);
};
const spend = (n: number, now: number) => Array.from({ length: n }, () => consumeAiBudget(now));
const allowed = (results: (string | null)[]) => results.filter((r) => r === null).length;

describe('global AI spend budget', () => {
  const t0 = 1_700_000_000_000;

  it('defaults to 30 per minute and 200 per day', () => {
    expect(allowed(spend(31, t0))).toBe(30);
    let total = 30;
    for (let minute = 1; minute < 10; minute++) total += allowed(spend(31, t0 + minute * 61_000));
    expect(total).toBe(200);
    expect(consumeAiBudget(t0 + 3_600_000)).toMatch(/^AI request budget reached .*200 per day/);
    expect(consumeAiBudget(t0 + 86_400_000 + 1)).toBeNull();
  });

  it.each(['abc', '-1', '1.5', ' ', '1e3'])('invalid value %j falls back to the default', (value) => {
    vi.stubEnv('AI_MINUTE_LIMIT', value);
    expect(allowed(spend(31, t0))).toBe(30);
  });

  it.each(['AI_MINUTE_LIMIT', 'AI_DAILY_LIMIT'])('%s=0 disables external calls', async (name) => {
    vi.stubEnv(name, '0');
    const brief = await generateInvestigationBrief(packet());
    const playbook = await generatePlaybook(event, { provider: 'auto' });
    expect(gemini).not.toHaveBeenCalled();
    expect(brief.mode).toBe('local');
    expect(brief.fallbackReason).toMatch(/^AI request budget reached/);
    expect(playbook.engine).toBe('offline');
    expect(playbook.fallbackReason).toMatch(/^AI request budget reached/);
  });

  it('is shared by brief and playbook, and stops the provider call once spent', async () => {
    vi.stubEnv('AI_MINUTE_LIMIT', '1');
    await generateInvestigationBrief(packet());
    const playbook = await generatePlaybook(event, { provider: 'gemini' });
    expect(gemini).toHaveBeenCalledTimes(1);
    expect(playbook.fallbackReason).toMatch(/^AI request budget reached/);
  });

  it('is not consumed by offline or no-key requests', async () => {
    vi.stubEnv('AI_MINUTE_LIMIT', '1');
    await generatePlaybook(event, { provider: 'offline' });
    await generatePlaybook(event, { provider: 'groq' });
    vi.stubEnv('GEMINI_API_KEY', '');
    await generatePlaybook(event, { provider: 'auto' });
    await generateInvestigationBrief(packet());
    expect(consumeAiBudget()).toBeNull();
  });

  it("neither consumes nor is blocked by a caller's own key, but a blank one spends the server key", async () => {
    vi.stubEnv('AI_MINUTE_LIMIT', '1');
    await generatePlaybook(event, { provider: 'gemini', apiKey: 'caller-key' });
    await generatePlaybook(event, { provider: 'auto', apiKey: 'gsk_caller' });
    await generatePlaybook(event, { provider: 'gemini', apiKey: '   ' });
    await generatePlaybook(event, { provider: 'gemini', apiKey: 'caller-key' });
    expect(gemini).toHaveBeenCalledTimes(3);
    expect(groq).toHaveBeenCalledTimes(1);
    expect(consumeAiBudget()).toMatch(/^AI request budget reached/);
  });
});

describe('client identity and bounded limiter', () => {
  const req = (headers: Record<string, string>) => new Request('http://t/x', { headers });

  it('prefers x-vercel-forwarded-for (on Vercel), then x-real-ip, then x-forwarded-for', () => {
    vi.stubEnv('VERCEL', '1');
    const headers: Record<string, string> = {
      'x-vercel-forwarded-for': '192.0.2.1',
      'x-real-ip': '192.0.2.2',
      'x-forwarded-for': '192.0.2.3, 10.0.0.1',
    };
    expect(extractClientIp(req(headers))).toBe('192.0.2.1');
    delete headers['x-vercel-forwarded-for'];
    expect(extractClientIp(req(headers))).toBe('192.0.2.2');
    delete headers['x-real-ip'];
    expect(extractClientIp(req(headers))).toBe('192.0.2.3');
    expect(extractClientIp(req({}))).toBe('local');
  });

  it('never tracks more than maxEntries spoofed IPs and prunes expired ones', () => {
    const limiter = createRateLimiter({ limit: 5, windowMs: 1_000, maxEntries: 10 });
    for (let i = 0; i < 500; i++) {
      limiter.check(req({ 'x-real-ip': `10.0.${i >> 8}.${i & 255}` }), 5_000);
      expect(limiter.size()).toBeLessThanOrEqual(10);
    }
    limiter.check(req({ 'x-real-ip': '192.0.2.9' }), 10_000);
    expect(limiter.size()).toBe(1);
  });
});

const post = (body: BodyInit, headers: Record<string, string> = {}) =>
  analyze(new Request('http://t/api/analyze', { method: 'POST', body, headers, duplex: 'half' } as RequestInit));
const stream = (bytes: number) => {
  let left = bytes;
  const state = { cancelled: false, sent: 0 };
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (left <= 0) return controller.close();
      const size = Math.min(left, 65_536);
      left -= size;
      state.sent += size;
      controller.enqueue(new Uint8Array(size).fill(32));
    },
    cancel() {
      state.cancelled = true;
    },
  });
  return { body, state };
};
// ASCII-only JSON, as e.g. Python's json.dumps emits it: every non-ASCII UTF-16 unit becomes 6 bytes.
const asciiJson = (text: string) =>
  JSON.stringify({ text }).replace(/[\u0080-￿]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

describe('POST /api/analyze body cap', () => {
  const pad = (line: string) => line.repeat(Math.ceil(MAX_CHARS / line.length)).slice(0, MAX_CHARS);

  it.each([
    ['quote-heavy Apache', JSON.stringify({ text: pad(`1.1.1.1 - - [10/Oct/2023:13:55:36 +0000] "GET /${'"'.repeat(80)} HTTP/1.1" 200 5 "-" "x"\n`) })],
    ['multi-byte', JSON.stringify({ text: '漢'.repeat(MAX_CHARS) })],
    ['ASCII-escaped multi-byte', asciiJson('漢'.repeat(MAX_CHARS))],
    ['control characters', JSON.stringify({ text: '\u0001'.repeat(MAX_CHARS) })],
  ])('accepts an exactly-at-the-limit %s input', async (_name, body) => {
    expect((await post(body)).status).toBe(200);
  }, 60_000);

  it('accepts a body of exactly the byte cap', async () => {
    const body = '{"text":"a"}'.padEnd(MAX_ANALYZE_BODY_BYTES, ' ');
    expect((await post(body, { 'content-length': String(body.length) })).status).toBe(200);
  });

  it('rejects an oversized Content-Length without reading the body', async () => {
    const { body, state } = stream(1_000_000);
    const res = await post(body, { 'content-length': String(MAX_ANALYZE_BODY_BYTES + 1) });
    expect(res.status).toBe(413);
    expect((await res.json()).error).toMatch(/too large/);
    expect(state.sent).toBeLessThan(200_000);
  });

  it.each([['missing', {}], ['false', { 'content-length': '10' }]])(
    'stops reading an oversized body when Content-Length is %s',
    async (_name, headers) => {
      const { body, state } = stream(MAX_ANALYZE_BODY_BYTES * 3);
      const res = await post(body, headers as Record<string, string>);
      expect(res.status).toBe(413);
      expect(state.cancelled).toBe(true);
      expect(state.sent).toBeLessThan(MAX_ANALYZE_BODY_BYTES + 200_000);
    },
  );

  it('still answers 400 for invalid JSON and an empty body', async () => {
    expect((await post('{bad')).status).toBe(400);
    expect((await analyze(new Request('http://t/api/analyze', { method: 'POST' }))).status).toBe(400);
  });
});

describe('POST /api/analyze rate limits', () => {
  const body = JSON.stringify({ text: 'x' });
  const from = (ip: string) => post(body, { 'x-real-ip': ip });

  it('allows 60 per minute per IP, then 429 with Retry-After before reading the body', async () => {
    for (let i = 0; i < 60; i++) expect((await from('192.0.2.1')).status).toBe(200);
    const request = new Request('http://t/api/analyze', { method: 'POST', body, headers: { 'x-real-ip': '192.0.2.1' } });
    const res = await analyze(request);
    expect(res.status).toBe(429);
    expect(request.bodyUsed).toBe(false);
    expect(Number(res.headers.get('Retry-After'))).toBeGreaterThan(0);
    expect((await res.json()).error).toMatch(/^Too many log analyses from your network .*Wait \d+ seconds/);
    expect((await from('192.0.2.2')).status).toBe(200);
  });

  it('caps all clients together at 300 per minute; per-IP rejections do not count', async () => {
    for (let i = 0; i < 100; i++) await from('192.0.2.50');
    for (let i = 0; i < 240; i++) expect((await from(`10.1.${i >> 6}.${i & 63}`)).status).toBe(200);
    const res = await from('198.51.100.1');
    expect(res.status).toBe(429);
    expect(res.headers.get('Retry-After')).toBeTruthy();
    expect((await res.json()).error).toMatch(/^The server is receiving too many log analyses/);
    expect(analyzeGlobalLimiter.size()).toBe(1);
  });
});
