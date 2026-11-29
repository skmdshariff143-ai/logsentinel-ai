import { describe, it, expect, vi, beforeEach } from 'vitest';
import { playbookRateLimiter } from '@/lib/ai/rateLimit';
import { POST as analyze } from '../analyze/route';
import { POST as playbook } from '../playbook/route';

const req = (body: unknown, headers: Record<string, string> = {}, raw = false) =>
  new Request('http://localhost/api', { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: raw ? (body as string) : JSON.stringify(body) });

describe('POST /api/analyze', () => {
  it('analyzes valid text', async () => {
    const r = await analyze(req({ text: '1.1.1.1 - - [10/Oct/2023:13:55:36 +0000] "GET /a HTTP/1.1" 200 5 "-" "x"' }));
    expect(r.status).toBe(200);
    const j = await r.json();
    expect(j.summary.total).toBe(1);
    expect(j.events).toHaveLength(1);
  });
  it.each([[{}], [{ text: 5 }], [{ text: null }], [[]], ['nope']])('400 on bad body %j', async (b) => {
    expect((await analyze(req(b))).status).toBe(400);
  });
  it('400 on invalid JSON', async () => {
    expect((await analyze(req('{bad', {}, true))).status).toBe(400);
  });
  it('413 on >2,000,000 chars', async () => {
    const r = await analyze(req({ text: 'a'.repeat(2_000_001) }));
    expect(r.status).toBe(413);
    expect(await r.json()).toHaveProperty('error');
  });
  it('413 on >20,000 lines', async () => {
    expect((await analyze(req({ text: 'x\n'.repeat(20_001) }))).status).toBe(413);
  });
});

describe('POST /api/playbook', () => {
  const event = { category: 'Brute Force', ip: '203.0.113.7', severity: 'High', riskScore: 88 };
  beforeEach(() => {
    playbookRateLimiter.reset();
    vi.stubEnv('GEMINI_API_KEY', '');
    vi.stubEnv('GROQ_API_KEY', '');
  });
  it('offline provider returns playbook with real IP', async () => {
    const r = await playbook(req({ event, provider: 'offline' }));
    expect(r.status).toBe(200);
    const j = await r.json();
    expect(j.engine).toBe('offline');
    expect(j.playbook.containment_commands.join(' ')).toContain('203.0.113.7');
  });
  it('auto without keys falls back to offline', async () => {
    const j = await (await playbook(req({ event, provider: 'auto' }))).json();
    expect(j.engine).toBe('offline');
    expect(j.fallbackReason).toBeTruthy();
  });
  it('never echoes the api key header', async () => {
    const r = await playbook(req({ event, provider: 'offline' }, { 'x-llm-api-key': 'SECRET-KEY-123' }));
    expect(JSON.stringify(await r.json())).not.toContain('SECRET-KEY-123');
  });
  it('malicious ip is neutralised', async () => {
    const j = await (await playbook(req({ event: { ...event, ip: '1.1.1.1; rm -rf /' }, provider: 'offline' }))).json();
    expect(JSON.stringify(j)).not.toContain('rm -rf');
  });
  it.each([
    [{ provider: 'offline' }],
    [{ event: { ...event, category: 'Nope' }, provider: 'offline' }],
    [{ event: { ...event, severity: 'Huge' }, provider: 'offline' }],
    [{ event: { ...event, riskScore: 'x' }, provider: 'offline' }],
    [{ event, provider: 'evil' }],
  ])('400 on invalid payload %#', async (b) => {
    expect((await playbook(req(b))).status).toBe(400);
  });
  it('enforces 10 req/min per IP rate limit with 429 and Retry-After', async () => {
    for (let i = 0; i < 10; i++) {
      const r = await playbook(req({ event, provider: 'offline' }, { 'x-forwarded-for': '198.51.100.10' }));
      expect(r.status).toBe(200);
    }
    const blocked = await playbook(req({ event, provider: 'offline' }, { 'x-forwarded-for': '198.51.100.10' }));
    expect(blocked.status).toBe(429);
    expect(Number(blocked.headers.get('retry-after'))).toBeGreaterThan(0);

    // Different IP is unaffected
    const otherIp = await playbook(req({ event, provider: 'offline' }, { 'x-forwarded-for': '198.51.100.11' }));
    expect(otherIp.status).toBe(200);
  });
});
