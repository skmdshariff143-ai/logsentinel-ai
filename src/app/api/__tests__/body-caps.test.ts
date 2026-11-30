import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { consumeAiBudget, resetAllRateLimiters } from '@/lib/ai/rateLimit';
import { buildRedactedEvidence } from '@/lib/investigation/localSummary';
import { buildInvestigations } from '@/lib/investigation/builder';
import { toPlaybookInput } from '@/lib/client/api';
import { analyzeLogs } from '@/lib/detection';
import type { InvestigationCase } from '@/lib/investigation/types';
import type { DetectionEvent } from '@/lib/detection/types';
import { MAX_BRIEF_BODY_BYTES, POST as brief } from '../brief/route';
import { MAX_PLAYBOOK_BODY_BYTES, POST as playbook } from '../playbook/route';

const provider = vi.hoisted(() => vi.fn());
vi.mock('@google/genai', () => ({
  GoogleGenAI: class {
    models = { generateContent: provider };
  },
  Type: {},
}));
vi.mock('groq-sdk', () => ({
  default: class {
    chat = { completions: { create: provider } };
  },
}));

beforeEach(() => {
  resetAllRateLimiters();
  provider.mockReset().mockResolvedValue({ text: '{}', choices: [] });
  vi.stubEnv('GEMINI_API_KEY', 'server-key');
  vi.stubEnv('AI_MINUTE_LIMIT', '3');
  vi.stubEnv('AI_DAILY_LIMIT', '');
});
afterEach(() => {
  vi.unstubAllEnvs();
});

// 20,000-line credential-stuffing log: many accounts and events, plus accepted logins that produce login links.
const stuffing = buildInvestigations(
  analyzeLogs(
    Array.from({ length: 20_000 }, (_, i) => {
      const clock = `10:${String(Math.floor(i / 600) % 60).padStart(2, '0')}:${String(Math.floor(i / 10) % 60).padStart(2, '0')}`;
      const user = `user${i % 400}-${'x'.repeat(60)}`;
      const verb = i % 500 === 499 ? 'Accepted' : 'Failed';
      return `Mar 14 ${clock} w sshd[${i}]: ${verb} password for ${user} from 198.51.100.77 port 22 ssh2`;
    }).join('\n'),
  ),
  { datasetSource: 'stuffing.log', isSynthetic: true },
).incidents[0];

// A lone surrogate is the most expensive UTF-16 unit in JSON (6 bytes, \udXXX) and survives redaction.
const WORST = '\ud800'.repeat(9_000);
const many = <T>(n: number, make: (i: number) => T) => Array.from({ length: n }, (_, i) => make(i));

function inflate(c: InvestigationCase, fill: string): InvestigationCase {
  const ids = many(100, (i) => `EVT-${19_901 + i}`);
  return {
    ...c,
    id: fill,
    title: fill,
    sourceIp: fill,
    datasetSource: fill,
    format: 'apache',
    timeWindow: { ...c.timeWindow, label: fill },
    affectedAccounts: many(100, () => fill),
    eventIds: ids,
    failureEventIds: ids,
    successAfterFailureEventIds: ids,
    events: ids.map((eventId) => ({
      ...c.events[0],
      eventId,
      timestamp: fill,
      username: fill,
      path: fill,
      method: fill,
      ruleIds: many(50, () => fill),
    })),
    rules: many(40, () => ({ ...c.rules[0], ruleId: fill, description: fill, threshold: fill, eventIds: ids })),
    anomaly: { ...c.anomaly, triggers: many(40, () => fill), eventIds: ids },
    baseline: { ...c.baseline, note: fill },
    loginLinks: many(10, () => ({
      ...c.loginLinks[0],
      account: fill,
      sourceIp: fill,
      observed: fill,
      failureEventIds: ids,
      successEventId: ids[0],
    })),
  };
}

const hugeEvent = (fill: string): DetectionEvent => {
  const e = stuffing.events[0].sourceEvent;
  return {
    ...e,
    log: { ...e.log, ip: fill, path: fill, username: fill },
    rule: { ...e.rule, matches: many(60, () => ({ ruleId: fill, category: e.category, description: fill, confidence: 99 })) },
    anomaly: { ...e.anomaly, triggers: many(60, () => fill) },
  };
};

const send = (route: typeof brief, body: BodyInit, headers: Record<string, string> = {}) =>
  route(new Request('http://t/x', { method: 'POST', body, headers, duplex: 'half' } as RequestInit));

describe('largest request the UI can build', () => {
  it('starts from a real 20,000-line credential-stuffing case', () => {
    expect(stuffing.affectedAccounts.length).toBeGreaterThan(300);
    expect(stuffing.loginLinks.length).toBeGreaterThan(3);
  });

  it.each([
    ['real 20,000-line case', () => stuffing],
    ['multibyte', () => inflate(stuffing, '漢'.repeat(9_000))],
    ['control characters', () => inflate(stuffing, `a${'\u0001'.repeat(9_000)}`)],
    ['worst case', () => inflate(stuffing, WORST)],
  ])('brief packet (%s) fits with headroom and is accepted', async (name, incident) => {
    const body = JSON.stringify({ evidence: buildRedactedEvidence(incident()) });
    // The documented bound on the largest brief request the UI can build.
    expect(Buffer.byteLength(body)).toBeLessThan(175_000);
    expect(Buffer.byteLength(body) * 1.25).toBeLessThan(MAX_BRIEF_BODY_BYTES);
    expect((await send(brief, body)).status).toBe(200);
  });

  it.each([
    ['multibyte', '漢'.repeat(9_000)],
    ['control characters', '\u0001'.repeat(9_000)],
    ['worst case', WORST],
  ])('playbook input (%s) fits with headroom and is accepted', async (name, fill) => {
    const body = JSON.stringify({ event: toPlaybookInput(hugeEvent(fill)), provider: 'offline' });
    expect(Buffer.byteLength(body)).toBeLessThan(14_000);
    expect(Buffer.byteLength(body) * 1.25).toBeLessThan(MAX_PLAYBOOK_BODY_BYTES);
    expect((await send(playbook, body)).status).toBe(200);
  });
});

describe.each([
  ['brief', brief, () => MAX_BRIEF_BODY_BYTES, () => JSON.stringify({ evidence: buildRedactedEvidence(stuffing) })],
  [
    'playbook',
    playbook,
    () => MAX_PLAYBOOK_BODY_BYTES,
    () => JSON.stringify({ event: { category: 'Brute Force', severity: 'High', riskScore: 80, path: '/é漢' }, provider: 'auto' }),
  ],
] as const)('POST /api/%s body cap', (_name, route, cap, valid) => {
  const padded = (size: number) => {
    const body = valid();
    return body + ' '.repeat(size - Buffer.byteLength(body));
  };
  // Nothing consumed means all three calls of the stubbed budget are still free.
  const expectUntouched = () => {
    expect(provider).not.toHaveBeenCalled();
    expect([1, 2, 3, 4].map(() => consumeAiBudget() === null)).toEqual([true, true, true, false]);
  };
  const chunked = (body: Uint8Array, size: number) => {
    let at = 0;
    return new ReadableStream<Uint8Array>({
      pull(controller) {
        if (at >= body.length) return controller.close();
        controller.enqueue(body.slice(at, (at += size)));
      },
    });
  };

  it('accepts a body of exactly the cap', async () => {
    expect((await send(route, padded(cap()))).status).toBe(200);
    expect(provider).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['honest', () => ({ 'content-length': String(cap() + 1) })],
    ['missing', () => ({})],
    ['false and small', () => ({ 'content-length': '10' })],
  ])('rejects cap+1 with a JSON 413 when Content-Length is %s', async (_n, headers) => {
    const res = await send(route, chunked(Buffer.from(padded(cap() + 1)), 4_096), headers() as Record<string, string>);
    expect(res.status).toBe(413);
    expect((await res.json()).error).toMatch(/too large/);
    expectUntouched();
  });

  it('decodes multibyte characters split across chunks', async () => {
    expect((await send(route, chunked(Buffer.from(valid().replace('{', '{"x":"é漢😀",')), 1))).status).toBe(200);
  }, 30_000);

  it.each([
    ['malformed JSON', '{bad'],
    ['invalid UTF-8 outside a string', new Uint8Array([0xff, 0xfe, 0x7b])],
    ['an empty body', ''],
  ])('answers 400 for %s', async (_n, body) => {
    const res = await send(route, body);
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBeTruthy();
    expectUntouched();
  });

  it('replaces invalid UTF-8 inside a string instead of failing', async () => {
    const body = Buffer.concat([Buffer.from('{"x":"'), Buffer.from([0xc3, 0x28, 0xff]), Buffer.from(`",${valid().slice(1)}`)]);
    expect((await send(route, body)).status).toBe(200);
  });
});
