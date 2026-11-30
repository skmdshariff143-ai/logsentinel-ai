import { describe, it, expect } from 'vitest';
import { DEFAULT_CONFIG, detectHits, mergeConfig } from '../rules';
import { detectIncidents } from '../incidents';
import { fail, ok, MIN } from './helpers';

const cfg = DEFAULT_CONFIG;
const spread = (n: number, span: number) => Array.from({ length: n }, (_, i) => Math.round((i * span) / (n - 1)));

describe('mergeConfig', () => {
  it('has the documented defaults', () => {
    expect(mergeConfig()).toEqual({ windowMs: 10 * MIN, userFailureThreshold: 5, sprayDistinctAccounts: 4, successLinkMs: 10 * MIN, minHistoryEvents: 20 });
  });
  it('clamps out-of-range and non-finite values', () => {
    const c = mergeConfig({ windowMs: 5, userFailureThreshold: 1, sprayDistinctAccounts: 99999, successLinkMs: -1, minHistoryEvents: NaN });
    expect(c.windowMs).toBe(1000);
    expect(c.userFailureThreshold).toBe(2);
    expect(c.sprayDistinctAccounts).toBe(1000);
    expect(c.successLinkMs).toBe(0);
    expect(c.minHistoryEvents).toBe(20);
  });
});

describe('R1 user-failures window boundary (inclusive)', () => {
  const run = (span: number) => detectHits(spread(5, span).map((t) => fail(t, 'alice')), cfg);
  it('hits when last - first is exactly the window', () => {
    const hits = run(10 * MIN);
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ rule: 'user-failures', entity: 'alice', observed: 5, threshold: 5, windowMs: 10 * MIN });
    expect(hits[0].eventIds).toHaveLength(5);
  });
  it('does not hit 1 ms over the window', () => expect(run(10 * MIN + 1)).toEqual([]));
  it('does not hit at threshold - 1', () => expect(detectHits(spread(4, 2 * MIN).map((t) => fail(t, 'alice')), cfg)).toEqual([]));
});

describe('R2 source-spray window boundary (inclusive)', () => {
  const users = ['a', 'b', 'c', 'd'];
  const run = (span: number) => detectHits(spread(4, span).map((t, i) => fail(t, users[i])), cfg);
  it('hits when last - first is exactly the window', () => {
    const hits = run(10 * MIN);
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ rule: 'source-spray', entity: '198.51.100.7', observed: 4, users });
  });
  it('does not hit 1 ms over the window', () => expect(run(10 * MIN + 1)).toEqual([]));
  it('does not hit at threshold - 1 distinct accounts even with many failures', () => {
    const evs = Array.from({ length: 12 }, (_, i) => fail(i * 1000, users[i % 3]));
    expect(detectHits(evs, cfg).filter((h) => h.rule === 'source-spray')).toEqual([]);
  });
  it('ignores events without a source address', () => {
    expect(detectHits(spread(4, MIN).map((t, i) => fail(t, users[i], null)), cfg)).toEqual([]);
  });
});

describe('burst merging', () => {
  it('extends a long continuous burst into one hit', () => {
    const hits = detectHits(Array.from({ length: 30 }, (_, i) => fail(i * MIN, 'alice')), cfg);
    expect(hits).toHaveLength(1);
    expect(hits[0].observed).toBe(30);
  });
  it('keeps separate hits for bursts that are far apart', () => {
    const evs = [...spread(5, MIN).map((t) => fail(t, 'alice')), ...spread(5, MIN).map((t) => fail(t + 60 * MIN, 'alice'))];
    expect(detectHits(evs, cfg)).toHaveLength(2);
  });
});

describe('success correlation', () => {
  const burst = () => spread(5, 4 * MIN).map((t) => fail(t, 'alice'));
  const link = (s: ReturnType<typeof ok>) => detectHits([...burst(), s], cfg)[0].successLinks;

  it('links a success from the burst source shortly after the last failure', () => {
    const s = ok(4 * MIN + 4 * MIN, 'alice');
    expect(link(s)).toEqual([{ eventId: s.id, user: 'alice', srcIp: '198.51.100.7', ts: s.ts, minutesAfterLastFailure: 4, reason: expect.stringContaining('alice') }]);
  });
  it('words a success inside the burst as before the last failure', () => {
    const [l] = link(ok(2 * MIN, 'alice'));
    expect(l.minutesAfterLastFailure).toBe(-2);
    expect(l.reason).toBe('alice signed in from 198.51.100.7, the same source as the failures, 2 min before the last of 5 failures');
  });
  it('links at exactly successLinkMs and not 1 ms later', () => {
    expect(link(ok(4 * MIN + 10 * MIN, 'alice'))).toHaveLength(1);
    expect(link(ok(4 * MIN + 10 * MIN + 1, 'alice'))).toEqual([]);
  });
  it('does not link a different source, a different user, or a success before the first failure', () => {
    expect(link(ok(6 * MIN, 'alice', '192.0.2.99'))).toEqual([]);
    expect(link(ok(6 * MIN, 'bob'))).toEqual([]);
    expect(link(ok(-MIN, 'alice'))).toEqual([]);
  });
  it('links spray successes only for targeted accounts from the spraying source', () => {
    const fails = ['a', 'b', 'c', 'd'].map((u, i) => fail(i * MIN, u));
    const good = ok(6 * MIN, 'c');
    const hit = detectHits([...fails, good, ok(6 * MIN, 'zed'), ok(6 * MIN, 'a', '192.0.2.5')], cfg)[0];
    expect(hit.successLinks.map((l) => l.eventId)).toEqual([good.id]);
  });
});

describe('detectIncidents', () => {
  it('produces no incident for a mistyped password', () => {
    expect(detectIncidents([fail(0, 'alice', '192.0.2.1'), fail(20_000, 'alice', '192.0.2.1'), ok(60_000, 'alice', '192.0.2.1')], cfg)).toEqual([]);
  });
  it('groups twenty-plus related failures into exactly one incident', () => {
    const users = ['a', 'b', 'c', 'd'];
    const evs = Array.from({ length: 24 }, (_, i) => fail(i * 20_000, users[i % 4]));
    expect(detectHits(evs, cfg).length).toBeGreaterThan(1);
    const incidents = detectIncidents(evs, cfg);
    expect(incidents).toHaveLength(1);
    expect(incidents[0].eventIds).toHaveLength(24);
    expect(incidents[0].ruleSignals).toEqual(['source-spray', 'user-failures']);
    expect(incidents[0].entities).toEqual({ users, sources: ['198.51.100.7'] });
  });
  it('builds a complete incident with linked success and time-ordered ids', () => {
    const fails = ['a', 'b', 'c', 'd', 'e'].map((u, i) => fail(i * MIN, u));
    const s = ok(8 * MIN, 'b');
    const [inc] = detectIncidents([s, ...fails], cfg);
    expect(inc.id).toMatch(/^inc-[0-9a-f]{14}$/);
    expect(inc.title).toBe('Password spray from 198.51.100.7 against 5 accounts, followed by a successful login');
    expect(inc.eventIds).toEqual([...fails.map((f) => f.id), s.id]);
    expect(inc.successLinks).toHaveLength(1);
    expect(inc.start).toBe(fails[0].ts);
    expect(inc.end).toBe(s.ts);
  });
  it('merges hits sharing an entity within the window but not beyond it', () => {
    const b1 = Array.from({ length: 5 }, (_, i) => fail(i * 1000, 'alice'));
    const near = Array.from({ length: 5 }, (_, i) => fail(10 * MIN + 2000 + i * 1000, 'alice'));
    const far = Array.from({ length: 5 }, (_, i) => fail(60 * MIN + i * 1000, 'alice'));
    expect(detectIncidents([...b1, ...near], cfg)).toHaveLength(1);
    expect(detectIncidents([...b1, ...far], cfg)).toHaveLength(2);
  });
  it('keeps unrelated entities in separate incidents', () => {
    const a = Array.from({ length: 5 }, (_, i) => fail(i * 1000, 'alice', '192.0.2.1'));
    const b = Array.from({ length: 5 }, (_, i) => fail(i * 1000, 'bob', '192.0.2.2'));
    expect(detectIncidents([...a, ...b], cfg)).toHaveLength(2);
  });
  it('gives the same incidents for the same input regardless of input order', () => {
    const evs = Array.from({ length: 6 }, (_, i) => fail(i * 1000, 'alice'));
    expect(detectIncidents([...evs].reverse(), cfg)).toEqual(detectIncidents(evs, cfg));
  });
});
