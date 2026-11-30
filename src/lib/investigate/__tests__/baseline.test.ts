import { describe, it, expect } from 'vitest';
import { assessIncident, unusualnessIndex } from '../baseline';
import { detectIncidents } from '../incidents';
import { DEFAULT_CONFIG } from '../rules';
import type { AuthEvent } from '../types';
import { fail, ok, MIN } from './helpers';

const cfg = DEFAULT_CONFIG;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const DAY0 = Date.UTC(2026, 2, 2);
const ATTACK_DAY = Date.UTC(2026, 2, 16);

/** `days` days of three logins per day starting at 09:00 UTC. */
const history = (user: string, ip: string, days: number, hour = 9) =>
  Array.from({ length: days * 3 }, (_, k) => ok(Math.floor(k / 3) * DAY + hour * HOUR + (k % 3) * HOUR, user, ip, DAY0));

const burst = (user: string, n: number, hour = 14, ip = '198.51.100.7') => Array.from({ length: n }, (_, i) => fail(hour * HOUR + i * 20_000, user, ip, ATTACK_DAY));

function assess(events: AuthEvent[]) {
  const [inc] = detectIncidents(events, cfg);
  return { inc, a: assessIncident(inc, events, cfg) };
}

describe('unusualnessIndex', () => {
  it('is 0 at z<=0, monotonic, and 100*(1-exp(-z/4)) otherwise', () => {
    expect(unusualnessIndex(-3)).toBe(0);
    expect(unusualnessIndex(0)).toBe(0);
    expect(unusualnessIndex(4)).toBeCloseTo(63.2, 1);
    expect(unusualnessIndex(8)).toBeGreaterThan(unusualnessIndex(4));
    expect(unusualnessIndex(1000)).toBeLessThanOrEqual(100);
  });
});

describe('assessIncident', () => {
  it('scores unusual failure bursts against the account history', () => {
    const { a } = assess([...history('alice', '192.0.2.10', 10), ...burst('alice', 8)]);
    expect(a.status).toBe('ok');
    expect(a.historyEvents).toBe(30);
    expect(a.historyDays).toBe(10);
    const o = a.observations.find((x) => x.feature === 'failureCount')!;
    expect(o).toMatchObject({ entity: 'alice', observed: 8, baselineMean: 0, baselineStd: 0 });
    expect(o.z).toBe(8);
    const rate = a.observations.find((x) => x.feature === 'failureRate')!;
    expect(rate).toMatchObject({ observed: 1, baselineMean: 0, z: 10 });
    expect(a.score).toBeCloseTo(91.8, 1);
    expect(o.text).toBe('8 failed logins for alice in 10 min; in the earlier 14 days this account averaged 0.0 per 10 min (std 0.0)');
    expect(a.note).toContain("unusualness index relative to this entity's earlier activity, not a probability of compromise");
  });

  it('computes source baselines over zero-filled windowMs buckets', () => {
    const nat = '203.0.113.10';
    const hist = [...history('bob', nat, 10), ...history('carol', nat, 10)];
    const prior = Array.from({ length: 14 }, (_, d) => [fail(d * DAY + 13 * HOUR + 30 * MIN + 1000, 'bob', nat, DAY0), fail(d * DAY + 13 * HOUR + 30 * MIN + 2000, 'carol', nat, DAY0)]).flat();
    const attack = ['u1', 'u2', 'u3', 'u4', 'u5', 'u6'].map((u, i) => fail(3 * HOUR + i * 30_000, u, nat, ATTACK_DAY));
    const events = [...hist, ...prior, ...attack];
    const { inc, a } = assess(events);
    const o = a.observations.find((x) => x.feature === 'distinctAccounts')!;
    const first = Math.min(...events.filter((e) => e.tsMs < inc.startMs).map((e) => e.tsMs));
    const n = Math.ceil((inc.startMs - first) / (10 * MIN));
    const mean = 28 / n;
    const std = Math.sqrt(56 / n - mean * mean);
    expect(o.observed).toBe(6);
    expect(o.baselineMean).toBeCloseTo(mean, 3);
    expect(o.baselineStd).toBeCloseTo(std, 3);
    expect(o.z).toBeCloseTo((6 - mean) / Math.max(std, 1), 3);
    expect(o.text).toBe(`6 distinct accounts failed from ${nat} in 10 min; in the earlier 14 days this source averaged ${mean.toFixed(1)} per 10 min (std ${std.toFixed(1)})`);
  });

  it('compares a linked login hour with the user earlier login hours', () => {
    const attackers = ['bob', 'carol', 'dave', 'alice'];
    const events = [...history('alice', '192.0.2.10', 10), ...attackers.map((u, i) => fail(3 * HOUR + i * 30_000, u, '198.51.100.7', ATTACK_DAY)), ok(3 * HOUR + 4 * MIN, 'alice', '198.51.100.7', ATTACK_DAY)];
    const { a } = assess(events);
    const o = a.observations.find((x) => x.feature === 'loginHour')!;
    expect(o.observed).toBe(3);
    expect(o.baselineMean).toBe(10);
    expect(o.z).toBeGreaterThan(2);
    expect(o.text).toBe('alice signed in at 03:00 UTC; earlier successful logins centre on 10:00 UTC (7 h away) and 0% of 30 earlier successes were within +/-1 h of this hour');
  });

  it('reports insufficient history for a new account and gives no score', () => {
    const { a } = assess([...history('newbie', '192.0.2.50', 2), ...burst('newbie', 8)]);
    expect(a.status).toBe('insufficient-history');
    expect(a.score).toBeNull();
    expect(a.observations).toEqual([]);
    expect(a.note).toMatch(/insufficient history/i);
    expect(a.note).toContain('rules only');
  });

  it('needs at least 3 distinct earlier days even with enough events', () => {
    const many = Array.from({ length: 30 }, (_, k) => ok(9 * HOUR + k * 10 * MIN, 'alice', '192.0.2.10', DAY0));
    const { a } = assess([...many, ...burst('alice', 6)]);
    expect(a.historyEvents).toBe(30);
    expect(a.historyDays).toBe(1);
    expect(a.status).toBe('insufficient-history');
  });

  it('does not use events at or after the incident start (no leakage)', () => {
    const base = [...history('alice', '192.0.2.10', 10), ...burst('alice', 8)];
    const [inc0] = detectIncidents(base, cfg);
    const before = assessIncident(inc0, base, cfg);
    const future = [...Array.from({ length: 200 }, (_, i) => fail(5 * DAY + i * 20_000, 'alice', '198.51.100.7', ATTACK_DAY)), ...Array.from({ length: 40 }, (_, i) => ok(6 * DAY + i * HOUR, 'alice', '192.0.2.10', ATTACK_DAY))];
    const all = [...base, ...future];
    const incident = detectIncidents(all, cfg).find((i) => i.id === inc0.id)!;
    expect(incident).toBeDefined();
    expect(assessIncident(incident, all, cfg)).toEqual(before);
  });

  it('treats an event at the incident start as part of the incident, not history', () => {
    const base = [...history('alice', '192.0.2.10', 10), ...burst('alice', 8)];
    const [inc] = detectIncidents(base, cfg);
    const eventAt = (offset: number) => ok(offset, 'alice', '192.0.2.10', inc.startMs);
    expect(assessIncident(inc, [...base, eventAt(0)], cfg).historyEvents).toBe(30);
    expect(assessIncident(inc, [...base, eventAt(-1)], cfg).historyEvents).toBe(31);
  });

  it('never calls the score a probability in observation text', () => {
    const { a } = assess([...history('alice', '192.0.2.10', 10), ...burst('alice', 8)]);
    expect(a.observations.every((o) => !/probab/i.test(o.text))).toBe(true);
  });
});
