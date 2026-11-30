import { describe, it, expect } from 'vitest';
import { contextFor, labelFor, prioritize, rankIncidents } from '../priority';
import { detectIncidents } from '../incidents';
import { DEFAULT_CONFIG } from '../rules';
import type { AnomalyAssessment, AuthEvent, Incident, ScoredIncident } from '../types';
import { fail, ok, MIN } from './helpers';

const cfg = DEFAULT_CONFIG;
const sprayEvents = (n: number, withSuccess: boolean, base?: number): AuthEvent[] => {
  const fails = Array.from({ length: n }, (_, i) => fail(i * 30_000, `u${i}`, '198.51.100.7', base));
  return withSuccess ? [...fails, ok(n * 30_000 + 4 * MIN, 'u0', '198.51.100.7', base)] : fails;
};
const one = (evs: AuthEvent[]): Incident => detectIncidents(evs, cfg)[0];
const anomaly = (score: number | null): AnomalyAssessment => ({ status: score === null ? 'insufficient-history' : 'ok', score, historyEvents: 0, historyDays: 0, observations: [], note: '' });

describe('labelFor', () => {
  it('uses >=70 High, >=40 Medium, else Low', () => {
    expect([69, 70, 39, 40, 0, 100].map(labelFor)).toEqual(['Medium', 'High', 'Low', 'Medium', 'Low', 'High']);
  });
});

describe('prioritize', () => {
  it('adds base, success link and extra-account points with a plain-English explanation', () => {
    const p = prioritize(one(sprayEvents(7, true)), anomaly(null), cfg);
    expect(p.rulePoints).toBe(90);
    expect(p.explanation.join('\n')).toMatch(/40.*source-spray/);
    expect(p.explanation.join('\n')).toMatch(/\+40.*successful login/);
    expect(p.explanation.join('\n')).toMatch(/\+10.*7 distinct accounts.*4/);
    expect(p).toMatchObject({ anomalyScore: null, anomalyAdjustment: null, final: 90, label: 'High' });
    expect(p.explanation.join('\n')).toMatch(/rules only/i);
  });
  it('caps extra-account points at 10 and gives 30 / 40 / 50 bases', () => {
    expect(prioritize(one(sprayEvents(4, false)), anomaly(null), cfg).rulePoints).toBe(40);
    expect(prioritize(one(sprayEvents(5, false)), anomaly(null), cfg).rulePoints).toBe(45);
    expect(prioritize(one(sprayEvents(30, false)), anomaly(null), cfg).rulePoints).toBe(50);
    expect(prioritize(one(Array.from({ length: 6 }, (_, i) => fail(i * 1000, 'alice'))), anomaly(null), cfg).rulePoints).toBe(30);
    const both = Array.from({ length: 24 }, (_, i) => fail(i * 20_000, `u${i % 4}`));
    expect(prioritize(one(both), anomaly(null), cfg).rulePoints).toBe(50);
  });
  it('maps the anomaly score to an adjustment of round((score-50)/50*15) and clamps the final', () => {
    const inc = one(sprayEvents(4, false));
    expect(prioritize(inc, anomaly(50), cfg)).toMatchObject({ anomalyAdjustment: 0, final: 40 });
    expect(prioritize(inc, anomaly(0), cfg)).toMatchObject({ anomalyAdjustment: -15, final: 25, label: 'Low' });
    expect(prioritize(inc, anomaly(100), cfg)).toMatchObject({ anomalyAdjustment: 15, final: 55 });
    expect(prioritize(one(sprayEvents(7, true)), anomaly(100), cfg).final).toBe(100);
    expect(prioritize(inc, anomaly(91.8), cfg).anomalyAdjustment).toBe(13);
  });
  it('equals rule points when history is insufficient', () => {
    const p = prioritize(one(sprayEvents(5, true)), anomaly(null), cfg);
    expect(p.final).toBe(p.rulePoints);
  });
});

describe('rankIncidents', () => {
  const scored = (evs: AuthEvent[], score: number | null): ScoredIncident => {
    const inc = one(evs);
    return { ...inc, anomaly: anomaly(score), priority: prioritize(inc, anomaly(score), cfg), context: [] };
  };
  const a = scored(sprayEvents(4, false, Date.UTC(2026, 2, 2, 9)), 0);
  const b = scored(sprayEvents(5, false, Date.UTC(2026, 2, 3, 9)), 100);
  const c = scored(sprayEvents(5, false, Date.UTC(2026, 2, 4, 9)), 100);

  it('orders by final or by rule points, ties by start then id, independent of input order', () => {
    expect(rankIncidents([c, a, b], { useAnomaly: true }).map((i) => i.id)).toEqual([b.id, c.id, a.id]);
    expect(rankIncidents([a, b, c], { useAnomaly: false }).map((i) => i.id)).toEqual([b.id, c.id, a.id]);
    expect(rankIncidents([b, c, a], { useAnomaly: false })).toEqual(rankIncidents([a, c, b], { useAnomaly: false }));
    const flipped = { ...a, priority: { ...a.priority, rulePoints: 45 } };
    expect(rankIncidents([c, b, flipped], { useAnomaly: false }).map((i) => i.id)).toEqual([a.id, b.id, c.id]);
  });
  it('lets the anomaly adjustment change the order only when requested', () => {
    const low = scored(sprayEvents(5, false, Date.UTC(2026, 2, 5, 9)), 0);
    const high = scored(sprayEvents(4, false, Date.UTC(2026, 2, 6, 9)), 100);
    expect(rankIncidents([low, high], { useAnomaly: false })[0].id).toBe(low.id);
    expect(rankIncidents([low, high], { useAnomaly: true })[0].id).toBe(high.id);
  });
});

describe('contextFor', () => {
  it('reports a shared network from earlier successes only', () => {
    const nat = '203.0.113.10';
    const hist = ['bob', 'carol', 'dave'].map((u, i) => ok(i * MIN, u, nat, Date.UTC(2026, 2, 1)));
    const attack = Array.from({ length: 5 }, (_, i) => fail(i * 1000, `u${i}`, nat));
    const lateSuccess = ok(60 * MIN, 'erin', nat);
    const events = [...hist, ...attack, lateSuccess];
    expect(contextFor(one(events), events)).toEqual(['shared network: 3 distinct accounts succeeded from 203.0.113.10 in history']);
  });
  it('says so when the source has no earlier activity', () => {
    const attack = sprayEvents(5, false);
    expect(contextFor(one(attack), attack)).toEqual(['no earlier activity from 198.51.100.7 in the imported history']);
  });
});
