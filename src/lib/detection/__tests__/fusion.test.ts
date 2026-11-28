import { describe, it, expect } from 'vitest';
import { fuse, severityFor } from '../fusion';
import type { AnomalyResult, RuleResult } from '../types';

const an = (score: number): AnomalyResult => ({ score, triggers: [], features: { entropy: 0, burstRate: 0, errorRatio: 0, uniqueEndpointRatio: 0, lengthZScore: 0 } });
const rl = (confidence: number, category: RuleResult['category'] = 'SQL Injection'): RuleResult =>
  confidence ? { matches: [{ ruleId: 'X-001', category, description: 'd', confidence }], category, confidence } : { matches: [], category: 'Benign', confidence: 0 };

describe('severityFor thresholds', () => {
  it.each([[100, 'Critical'], [85, 'Critical'], [84, 'High'], [65, 'High'], [64, 'Medium'], [40, 'Medium'], [39, 'Low'], [20, 'Low'], [19, 'Benign'], [0, 'Benign']] as const)('%i -> %s', (s, sev) => {
    expect(severityFor(s)).toBe(sev);
  });
});

describe('fuse', () => {
  it('benign when nothing fires', () => {
    expect(fuse(rl(0), an(0))).toMatchObject({ riskScore: 0, severity: 'Benign', category: 'Benign', isThreat: false });
  });
  it('rule match drives category and risk', () => {
    const f = fuse(rl(95), an(0));
    expect(f).toMatchObject({ severity: 'Critical', category: 'SQL Injection', isThreat: true });
    expect(f.riskScore).toBeLessThanOrEqual(100);
  });
  it('isThreat boundary at 40', () => {
    expect(fuse(rl(0), an(40)).isThreat).toBe(true);
    expect(fuse(rl(0), an(39)).isThreat).toBe(false);
    expect(fuse(rl(0), an(39)).category).toBe('Benign');
  });
  it('ablation modes', () => {
    expect(fuse(rl(0), an(50), 'rules')).toMatchObject({ riskScore: 0, isThreat: false });
    expect(fuse(rl(90), an(0), 'anomaly')).toMatchObject({ riskScore: 0, isThreat: false });
    expect(fuse(rl(90), an(0), 'rules').isThreat).toBe(true);
    expect(fuse(rl(0), an(50), 'anomaly')).toMatchObject({ riskScore: 50, category: 'Anomalous Behavior' });
  });
  it('anomaly boosts a rule match but never above 100', () => {
    expect(fuse(rl(99), an(100)).riskScore).toBe(100);
    expect(fuse(rl(70), an(80)).riskScore).toBeGreaterThan(fuse(rl(70), an(0)).riskScore);
  });
});
