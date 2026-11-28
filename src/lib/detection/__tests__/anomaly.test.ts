import { describe, it, expect } from 'vitest';
import { parseLogs } from '../parser';
import { shannonEntropy, analyzeAnomalies } from '../anomalyEngine';
import { fuse } from '../fusion';
import type { AnomalyResult, RuleResult } from '../types';
import { apache } from './helpers';

const sec = (i: number) => `10/Oct/2023:13:55:${String(i % 60).padStart(2, '0')} +0000`;

describe('entropy', () => {
  it('known values', () => {
    expect(shannonEntropy('')).toBe(0);
    expect(shannonEntropy('aaaa')).toBe(0);
    expect(shannonEntropy('ab')).toBeCloseTo(1, 5);
    expect(shannonEntropy('abcd')).toBeCloseTo(2, 5);
    expect(shannonEntropy('aabb')).toBeCloseTo(1, 5);
  });
});

describe('anomaly engine', () => {
  it('scores erroring scanner-like IP high with explainable triggers', () => {
    const t = Array.from({ length: 40 }, (_, i) => apache('3.3.3.3', `/x${i}/y${i * 7}.php`, { status: 404, ts: sec(i) })).join('\n');
    const a = analyzeAnomalies(parseLogs(t));
    expect(a[10].score).toBeGreaterThanOrEqual(40);
    expect(a[10].triggers.join(' ')).toMatch(/IP error rate: \d+%/);
    expect(a[10].features.errorRatio).toBe(1);
    expect(a[10].score).toBeLessThanOrEqual(100);
  });
  it('heavy but healthy user stays below threat level', () => {
    const t = Array.from({ length: 200 }, (_, i) => apache('4.4.4.4', ['/api/feed', '/api/me', '/'][i % 3], { ts: sec(i) })).join('\n');
    const a = analyzeAnomalies(parseLogs(t));
    expect(Math.max(...a.map((x) => x.score))).toBeLessThan(40);
  });
  it('high entropy payload triggers entropy message', () => {
    const rnd = 'q9Zx7LmP2vB8nK4wT6yR1sD3fG5hJ0aE'.repeat(3);
    const base = Array.from({ length: 10 }, (_, i) => apache('1.1.1.1', `/p/${i}`)).join('\n');
    const a = analyzeAnomalies(parseLogs(base + '\n' + apache('1.1.1.1', `/x?d=${rnd}`)));
    expect(a[10].triggers.join(' ')).toMatch(/High URL entropy: \d\.\d+ bits/);
  });
});

describe('anomaly alone is bounded', () => {
  it('risk <= 64 with perfect anomaly score and no rule', () => {
    const anomaly: AnomalyResult = { score: 100, triggers: [], features: { entropy: 5, burstRate: 999, errorRatio: 1, uniqueEndpointRatio: 1, lengthZScore: 9 } };
    const rule: RuleResult = { matches: [], category: 'Benign', confidence: 0 };
    for (const mode of ['hybrid', 'anomaly'] as const) {
      const f = fuse(rule, anomaly, mode);
      expect(f.riskScore).toBeLessThanOrEqual(64);
      expect(f.severity).toBe('Medium');
      expect(f.category).toBe('Anomalous Behavior');
      expect(f.isThreat).toBe(true);
    }
  });
});
