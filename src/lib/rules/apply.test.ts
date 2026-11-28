import { describe, it, expect } from 'vitest';
import { applyCustomRules, summarize } from './apply';
import type { CustomRule } from './types';
import type { DetectionEvent } from '@/lib/detection/types';

const anomaly = { score: 0, triggers: [], features: { entropy: 0, burstRate: 0, errorRatio: 0, uniqueEndpointRatio: 0, lengthZScore: 0 } };

function benign(id: number, path: string, ts = '2026-03-04T10:00:00Z'): DetectionEvent {
  return {
    id,
    log: { id, lineNo: id, raw: `1.2.3.4 GET ${path}`, format: 'apache', timestamp: ts, ip: '1.2.3.4', path, userAgent: 'curl/8' },
    rule: { matches: [], category: 'Benign', confidence: 0 },
    anomaly,
    riskScore: 0,
    severity: 'Benign',
    category: 'Benign',
    isThreat: false,
  };
}

const rule = (over: Partial<CustomRule> = {}): CustomRule => ({
  id: 'abcdef123456',
  name: 'Admin probe',
  pattern: 'wp-admin',
  flags: '',
  target: 'path',
  category: 'Vulnerability Scanner',
  severity: 'High',
  enabled: true,
  createdAt: '2026-03-04T00:00:00Z',
  ...over,
});

describe('applyCustomRules', () => {
  const events = [benign(1, '/wp-admin/x'), benign(2, '/home')];

  it('flags a benign event and raises severity', () => {
    const out = applyCustomRules(events, [rule()]);
    expect(out[0].isThreat).toBe(true);
    expect(out[0].severity).toBe('High');
    expect(out[0].category).toBe('Vulnerability Scanner');
    expect(out[0].riskScore).toBe(80);
    expect(out[0].rule.matches[0]).toMatchObject({ ruleId: 'CUSTOM-abcdef', description: 'Admin probe', confidence: 80 });
    expect(out[1]).toBe(events[1]);
    expect(events[0].isThreat).toBe(false);
  });

  it('maps severity to confidence', () => {
    const sev = (s: CustomRule['severity']) => applyCustomRules(events, [rule({ severity: s })])[0].riskScore;
    expect([sev('Critical'), sev('High'), sev('Medium'), sev('Low')]).toEqual([95, 80, 60, 40]);
  });

  it('ignores disabled rules', () => {
    expect(applyCustomRules(events, [rule({ enabled: false })])).toBe(events);
  });

  it('keeps built-in matches and takes the strongest category', () => {
    const base = benign(3, '/wp-admin');
    base.rule = { matches: [{ ruleId: 'SQLI-1', category: 'SQL Injection', description: 'x', confidence: 90 }], category: 'SQL Injection', confidence: 90 };
    base.riskScore = 90;
    base.severity = 'Critical';
    base.category = 'SQL Injection';
    base.isThreat = true;
    const [out] = applyCustomRules([base], [rule()]);
    expect(out.rule.matches.map((m) => m.ruleId)).toEqual(['SQLI-1', 'CUSTOM-abcdef']);
    expect(out.category).toBe('SQL Injection');
  });

  it('honours flags and targets', () => {
    expect(applyCustomRules(events, [rule({ pattern: 'WP-ADMIN' })])[0].isThreat).toBe(false);
    expect(applyCustomRules(events, [rule({ pattern: 'WP-ADMIN', flags: 'i' })])[0].isThreat).toBe(true);
    expect(applyCustomRules(events, [rule({ pattern: '^curl', target: 'userAgent' })])[1].isThreat).toBe(true);
    expect(applyCustomRules(events, [rule({ pattern: 'GET /home', target: 'raw' })])[1].isThreat).toBe(true);
    expect(applyCustomRules(events, [rule({ pattern: 'GET /home', target: 'message' })])[1].isThreat).toBe(true);
  });

  it('only scans the first 8000 characters of a field', () => {
    const long = benign(4, '/' + 'a'.repeat(8000) + 'wp-admin');
    expect(applyCustomRules([long], [rule()])[0].isThreat).toBe(false);
  });
});

describe('summarize', () => {
  it('recomputes counts from updated events', () => {
    const events = [benign(1, '/wp-admin'), benign(2, '/home', '2026-03-04T10:00:05Z')];
    const baseTimeline = [
      { bucket: '2026-03-04T10:00:00.000Z', attacks: 0, benign: 1 },
      { bucket: '2026-03-04T10:00:05.000Z', attacks: 0, benign: 1 },
    ];
    const s = summarize(applyCustomRules(events, [rule({ severity: 'Critical' })]), 3, 'apache', baseTimeline);
    expect(s).toMatchObject({ total: 2, threats: 1, critical: 1, benign: 1, format: 'apache', latencyMs: 3, threatRate: 0.5 });
    expect(s.byCategory).toEqual({ 'Vulnerability Scanner': 1 });
    expect(s.topIps).toEqual([{ ip: '1.2.3.4', count: 1, maxRisk: 95 }]);
    expect(s.timeline.map((t) => [t.attacks, t.benign])).toEqual([[1, 0], [0, 1]]);
  });
});
