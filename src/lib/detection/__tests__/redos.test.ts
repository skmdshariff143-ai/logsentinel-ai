import { describe, it, expect } from 'vitest';
import { analyzeLogs } from '../index';
import { apache } from './helpers';
import { discountBenignTokens } from '../anomalyEngine';

const dashes = (ip: string) => apache(ip, `/${'-'.repeat(7700)}`);

describe('benign-token regexes are linear', () => {
  it('handles 8,000 dashes in one line quickly', () => {
    const t0 = performance.now();
    analyzeLogs(dashes('198.51.100.1'));
    expect(performance.now() - t0).toBeLessThan(150);
  });
  it('handles 40 such lines quickly', () => {
    const logs = Array.from({ length: 40 }, (_, i) => dashes(`198.51.100.${i + 1}`)).join('\n');
    const t0 = performance.now();
    analyzeLogs(logs);
    expect(performance.now() - t0).toBeLessThan(150);
  });
  it('discountBenignTokens handles 8,000 dashes quickly', () => {
    const t0 = performance.now();
    discountBenignTokens('/' + '-'.repeat(8000));
    expect(performance.now() - t0).toBeLessThan(50);
  });
  it.each(['/assets/app.0123456789ab.css', '/_next/static/chunks/main-a8f9c2e1.js'])('still discounts %s', (p) => {
    expect(analyzeLogs(apache('198.51.100.7', p)).events[0].severity).toBe('Benign');
  });
});
