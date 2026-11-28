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

const N = 10_000;
const rep = (s: string, n = N) => s.repeat(Math.ceil(n / s.length)).slice(0, n);
const PAYLOADS: Record<string, string> = {
  'dash run': '/' + '-'.repeat(N),
  '-eyJ repeats': '/' + rep('-eyJ'),
  'eyJa. repeats': '/' + rep('eyJa.'),
  '&state=a repeats': '/x?' + rep('&state=a'),
  'a*N.js': '/' + 'a'.repeat(N) + '.js',
  'slashes': '/'.repeat(N),
  'percents': '/' + '%'.repeat(N),
  '?&= storm': '/x?' + rep('?&='),
  'uuid prefix repeats': '/' + rep('550e8400-'),
};
const min3 = (f: () => void) => Math.min(...[0, 1, 2].map(() => { const t = performance.now(); f(); return performance.now() - t; }));

describe('10,000-character adversarial payloads', () => {
  const rows: string[] = [];
  it.each(Object.entries(PAYLOADS))('%s stays under 20 ms', (name, p) => {
    discountBenignTokens(p);
    analyzeLogs(apache('198.51.100.1', p));
    const d = min3(() => discountBenignTokens(p));
    const a = min3(() => analyzeLogs(apache('198.51.100.1', p)));
    rows.push(`${name.padEnd(20)} discount=${d.toFixed(2)}ms analyze=${a.toFixed(2)}ms`);
    expect(d).toBeLessThan(20);
    expect(a).toBeLessThan(20);
  });
  it('40 lines of 7,700 dashes and 40 lines of -eyJ repeats', () => {
    const d40 = Array.from({ length: 40 }, (_, i) => dashes(`198.51.100.${i + 1}`)).join('\n');
    const e40 = Array.from({ length: 40 }, (_, i) => apache(`198.51.100.${i + 1}`, '/' + rep('-eyJ', 7600))).join('\n');
    analyzeLogs(d40);
    const td = min3(() => analyzeLogs(d40));
    const te = min3(() => analyzeLogs(e40));
    rows.push(`40x7700 dashes       analyze=${td.toFixed(2)}ms`, `40x-eyJ repeats      analyze=${te.toFixed(2)}ms`);
    console.log(rows.join('\n'));
    expect(td).toBeLessThan(100);
    expect(te).toBeLessThan(100);
  });
  it('replaces tokens in paths and query values', () => {
    const uuid = '550e8400-e29b-41d4-a716-446655440000';
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop';
    const r = discountBenignTokens(`/api/${uuid}/x?code=abc123&other=${jwt}&n=1`);
    expect(r.text).toBe('/api/<X>/x?code=<X>&other=<X>&n=1');
    expect(r.kinds).toEqual(['JWT', 'UUID', 'OAuth/session param']);
  });
});
