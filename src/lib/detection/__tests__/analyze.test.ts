import { describe, it, expect } from 'vitest';
import { analyzeLogs } from '../index';
import { apache, ssh } from './helpers';

describe('analyzeLogs', () => {
  it('handles empty input', () => {
    const r = analyzeLogs('');
    expect(r.events).toEqual([]);
    expect(r.summary).toMatchObject({ total: 0, threats: 0, threatRate: 0, format: 'unknown' });
  });
  it('produces events and a consistent summary', () => {
    const lines = [
      apache('1.1.1.1', '/index.html'),
      apache('2.2.2.2', "/p?id=1' union select 1,2--", { ts: '10/Oct/2023:13:56:36 +0000' }),
      apache('2.2.2.2', '/q?x=<script>alert(1)</script>', { ts: '10/Oct/2023:14:56:36 +0000' }),
      'junk',
    ];
    const r = analyzeLogs(lines.join('\r\n'));
    const s = r.summary;
    expect(s.total).toBe(4);
    expect(s.format).toBe('apache');
    expect(s.threats).toBe(2);
    expect(s.threatRate).toBeCloseTo(0.5);
    expect(s.critical + s.high + s.medium + s.low + s.benign).toBe(4);
    expect(s.byCategory['SQL Injection']).toBe(1);
    expect(s.topIps[0]).toMatchObject({ ip: '2.2.2.2', count: 2 });
    expect(s.timeline.length).toBeGreaterThan(0);
    expect(s.timeline.reduce((a, b) => a + b.attacks + b.benign, 0)).toBe(3); // unparseable line has no timestamp;
    expect(s.latencyMs).toBeGreaterThanOrEqual(0);
  });
  it('detects ssh format and compromise', () => {
    const t = [0, 1, 2, 3, 4].map((i) => ssh(`Mar  5 10:00:0${i}`, 'Failed password for root from 6.6.6.6 port 22 ssh2'))
      .concat(ssh('Mar  5 10:01:00', 'Accepted password for root from 6.6.6.6 port 22 ssh2')).join('\n');
    const r = analyzeLogs(t, { referenceYear: 2024 });
    expect(r.summary.format).toBe('ssh');
    expect(r.events[5].severity).toBe('Critical');
    expect(r.events[0].category).toBe('Brute Force');
  });
  it('perf: 1000 lines under 200ms', () => {
    const paths = ['/', '/about', '/api/items?id=3', '/static/app.js', "/p?id=1' or '1'='1", '/search?q=hello'];
    const t = Array.from({ length: 1000 }, (_, i) => apache(`10.0.${i % 20}.${i % 50}`, paths[i % paths.length], { ts: `10/Oct/2023:13:${String(i % 60).padStart(2, '0')}:${String(i % 60).padStart(2, '0')} +0000` })).join('\n');
    analyzeLogs(t); // warm-up
    const r = analyzeLogs(t);
    console.log(`PERF 1000 lines: ${r.summary.latencyMs.toFixed(2)} ms`);
    expect(r.summary.latencyMs).toBeLessThan(200);
  });
});

describe('timeline bounds', () => {
  it('ignores far-off timestamps and caps buckets at 60', () => {
    const lines = [
      apache('1.1.1.1', '/a', { ts: '10/Oct/2023:13:55:36 +0000' }),
      apache('1.1.1.1', '/b', { ts: '10/Oct/2023:15:55:36 +0000' }),
      apache('1.1.1.1', '/c', { ts: '10/Oct/1900:13:55:36 +0000' }),
      apache('1.1.1.1', '/d', { ts: '10/Oct/9999:13:55:36 +0000' }),
    ];
    const t = analyzeLogs(lines.join('\n')).summary.timeline;
    expect(t.length).toBeLessThanOrEqual(60);
    expect(JSON.stringify(t).length).toBeLessThan(10_000);
  });
});
