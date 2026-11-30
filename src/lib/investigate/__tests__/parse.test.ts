import { describe, it, expect } from 'vitest';
import { parseAuthJsonl, ImportError } from '../parse';

const L = (o: Record<string, unknown>) => JSON.stringify(o);
const without = (o: Record<string, unknown>, k: string) => Object.fromEntries(Object.entries(o).filter(([key]) => key !== k));
const base = { id: 'e1', ts: '2026-03-02T09:01:12Z', user: ' Alice ', src_ip: '192.0.2.10', outcome: 'success' };

describe('parseAuthJsonl', () => {
  it('normalizes a valid line', () => {
    const { events, report } = parseAuthJsonl(L({ ...base, method: 'password', host: 'vpn-gw' }));
    expect(events).toEqual([
      { id: 'e1', ts: '2026-03-02T09:01:12.000Z', tsMs: Date.UTC(2026, 2, 2, 9, 1, 12), user: 'alice', srcIp: '192.0.2.10', outcome: 'success', method: 'password', host: 'vpn-gw', lineNo: 1 },
    ]);
    expect(report).toMatchObject({ total: 1, accepted: 1, rejected: 0, duplicates: 0 });
  });

  it.each([
    ['ok', 'success'], ['Accepted', 'success'], ['allow', 'success'], ['allowed', 'success'], ['PASS', 'success'],
    ['fail', 'failure'], ['failed', 'failure'], ['denied', 'failure'], ['invalid', 'failure'], ['reject', 'failure'], ['rejected', 'failure'], ['error', 'failure'],
  ])('maps outcome %s to %s', (raw, want) => {
    expect(parseAuthJsonl(L({ ...base, outcome: raw })).events[0].outcome).toBe(want);
  });

  it('accepts timestamp forms and converts to UTC', () => {
    const t = Date.UTC(2026, 2, 2, 9, 0, 0);
    const ts = (v: unknown) => parseAuthJsonl(L({ ...base, ts: v })).events[0]?.tsMs;
    expect(ts('2026-03-02T09:00:00')).toBe(t);
    expect(ts('2026-03-02T10:00:00+01:00')).toBe(t);
    expect(ts('2026-03-02T04:00:00-0500')).toBe(t);
    expect(ts(t / 1000)).toBe(t);
    expect(ts(t)).toBe(t);
  });

  it('rejects bad lines with reason and physical line number', () => {
    const text = ['', L(base), '{not json', '[1]', L({ ...base, id: 'a', user: '  ' }), L({ ...base, id: 'b', outcome: 'maybe' }), L({ ...base, id: 'c', ts: 'yesterday' }), L({ ...base, id: 'd', ts: '2026-02-30T00:00:00Z' })].join('\n');
    const { events, report } = parseAuthJsonl(text);
    expect(events).toHaveLength(1);
    expect(report.total).toBe(7);
    expect(report.rejected).toBe(6);
    expect(report.rejections.map((r) => r.lineNo)).toEqual([3, 4, 5, 6, 7, 8]);
    expect(report.rejections.every((r) => r.reason.length > 0)).toBe(true);
  });

  it('accepts missing or invalid src_ip with a null and a warning, validating IPv4 and IPv6', () => {
    const ip = (v: unknown) => parseAuthJsonl(L({ ...base, src_ip: v })).events[0].srcIp;
    expect(ip('2001:DB8::1')).toBe('2001:db8::1');
    expect(ip('999.1.1.1')).toBeNull();
    expect(ip('1:2:3')).toBeNull();
    expect(ip('2001:db8::g')).toBeNull();
    const noIp = without(base, 'src_ip');
    const r = parseAuthJsonl([L(noIp), L({ ...base, id: 'x', src_ip: 'nope' })].join('\n'));
    expect(r.events.map((e) => e.srcIp)).toEqual([null, null]);
    expect(r.report.warnings.missingIp).toBe(2);
    expect(r.report.accepted).toBe(2);
  });

  it('generates a stable id from content when id is missing', () => {
    const noId = without(base, 'id');
    const a = parseAuthJsonl(L(noId));
    const b = parseAuthJsonl(L({ ...noId, user: 'ALICE' }));
    expect(a.events[0].id).toMatch(/^ev-[0-9a-f]{14}$/);
    expect(a.events[0].id).toBe(b.events[0].id);
    expect(parseAuthJsonl(L({ ...noId, outcome: 'fail' })).events[0].id).not.toBe(a.events[0].id);
    expect(a.report.warnings.generatedId).toBe(1);
  });

  it('counts duplicates from the same input and from existingIds', () => {
    const text = [L(base), L(base), L({ ...base, id: 'e2' })].join('\n');
    const first = parseAuthJsonl(text);
    expect(first.events.map((e) => e.id)).toEqual(['e1', 'e2']);
    expect(first.report).toMatchObject({ total: 3, accepted: 2, duplicates: 1 });
    const again = parseAuthJsonl(text, { existingIds: ['e1', 'e2'] });
    expect(again.events).toEqual([]);
    expect(again.report).toMatchObject({ accepted: 0, duplicates: 3 });
  });

  it('sorts by (tsMs, id) and counts out-of-order lines', () => {
    const at = (id: string, ts: string) => L({ ...base, id, ts });
    const { events, report } = parseAuthJsonl([at('c', '2026-03-02T09:03:00Z'), at('b', '2026-03-02T09:01:00Z'), at('a', '2026-03-02T09:01:00Z'), at('d', '2026-03-02T09:04:00Z')].join('\n'));
    expect(events.map((e) => e.id)).toEqual(['a', 'b', 'c', 'd']);
    expect(report.warnings.outOfOrder).toBe(2);
  });

  it('strips control characters and caps field lengths', () => {
    const e = parseAuthJsonl(L({ ...base, id: `x\u0007${'i'.repeat(100)}`, user: `al\u0000ice${'u'.repeat(200)}`, method: 'm'.repeat(100), host: 'h\u001b'.repeat(100) })).events[0];
    expect(e.id).toBe('x' + 'i'.repeat(63));
    expect(e.user).toHaveLength(128);
    expect(e.user.startsWith('alice')).toBe(true);
    expect(e.method).toHaveLength(64);
    expect(e.host).toBe('h'.repeat(64));
  });

  it('keeps exact counts but only 20 rejections', () => {
    const { report } = parseAuthJsonl(Array(30).fill('{bad').join('\n'));
    expect(report.rejected).toBe(30);
    expect(report.rejections).toHaveLength(20);
  });

  it('throws a typed ImportError for oversized input', () => {
    expect(() => parseAuthJsonl('x'.repeat(2_000_001))).toThrow(ImportError);
    expect(() => parseAuthJsonl('{"a":1}\n'.repeat(50_001))).toThrow(/50,000/);
    expect(() => parseAuthJsonl('{"a":1}\n'.repeat(50_000))).not.toThrow();
  });
});
