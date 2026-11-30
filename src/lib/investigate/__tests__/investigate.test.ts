import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { investigate, parseAuthJsonl } from '../index';
import { fail, ok, MIN } from './helpers';

const DAY = 86_400_000;
const HOUR = 60 * MIN;
const DAY0 = Date.UTC(2026, 2, 2);
const ATTACK = Date.UTC(2026, 2, 16);

const history = (user: string, ip: string, days: number, base = DAY0) => Array.from({ length: days * 3 }, (_, k) => ok(Math.floor(k / 3) * DAY + 9 * HOUR + (k % 3) * HOUR, user, ip, base));
const attack = () => [...Array.from({ length: 6 }, (_, i) => fail(14 * HOUR + i * 20_000, 'alice', '198.51.100.7', ATTACK))];

describe('investigate', () => {
  it('returns ranked scored incidents, the merged config and stats', () => {
    const events = [...history('alice', '192.0.2.10', 10), ...attack()];
    const r = investigate(events, { windowMs: 5 * MIN });
    expect(r.config.windowMs).toBe(5 * MIN);
    expect(r.incidents).toHaveLength(1);
    expect(r.incidents[0].anomaly.status).toBe('ok');
    expect(r.incidents[0].priority.final).toBeGreaterThanOrEqual(r.incidents[0].priority.rulePoints);
    expect(r.stats).toEqual({ events: 36, hits: 1, incidents: 1, byLabel: { High: 0, Medium: 1, Low: 0 } });
  });

  it('falls back to rules only on cold start', () => {
    const r = investigate([...history('alice', '192.0.2.10', 2), ...attack()]);
    const inc = r.incidents[0];
    expect(inc.anomaly.status).toBe('insufficient-history');
    expect(inc.priority.final).toBe(inc.priority.rulePoints);
    expect(inc.priority.anomalyAdjustment).toBeNull();
  });

  it('is idempotent on re-import and independent of input order', () => {
    const lines = [...history('alice', '192.0.2.10', 10), ...attack()].map((e) => JSON.stringify({ id: e.id, ts: e.ts, user: e.user, src_ip: e.srcIp, outcome: e.outcome }));
    const text = lines.join('\n');
    const first = parseAuthJsonl(text);
    const again = parseAuthJsonl(text, { existingIds: first.events.map((e) => e.id) });
    expect(again.events).toEqual([]);
    expect(again.report.duplicates).toBe(first.events.length);
    const shuffled = parseAuthJsonl([...lines].reverse().join('\n'));
    const a = investigate(first.events);
    expect(investigate(shuffled.events).incidents.map((i) => i.id)).toEqual(a.incidents.map((i) => i.id));
    expect(investigate(shuffled.events)).toEqual(a);
    expect(investigate(first.events)).toEqual(a);
  });

  it('does not change a past incident when later events are added', () => {
    const past = [...history('alice', '192.0.2.10', 10), ...attack()];
    const future = [...Array.from({ length: 12 }, (_, i) => fail(3 * DAY + i * 20_000, 'alice', '198.51.100.9', ATTACK)), ...history('alice', '192.0.2.10', 1, ATTACK + 5 * DAY)];
    const before = investigate(past).incidents[0];
    const after = investigate([...past, ...future]).incidents.find((i) => i.id === before.id)!;
    expect(after).toEqual(before);
  });

  it('keeps answer labels out of the engine sources', () => {
    const dir = join(__dirname, '..');
    const files = readdirSync(dir).filter((f) => f.endsWith('.ts'));
    expect(files.length).toBeGreaterThan(5);
    for (const f of files) expect(readFileSync(join(dir, f), 'utf8'), f).not.toMatch(/auth-eval|from ['"][^'"]*labels/i);
  });
});

describe('demo dataset', () => {
  const text = readFileSync(join(__dirname, '../../../../data/samples/auth-demo.jsonl'), 'utf8');
  const { events, report } = parseAuthJsonl(text);
  const result = investigate(events);

  it('reports the planted import problems', () => {
    expect(report.duplicates).toBe(2);
    expect(report.rejected).toBe(1);
    expect(report.rejections[0].reason).toBe('invalid JSON');
    expect(report.warnings.missingIp).toBe(1);
    expect(report.warnings.outOfOrder).toBe(3);
    expect(report.accepted + report.rejected + report.duplicates).toBe(report.total);
  });

  it('ranks the 198.51.100.77 spray first as High with its linked login', () => {
    const top = result.incidents[0];
    expect(top.entities.sources).toEqual(['198.51.100.77']);
    expect(top.hits[0].observed).toBe(7);
    expect(top.priority.label).toBe('High');
    expect(top.successLinks).toHaveLength(1);
    expect(top.successLinks[0].minutesAfterLastFailure).toBeGreaterThan(3.9);
  });

  it('does not raise alice mistype or the office NAT burst above Low', () => {
    const risky = result.incidents.filter((i) => i.id !== result.incidents[0].id && i.priority.label !== 'Low');
    expect(risky).toEqual([]);
    expect(result.incidents.some((i) => i.entities.users.includes('alice') && i.entities.sources.includes('192.0.2.11'))).toBe(false);
  });
});
