import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { SSH_LINK_WINDOW_MS } from '@/lib/detection/ruleEngine';
import { buildInvestigations } from '../builder';
import { computeLoginLinks, MAX_FAILURE_EVENT_IDS, type LoginLinkEvent } from '../loginLinks';

type Kind = 'failed_password' | 'invalid_user' | 'accepted';

function ev(lineNo: number, ts: string | null, sshEvent: Kind, username: string | null, ip = '10.0.0.5'): LoginLinkEvent {
  return {
    eventId: `EVT-${String(lineNo).padStart(4, '0')}`,
    lineNo,
    timestamp: ts ? `2026-03-14T${ts}.000Z` : null,
    ip,
    username,
    sshEvent,
  };
}

const fails = (user: string, n: number, start = 1, base = '10:00:0') =>
  Array.from({ length: n }, (_, i) => ev(start + i, `${base}${i}`, 'failed_password', user));

describe('computeLoginLinks', () => {
  it('window constant is 15 minutes', () => {
    expect(SSH_LINK_WINDOW_MS).toBe(15 * 60_000);
  });

  it('(a) 5 failures then success for the same account and source inside the window is linked', () => {
    const links = computeLoginLinks([...fails('alice', 5), ev(6, '10:00:30', 'accepted', 'alice')]);
    expect(links).toHaveLength(1);
    expect(links[0]).toMatchObject({
      status: 'linked',
      account: 'alice',
      sourceIp: '10.0.0.5',
      failureEventIds: ['EVT-0001', 'EVT-0002', 'EVT-0003', 'EVT-0004', 'EVT-0005'],
      successEventId: 'EVT-0006',
      firstFailureAt: '2026-03-14T10:00:00.000Z',
      successAt: '2026-03-14T10:00:30.000Z',
      elapsedSeconds: 30,
      windowSeconds: 900,
    });
    expect(links[0].observed).toContain('alice');
    expect(links[0].observed).toContain('EVT-0006');
    expect(links[0].observed).toContain('5 failed');
    expect(links[0].observed).toContain('30s after the first failure and 26s after the last failure, inside the 900s window');
  });

  it('(b) shared IP: failures for alice and a success for bob is explicitly not linked', () => {
    const links = computeLoginLinks([...fails('alice', 5), ev(6, '10:00:30', 'accepted', 'bob')]);
    expect(links).toHaveLength(1);
    expect(links[0].status).toBe('not-linked');
    expect(links[0].account).toBe('bob');
    expect(links[0].observed).toMatch(/not linked: different accounts/i);
    expect(links[0].observed).toContain('alice');
    expect(links[0].observed).toContain('the last of them, for alice, came 26s before the login');
  });

  it('(c) success outside the window is not linked and reports elapsed time', () => {
    const links = computeLoginLinks([...fails('alice', 5), ev(6, '10:20:00', 'accepted', 'alice')]);
    expect(links[0].status).toBe('not-linked');
    expect(links[0].elapsedSeconds).toBe(1196);
    expect(links[0].observed).toMatch(/outside the 900s window/);
    expect(links[0].observed).toContain('1196s');
  });

  it('(d) out-of-order lines are linked by timestamp, not line order', () => {
    const links = computeLoginLinks([
      ev(1, '10:00:30', 'accepted', 'alice'),
      ev(2, '10:00:03', 'failed_password', 'alice'),
      ev(3, '10:00:01', 'failed_password', 'alice'),
      ev(4, '10:00:02', 'invalid_user', 'alice'),
    ]);
    expect(links[0].status).toBe('linked');
    expect(links[0].failureEventIds).toEqual(['EVT-0003', 'EVT-0004', 'EVT-0002']);
    expect(links[0].elapsedSeconds).toBe(29);
  });

  it('a failure later in time than the success is not counted even if earlier in line order', () => {
    const links = computeLoginLinks([
      ev(1, '10:00:10', 'failed_password', 'alice'),
      ev(2, '10:00:11', 'failed_password', 'alice'),
      ev(3, '10:00:05', 'accepted', 'alice'),
    ]);
    expect(links[0].status).toBe('not-linked');
    expect(links[0].failureEventIds).toEqual([]);
  });

  it('equal timestamps fall back to line order', () => {
    const links = computeLoginLinks([
      ev(1, '10:00:00', 'failed_password', 'alice'),
      ev(2, '10:00:00', 'failed_password', 'alice'),
      ev(3, '10:00:00', 'accepted', 'alice'),
    ]);
    expect(links[0].status).toBe('linked');
  });

  it('(e) missing username on the success is uncertain with the exact reason', () => {
    const links = computeLoginLinks([...fails('alice', 5), ev(6, '10:00:30', 'accepted', null)]);
    expect(links[0].status).toBe('uncertain');
    expect(links[0].observed).toContain('EVT-0006 has no username');
  });

  it('(e) failures without a username cannot be tied to the account: uncertain', () => {
    const links = computeLoginLinks([
      ev(1, '10:00:00', 'invalid_user', ''),
      ev(2, '10:00:01', 'invalid_user', ''),
      ev(3, '10:00:30', 'accepted', 'alice'),
    ]);
    expect(links[0].status).toBe('uncertain');
    expect(links[0].observed).toContain('2 failed attempts from 10.0.0.5 have no username');
  });

  it('(e) missing timestamp on the success is uncertain with the exact reason', () => {
    const links = computeLoginLinks([...fails('alice', 5), ev(6, null, 'accepted', 'alice')]);
    expect(links[0].status).toBe('uncertain');
    expect(links[0].observed).toContain('EVT-0006 has no parseable timestamp');
  });

  it('(e) failures without a timestamp that could complete the sequence make it uncertain', () => {
    const links = computeLoginLinks([
      ev(1, '10:00:00', 'failed_password', 'alice'),
      ev(2, null, 'failed_password', 'alice'),
      ev(3, '10:00:30', 'accepted', 'alice'),
    ]);
    expect(links[0].status).toBe('uncertain');
    expect(links[0].observed).toContain('EVT-0002 has no parseable timestamp');
  });

  it('a single earlier failure is not repeated failure: not linked', () => {
    const links = computeLoginLinks([ev(1, '10:00:00', 'failed_password', 'alice'), ev(2, '10:00:10', 'accepted', 'alice')]);
    expect(links[0].status).toBe('not-linked');
    expect(links[0].observed).toMatch(/only 1 failed/);
  });

  it('keeps accounts and sources separate', () => {
    const links = computeLoginLinks([...fails('alice', 3), ev(10, '10:00:30', 'accepted', 'alice', '10.0.0.9')]);
    expect(links).toEqual([]);
  });

  it('(f) multi-account failure burst with no success is still an incident via SSH-002 with no linked login', () => {
    const text = Array.from(
      { length: 12 },
      (_, i) => `Mar 14 10:00:${String(i).padStart(2, '0')} web01 sshd[1]: Failed password for user${i} from 203.0.113.9 port 22 ssh2`,
    ).join('\n');
    const { incidents } = buildInvestigations(analyzeLogs(text, { referenceYear: 2026 }), { datasetSource: 't', isSynthetic: false });
    expect(incidents).toHaveLength(1);
    expect(incidents[0].rules.map((r) => r.ruleId)).toContain('SSH-002');
    expect(incidents[0].loginLinks).toEqual([]);
    expect(incidents[0].counts.successAfterFailure).toBe(0);
    expect(incidents[0].title).not.toMatch(/compromise/i);
  });
});

describe('builder uses account-aware links', () => {
  const lines = (user: string, success: string) =>
    [
      ...Array.from({ length: 12 }, (_, i) => `Mar 14 10:00:${String(i).padStart(2, '0')} web01 sshd[1]: Failed password for ${user} from 198.51.100.7 port 22 ssh2`),
      `Mar 14 10:00:30 web01 sshd[1]: Accepted password for ${success} from 198.51.100.7 port 22 ssh2`,
    ].join('\n');
  const build = (text: string) => buildInvestigations(analyzeLogs(text, { referenceYear: 2026 }), { datasetSource: 't', isSynthetic: false }).incidents[0];

  it('same account: linked, counted, titled without the word compromise', () => {
    const c = build(lines('alice', 'alice'));
    expect(c.counts.successAfterFailure).toBe(1);
    expect(c.successAfterFailureEventIds).toEqual(['EVT-0013']);
    expect(c.title).toMatch(/Successful Login After Repeated Failures/);
    expect(c.title).not.toMatch(/compromise/i);
    expect(c.reason).not.toMatch(/compromise/i);
    expect(c.legacyAssociation).toBeNull();
  });

  it('different account on the shared IP: SSH-003 still fires but the case is not a linked sequence and says so', () => {
    const c = build(lines('alice', 'bob'));
    expect(c.rules.map((r) => r.ruleId)).toContain('SSH-003');
    expect(c.counts.successAfterFailure).toBe(0);
    expect(c.successAfterFailureEventIds).toEqual([]);
    expect(c.title).not.toMatch(/Successful Login After Repeated Failures/);
    expect(c.legacyAssociation).toMatch(/Earlier version linked these by source IP only; re-checked: not linked/);
  });
});

describe('syslog year rollover', () => {
  it('links failures on Dec 31 to an accepted login on Jan 1 of the following year', () => {
    const text = [
      ...[50, 51, 52].map((s) => `Dec 31 23:59:${s} web01 sshd[1]: Failed password for alice from 203.0.113.9 port 22 ssh2`),
      'Jan  1 00:00:05 web01 sshd[1]: Accepted password for alice from 203.0.113.9 port 22 ssh2',
    ].join('\n');
    const logs = analyzeLogs(text, { referenceYear: 2026 }).events.map((e) => e.log);
    expect(logs[3].timestamp).toBe('2027-01-01T00:00:05.000Z');
    const links = computeLoginLinks(
      logs.map((l) => ({ eventId: `EVT-${l.id}`, lineNo: l.lineNo, timestamp: l.timestamp as string, ip: l.ip, username: l.username ?? null, sshEvent: l.sshEvent as Kind })),
    );
    expect(links.map((l) => l.status)).toEqual(['linked']);
  });

  it('does not roll the year over for a single early-year line or small backwards jitter', () => {
    const text = [
      'Mar 14 10:00:05 web01 sshd[1]: Failed password for alice from 203.0.113.9 port 22 ssh2',
      'Mar 14 10:00:01 web01 sshd[1]: Failed password for alice from 203.0.113.9 port 22 ssh2',
    ].join('\n');
    const { events } = analyzeLogs(text, { referenceYear: 2026 });
    expect(events.map((e) => e.log.timestamp?.slice(0, 4))).toEqual(['2026', '2026']);
  });
});

describe('computeLoginLinks at scale', () => {
  const T0 = Date.UTC(2026, 2, 14, 10, 0, 0);
  const event = (n: number, ms: number, sshEvent: Kind): LoginLinkEvent => ({
    eventId: `EVT-${n}`,
    lineNo: n,
    timestamp: new Date(T0 + ms).toISOString(),
    ip: '10.0.0.5',
    username: 'alice',
    sshEvent,
  });

  it('10k failures and 10k accepted logins for one account finish quickly with bounded failure ids', () => {
    const n = 10_000;
    const events = [
      ...Array.from({ length: n }, (_, i) => event(i + 1, i * 50, 'failed_password')),
      ...Array.from({ length: n }, (_, i) => event(n + i + 1, 540_000 + i * 10, 'accepted')),
    ];
    const started = performance.now();
    const links = computeLoginLinks(events);
    const elapsed = performance.now() - started;

    expect(elapsed).toBeLessThan(1500);
    expect(links).toHaveLength(n);
    for (const link of links) {
      expect(link.status).toBe('linked');
      expect(link.failureCount).toBe(n);
      expect(link.failureEventIds.length).toBeLessThanOrEqual(MAX_FAILURE_EVENT_IDS);
    }
    expect(links[0].failureEventIds.at(-1)).toBe(`EVT-${n}`);
    expect(links[0].observed).toContain(`${n} failed attempts`);
    expect(links[0].observed).toContain(`+${n - 3} more`);
  }, 60_000);
});
