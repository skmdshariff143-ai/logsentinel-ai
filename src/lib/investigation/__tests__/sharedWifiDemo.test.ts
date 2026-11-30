import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '../builder';
import { formatDurationLong } from '../builder';
import { citationAnnouncement, comparisonAnnouncement, describeSharedWifiSide, explainLoginLink, SHARED_WIFI_DEMO_SIDES, type FailureTiming } from '../sharedWifiDemo';
import type { LoginLink } from '../types';

const link = (over: Partial<LoginLink>): LoginLink => ({
  status: 'linked',
  account: 'alice',
  sourceIp: '203.0.113.10',
  failureEventIds: ['EVT-0001', 'EVT-0002'],
  failureCount: 5,
  successEventId: 'EVT-0006',
  firstFailureAt: '2026-03-14T10:00:00Z',
  successAt: '2026-03-14T10:00:30Z',
  elapsedSeconds: 30,
  windowSeconds: 900,
  observed: 'observed sentence',
  ...over,
});
const timing = (sinceFirst: number, sinceLast: number, lastFailureFor: string | null = 'alice'): FailureTiming => ({ sinceFirst, sinceLast, lastFailureFor });
const failed = (username: string | null, timestamp: string | null = '2026-03-14T10:00:00Z') => ({ username, timestamp });

describe('formatDurationLong', () => {
  it('spells units out', () => {
    expect(formatDurationLong(1)).toBe('1 second');
    expect(formatDurationLong(30)).toBe('30 seconds');
    expect(formatDurationLong(60)).toBe('1 minute');
    expect(formatDurationLong(292)).toBe('4 minutes 52 seconds');
    expect(formatDurationLong(900)).toBe('15 minutes');
    expect(formatDurationLong(3900)).toBe('1 hour 5 minutes');
    expect(formatDurationLong(null)).toBe('an unknown time');
  });
});

describe('explainLoginLink', () => {
  it('explains a linked login from the computed values', () => {
    expect(explainLoginLink(link({}), [failed('alice')], timing(30, 22))).toBe(
      'alice failed 5 times from 203.0.113.10, then logged in as alice from the same address 30 seconds after the first failure and 22 seconds after the last failure, inside the window of 15 minutes, so the login is linked to the failures.',
    );
  });

  it('explains not linked when the accounts differ', () => {
    const text = explainLoginLink(
      link({ status: 'not-linked', account: 'bob', sourceIp: '198.51.100.20', elapsedSeconds: null }),
      [failed('alice'), failed('alice')],
      timing(300, 292),
    );
    expect(text).toBe(
      'The failures were for alice but the successful login was for bob. The last failure, for alice, came 4 minutes 52 seconds before the login. Sharing an IP address is not enough, so the login is not linked.',
    );
  });

  it('explains not linked when the last failure is outside the window', () => {
    const text = explainLoginLink(link({ status: 'not-linked', failureCount: 1, elapsedSeconds: 1800 }), [failed('alice')], timing(1800, 1800));
    expect(text).toBe('The most recent failure for alice came 30 minutes before the login, outside the window of 15 minutes, so the login is not linked.');
  });

  it('explains uncertain by naming the missing field', () => {
    const uncertain = link({ status: 'uncertain', failureCount: 2, elapsedSeconds: null });
    expect(explainLoginLink({ ...uncertain, account: null }, [], null)).toContain('has no username');
    expect(explainLoginLink({ ...uncertain, successAt: null }, [], null)).toContain('no readable timestamp');
    expect(explainLoginLink(uncertain, [failed('alice', null), failed('alice', null)], null)).toContain('2 failed attempts for alice from 203.0.113.10 have no readable timestamp');
    expect(explainLoginLink(uncertain, [failed(null)], null)).toContain('has no username, so it cannot be tied to alice');
  });
});

describe('describeSharedWifiSide on the public demo logs', () => {
  const view = (file: string) => {
    const text = readFileSync(join(process.cwd(), 'public', 'samples', 'shared-wifi', file), 'utf8');
    const side = SHARED_WIFI_DEMO_SIDES.find((s) => s.file === file)!;
    const built = buildInvestigations(analyzeLogs(text, { referenceYear: 2026 }), { datasetSource: side.label, isSynthetic: true });
    return describeSharedWifiSide(side.id, built)!;
  };

  it('links the same-account log and keeps the supporting events', () => {
    const v = view('same-account.log');
    expect(v.link.status).toBe('linked');
    expect(v.incident.sourceIp).toBe('203.0.113.10');
    expect(v.failureAccounts).toEqual(['alice']);
    expect(v.link.successEventId).toBe('EVT-0006');
    expect(v.explanation).toContain('alice failed 5 times from 203.0.113.10');
    expect(v.timing).toEqual({ sinceFirst: 30, sinceLast: 22, lastFailureFor: 'alice' });
    expect(v.explanation).toContain('30 seconds after the first failure and 22 seconds after the last failure');
    expect(v.reviewRules.map((r) => r.ruleId)).not.toContain('SSH-003');
  });

  it('does not link the shared-IP log but still surfaces the source-level rules', () => {
    const v = view('shared-ip.log');
    expect(v.link.status).toBe('not-linked');
    expect(v.incident.sourceIp).toBe('198.51.100.20');
    expect(v.failureAccounts).toEqual(['alice']);
    expect(v.link.account).toBe('bob');
    expect(v.explanation).toContain('The failures were for alice but the successful login was for bob');
    expect(v.reviewRules.map((r) => r.ruleId)).toContain('SSH-001');
    expect(v.reviewRules.map((r) => r.ruleId)).not.toContain('SSH-003');
    expect(v.timing).toEqual({ sinceFirst: 300, sinceLast: 292, lastFailureFor: 'alice' });
    expect(v.explanation).toContain('The last failure, for alice, came 4 minutes 52 seconds before the login');
  });
});

describe('describeSharedWifiSide with several logins in one case', () => {
  it('shows the linked login even when an unrelated earlier login comes first in the log', () => {
    const lines = [
      'Mar 14 09:50:00 srv sshd[1]: Accepted password for alice from 203.0.113.77 port 40000 ssh2',
      ...[0, 2, 4, 6, 8].map((s, i) => `Mar 14 10:00:0${s} srv sshd[1${i}]: Failed password for alice from 203.0.113.77 port 4000${i + 1} ssh2`),
      'Mar 14 10:00:30 srv sshd[20]: Accepted password for alice from 203.0.113.77 port 40009 ssh2',
    ].join('\n');
    const built = buildInvestigations(analyzeLogs(lines, { referenceYear: 2026 }), { datasetSource: 'test', isSynthetic: true });
    const v = describeSharedWifiSide('same-account', built)!;
    expect(v.link.status).toBe('linked');
    expect(v.link.successEventId).toBe('EVT-0007');
  });
});

describe('announcements', () => {
  it('summarises the computed statuses of both sides', () => {
    const text = (file: string) => readFileSync(join(process.cwd(), 'public', 'samples', 'shared-wifi', file), 'utf8');
    const views = SHARED_WIFI_DEMO_SIDES.map((side) => {
      const built = buildInvestigations(analyzeLogs(text(side.file), { referenceYear: 2026 }), { datasetSource: side.label, isSynthetic: true });
      return describeSharedWifiSide(side.id, built)!;
    });
    expect(comparisonAnnouncement(views)).toBe('Shared Wi-Fi comparison loaded: same account linked, shared IP not linked');
    expect(citationAnnouncement('EVT-0006', views[0])).toBe('Showing EVT-0006 in Shared Wi-Fi demo: same account, case 203.0.113.10');
  });
});
