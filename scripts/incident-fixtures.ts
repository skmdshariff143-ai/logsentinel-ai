import { formatEventId } from '../src/lib/investigation/eventId';

export type Expected = 'linked' | 'not-linked' | 'uncertain';

export interface TruthRelationship {
  account: string;
  sourceIp: string;
  failureLineNos: number[];
  successLineNo: number;
  expected: Expected;
  expectedFailureEventIds: string[];
  expectedSuccessEventId: string;
}

export interface TruthCase {
  id: string;
  title: string;
  logFile: string;
  scenario: string;
  relationships: TruthRelationship[];
  reviewIncident?: { sourceIp: string; expectedRuleIds: string[] };
}

export interface GroundTruth {
  referenceYear: number;
  note: string;
  cases: TruthCase[];
}

export interface Fixture {
  truth: TruthCase;
  log: string;
}

export const REFERENCE_YEAR = 2026;

type Kind = 'failed' | 'invalid' | 'accepted';
// sec = seconds since 00:00 on Mar 14; null = the timestamp is unreadable (month token is not a month)
interface Entry {
  sec: number | null;
  kind: Kind;
  user: string;
  ip: string;
}

const T0 = 10 * 3600;
const pad = (n: number): string => String(n).padStart(2, '0');

function render(e: Entry, n: number): string {
  const ts = e.sec === null ? 'Xxx 14 10:00:00' : `Mar 14 ${pad(Math.floor(e.sec / 3600))}:${pad(Math.floor((e.sec % 3600) / 60))}:${pad(e.sec % 60)}`;
  const tail = `from ${e.ip} port ${40000 + n}`;
  const msg =
    e.kind === 'accepted' ? `Accepted password for ${e.user} ${tail} ssh2` : e.kind === 'invalid' ? `Invalid user ${e.user} ${tail}` : `Failed password for ${e.user} ${tail} ssh2`;
  return `${ts} srv sshd[${2000 + n}]: ${msg}`;
}

const fail = (user: string, ip: string, sec: number | null, kind: Kind = 'failed'): Entry => ({ sec, kind, user, ip });
const ok = (user: string, ip: string, sec: number): Entry => ({ sec, kind: 'accepted', user, ip });
const burst = (user: string, ip: string, start: number, n: number, step: number): Entry[] =>
  Array.from({ length: n }, (_, i) => fail(user, ip, start + i * step));

const linesWhere = (entries: Entry[], pred: (e: Entry) => boolean): number[] => entries.flatMap((e, i) => (pred(e) ? [i + 1] : []));

// Expected relationship written from the scenario's intent: failures are the lines the author wrote for that account and
// source before the success; the success is the one accepted line for that account and source.
function rel(entries: Entry[], account: string, sourceIp: string, expected: Expected, failureUser: string = account): TruthRelationship {
  const failureLineNos = linesWhere(entries, (e) => e.kind !== 'accepted' && e.user === failureUser && e.ip === sourceIp);
  const [successLineNo] = linesWhere(entries, (e) => e.kind === 'accepted' && e.user === account && e.ip === sourceIp);
  return {
    account,
    sourceIp,
    failureLineNos,
    successLineNo,
    expected,
    expectedFailureEventIds: failureLineNos.map(formatEventId),
    expectedSuccessEventId: formatEventId(successLineNo),
  };
}

function make(id: string, title: string, scenario: string, entries: Entry[], relationships: TruthRelationship[], reviewIncident?: TruthCase['reviewIncident']): Fixture {
  const truth: TruthCase = { id, title, logFile: `${id}.log`, scenario, relationships, ...(reviewIncident ? { reviewIncident } : {}) };
  return { truth, log: entries.map((e, i) => render(e, i + 1)).join('\n') + '\n' };
}

export function buildIncidentFixtures(): { referenceYear: number; fixtures: Fixture[] } {
  const fixtures: Fixture[] = [];

  let ip = '203.0.113.10';
  let e: Entry[] = [...burst('alice', ip, T0, 5, 2), ok('alice', ip, T0 + 30)];
  fixtures.push(make('C1', 'Same account and source: repeated failures then success inside the window', 'alice fails 5 times in 8 seconds, then logs in 30 seconds after the first failure.', e, [rel(e, 'alice', ip, 'linked')]));

  ip = '198.51.100.20';
  e = [...burst('alice', ip, T0, 5, 2), ok('bob', ip, T0 + 300)];
  fixtures.push(make('C2', 'Shared IP (two students behind one Wi-Fi/NAT): failures for one account, success for another', 'alice mistypes her password 5 times; five minutes later a different student, bob, logs in correctly from the same public IP.', e, [rel(e, 'bob', ip, 'not-linked')]));

  ip = '203.0.113.30';
  e = [...burst('carol', ip, T0 - 3600, 5, 2), ok('carol', ip, T0 - 3600 + 1800)];
  fixtures.push(make('C3', 'Same account and source, success outside the window', 'carol fails 5 times, then logs in 30 minutes later (window is 15 minutes).', e, [rel(e, 'carol', ip, 'not-linked')]));

  ip = '203.0.113.40';
  e = [fail('dave', ip, T0 + 3), fail('dave', ip, T0 + 1), ok('dave', ip, T0 + 20), fail('dave', ip, T0), fail('dave', ip, T0 + 2), fail('dave', ip, T0 + 4)];
  fixtures.push(make('C4', 'Out-of-order lines with valid timestamps', 'The file lists lines out of order (e.g. a forwarder flushed late): the success line appears third but every failure is timestamped before it.', e, [rel(e, 'dave', ip, 'linked')]));

  ip = '198.51.100.50';
  e = [fail('erin', ip, null), fail('erin', ip, null), fail('erin', ip, null), ok('erin', ip, T0 + 30)];
  fixtures.push(make('C5a', 'Missing timestamp on the failures', 'erin has 3 failed attempts whose timestamps are unreadable, then an accepted login; ordering cannot be established.', e, [rel(e, 'erin', ip, 'uncertain')]));

  ip = '198.51.100.51';
  e = [fail('', ip, T0, 'invalid'), fail('', ip, T0 + 2, 'invalid'), fail('', ip, T0 + 4, 'invalid'), ok('frank', ip, T0 + 30)];
  fixtures.push(make('C5b', 'Missing account name on the failures', 'Three "Invalid user" lines carry an empty username, then frank logs in from the same IP; the failures may or may not be his.', e, [rel(e, 'frank', ip, 'uncertain', '')]));

  ip = '192.0.2.60';
  e = ['root', 'admin', 'test', 'oracle', 'ubuntu', 'postgres'].map((u, i) => fail(u, ip, T0 + i * 3, i % 2 ? 'invalid' : 'failed'));
  fixtures.push(make('C6', 'Multi-account failure burst with no success', 'One IP tries six common usernames in 15 seconds and never gets in. No login to link, but it must still surface for review.', e, [], { sourceIp: ip, expectedRuleIds: ['SSH-002'] }));

  ip = '203.0.113.70';
  e = [...burst('gina', ip, T0, 5, 1), ok('gina', ip, T0 + 900)];
  fixtures.push(make('C7', 'Success exactly at the window edge', 'gina fails 5 times in 4 seconds and logs in exactly 15:00 after the first failure. The window is "at most 15 minutes", so the edge is inside.', e, [rel(e, 'gina', ip, 'linked')]));

  ip = '203.0.113.80';
  e = [fail('hank', ip, T0), ok('hank', ip, T0 + 10)];
  fixtures.push(make('C8', 'Single failure then success', 'hank mistypes once and succeeds ten seconds later: an ordinary typo, not repeated failures.', e, [rel(e, 'hank', ip, 'not-linked')]));

  const srcA = '192.0.2.91';
  const srcB = '192.0.2.92';
  e = [];
  for (let i = 0; i < 5; i++) e.push(fail('grace', srcA, T0 + i * 4), fail('grace', srcB, T0 + i * 4 + 2));
  e.push(ok('grace', srcB, T0 + 40));
  fixtures.push(make('C9', 'Two sources hitting one account', 'Two IPs each fail 5 times against grace in the same minute; only the second IP then logs in. The login relates to the second IP failures only.', e, [rel(e, 'grace', srcB, 'linked')]));

  ip = '203.0.113.100';
  e = [...burst('ivan', ip, T0, 5, 1), ok('ivan', ip, T0 + 905)];
  fixtures.push(make('C10', 'Success just beyond the window edge', 'ivan fails 5 times in 4 seconds and logs in 15:05 after the first failure, so every failure is older than 15 minutes.', e, [rel(e, 'ivan', ip, 'not-linked')]));

  return { referenceYear: REFERENCE_YEAR, fixtures };
}

export function buildGroundTruth(): GroundTruth {
  const { referenceYear, fixtures } = buildIncidentFixtures();
  return {
    referenceYear,
    note: 'Written from the intent of each scenario in scripts/incident-fixtures.ts, not produced by running the detector. Failure ids are scored only for expected "linked" relationships.',
    cases: fixtures.map((f) => f.truth),
  };
}
