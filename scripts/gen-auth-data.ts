import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

// Deterministic auth-log generators. Only reserved example addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and fictional users.
// Usage: npm run gen:auth   (writes data/samples/auth-demo.jsonl, data/eval/auth-eval.jsonl, data/eval/auth-eval-labels.json)

const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;
const NAT = '203.0.113.10';
const EVAL_VERSION = 1;
const DEMO_SEED = 20260302;
const EVAL_SEED = 7301;

interface Raw {
  tsMs: number;
  user: string;
  ip: string | null;
  outcome: 'success' | 'failure';
  method: string;
  host: string;
  scn?: string;
  tag?: string;
}

function mulberry32(seed: number) {
  let a = seed;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function makeRng(seed: number) {
  const next = mulberry32(seed);
  const int = (lo: number, hi: number) => lo + Math.floor(next() * (hi - lo + 1));
  const pick = <T,>(xs: T[]) => xs[int(0, xs.length - 1)];
  const shuffle = <T,>(xs: T[]) => {
    const a = [...xs];
    for (let i = a.length - 1; i > 0; i--) {
      const j = int(0, i);
      [a[i], a[j]] = [a[j], a[i]];
    }
    return a;
  };
  return { next, int, pick, shuffle };
}
type Rng = ReturnType<typeof makeRng>;

const iso = (ms: number) => new Date(ms).toISOString().replace('.000Z', 'Z');
const dayStart = (y: number, m: number, d: number) => Date.UTC(y, m - 1, d);
const isWeekday = (ms: number) => ![0, 6].includes(new Date(ms).getUTCDay());

function weekdays(from: number, count: number): number[] {
  const out: number[] = [];
  for (let t = from; out.length < count; t += DAY) if (isWeekday(t)) out.push(t);
  return out;
}

const ev = (tsMs: number, user: string, ip: string | null, outcome: Raw['outcome'], rng: Rng, scn?: string): Raw => ({
  tsMs,
  user,
  ip,
  outcome,
  method: rng.next() < 0.8 ? 'password' : 'sso',
  host: rng.next() < 0.7 ? 'vpn-gw' : 'sso-portal',
  scn,
});

interface Person {
  name: string;
  ip: string;
  shift: number;
}

/** Normal weekday activity: 3-4 logins over the shift and, with probability `mistype`, one failed attempt just before a login. */
function workday(day: number, p: Person, rng: Rng, mistype: number, logins = rng.int(3, 4)): Raw[] {
  const out: Raw[] = [];
  const offsets = [0, 2, 4, 6, 8].slice(0, logins);
  for (const o of offsets) {
    const t = day + (p.shift + o) * HOUR + rng.int(0, 40) * MIN + rng.int(0, 59) * 1000;
    if (p.ip !== NAT && rng.next() < mistype) out.push(ev(t - rng.int(20, 50) * 1000, p.name, p.ip, 'failure', rng));
    out.push({ ...ev(t, p.name, p.ip, 'success', rng), tag: 'bg' });
  }
  return out;
}

function toLine(id: string, e: Raw, withIp = true): string {
  const o: Record<string, string> = { id, ts: iso(e.tsMs), user: e.user };
  if (withIp && e.ip) o.src_ip = e.ip;
  return JSON.stringify({ ...o, outcome: e.outcome, method: e.method, host: e.host });
}

const sortStable = (xs: Raw[]) => xs.map((e, i) => ({ e, i })).sort((a, b) => a.e.tsMs - b.e.tsMs || a.i - b.i).map((x) => x.e);
const evtId = (n: number) => `evt-${String(n).padStart(6, '0')}`;

function write(path: string, text: string) {
  mkdirSync(join(path, '..'), { recursive: true });
  writeFileSync(path, text);
}

// ---------------------------------------------------------------- demo

function generateDemo(): string {
  const rng = makeRng(DEMO_SEED);
  const names = ['alice', 'bob', 'carol', 'dave', 'erin', 'frank', 'grace', 'heidi', 'ivan', 'judy', 'karl', 'laura'];
  const nat = new Set(['bob', 'carol', 'dave', 'erin', 'frank']);
  const people: Person[] = names.map((name, i) => ({ name, ip: nat.has(name) ? NAT : `192.0.2.${11 + i}`, shift: 8 + (i % 3) }));
  const hist = weekdays(dayStart(2026, 3, 2), 10);
  const today = dayStart(2026, 3, 16);
  const events: Raw[] = [];

  for (const d of hist) for (const p of people) events.push(...workday(d, p, rng, 0.08));
  const todayBg = people.flatMap((p) => workday(today, p, rng, 0, rng.int(1, 2)));
  const alice = people[0];
  const keep = (e: Raw) => !['alice', 'bob', 'carol', 'dave'].includes(e.user) || e.tsMs > today + 11 * HOUR;
  events.push(...todayBg.filter(keep));

  // Benign: alice mistypes twice then succeeds.
  const a0 = today + 9 * HOUR + 3 * MIN;
  events.push(ev(a0 + 10_000, 'alice', alice.ip, 'failure', rng), ev(a0 + 41_000, 'alice', alice.ip, 'failure', rng), ev(a0 + 80_000, 'alice', alice.ip, 'success', rng));
  // Benign: three office accounts each fail once from the shared NAT, then succeed (below the spray threshold).
  ['bob', 'carol', 'dave'].forEach((u, i) => {
    const t = today + 8 * HOUR + (55 + 2 * i) * MIN;
    events.push(ev(t, u, NAT, 'failure', rng), ev(t + 50_000, u, NAT, 'success', rng));
  });
  // Suspicious: one source fails against 7 accounts in ~6 minutes at 03:00 UTC, then one of them succeeds from it 4 minutes later.
  const victims = ['bob', 'carol', 'dave', 'erin', 'frank', 'grace', 'heidi'];
  const s0 = today + 3 * HOUR + 10_000;
  victims.forEach((u, i) => events.push(ev(s0 + i * 55_000, u, '198.51.100.77', 'failure', rng)));
  events.push(ev(s0 + 6 * 55_000 + 4 * MIN, 'grace', '198.51.100.77', 'success', rng));

  const sorted = sortStable(events);
  const bg = sorted.filter((e) => e.tag === 'bg' && e.tsMs >= today);
  const moved = new Set([bg[1], bg[3], bg[5]]);
  const noIp = bg[8];
  const lines: string[] = [];
  const dupAt = new Set([40, 130]);
  const badAt = 77;
  let n = 0;
  sorted.forEach((e, i) => {
    const id = evtId(++n);
    if (moved.has(e)) return;
    const line = toLine(id, e, e !== noIp);
    if (i === badAt) lines.push('{"id":"evt-corrupt","ts":"2026-03-09T09:1');
    lines.push(line);
    if (dupAt.has(i)) lines.push(line);
  });
  sorted.forEach((e, i) => {
    if (moved.has(e)) lines.push(toLine(evtId(i + 1), e));
  });
  return lines.join('\n') + '\n';
}

// ---------------------------------------------------------------- eval

type Kind =
  | 'spray-success' | 'spray-nosuccess' | 'slow-spray' | 'spray-outside-window'
  | 'brute-success' | 'brute-nosuccess' | 'brute-outside-window'
  | 'mistype' | 'nat-rush' | 'holiday-return' | 'service-chronic' | 'forgot-password' | 'stale-credential';

const MALICIOUS = new Set<Kind>(['spray-success', 'spray-nosuccess', 'slow-spray', 'spray-outside-window', 'brute-success', 'brute-nosuccess', 'brute-outside-window']);

// [queue day index, kind]: 16 malicious and 24 benign scenarios.
const SCHEDULE: [number, Kind][] = [
  [0, 'spray-success'], [0, 'brute-nosuccess'], [0, 'mistype'], [0, 'mistype'], [0, 'nat-rush'], [0, 'forgot-password'],
  [1, 'spray-nosuccess'], [1, 'brute-success'], [1, 'slow-spray'], [1, 'mistype'], [1, 'holiday-return'], [1, 'service-chronic'],
  [2, 'spray-success'], [2, 'spray-outside-window'], [2, 'mistype'], [2, 'mistype'], [2, 'nat-rush'], [2, 'forgot-password'],
  [3, 'brute-success'], [3, 'spray-nosuccess'], [3, 'brute-outside-window'], [3, 'mistype'], [3, 'holiday-return'], [3, 'service-chronic'],
  [4, 'spray-success'], [4, 'slow-spray'], [4, 'mistype'], [4, 'nat-rush'], [4, 'stale-credential'],
  [5, 'brute-nosuccess'], [5, 'spray-outside-window'], [5, 'mistype'], [5, 'holiday-return'], [5, 'service-chronic'], [5, 'stale-credential'],
  [6, 'spray-nosuccess'], [6, 'brute-success'], [6, 'mistype'], [6, 'nat-rush'], [6, 'forgot-password'],
];
const FIXED_HOUR: Partial<Record<Kind, number>> = { 'nat-rush': 8, 'service-chronic': 15 };
const HOURS: Partial<Record<Kind, number[]>> = {
  'holiday-return': [10, 11, 12],
  mistype: [10, 11, 12, 13, 14, 16, 17],
  'forgot-password': [10, 11, 12, 13, 14, 16, 17],
  'stale-credential': [11, 12, 13, 14, 16],
};
const MAL_HOURS = [1, 2, 3, 4, 5, 19, 20, 21, 22, 10, 11, 12, 13, 14, 16, 17];

function generateEval() {
  const rng = makeRng(EVAL_SEED);
  const natUsers = ['bob', 'carol', 'dave', 'erin', 'frank', 'grace', 'karl', 'laura'];
  const own = ['alice', 'heidi', 'ivan', 'judy', 'mona', 'nina', 'oscar', 'peggy', 'quinn', 'ruth', 'sam', 'trent'];
  const people: Person[] = [
    ...natUsers.map((name, i) => ({ name, ip: NAT, shift: 8 + (i % 3) })),
    ...own.map((name, i) => ({ name, ip: `192.0.2.${21 + i}`, shift: 8 + ((i + 1) % 3) })),
  ];
  const all = people.map((p) => p.name);
  const byName = new Map(people.map((p) => [p.name, p]));
  const SVC = { name: 'svc-backup', ip: '192.0.2.200', shift: 8 };
  const holiday = ['heidi', 'ivan', 'judy'];
  const histDays = weekdays(dayStart(2026, 3, 2), 10);
  const queueDays = weekdays(dayStart(2026, 3, 16), 7);
  const events: Raw[] = [];
  const svcBurst = (t: number, scn?: string): Raw[] => {
    const out: Raw[] = [];
    let c = t;
    for (let i = rng.int(6, 9); i > 0; i--) {
      out.push(ev(c, SVC.name, SVC.ip, 'failure', rng, scn));
      c += rng.int(20, 30) * 1000;
    }
    out.push(ev(c + rng.int(40, 90) * 1000, SVC.name, SVC.ip, 'success', rng, scn));
    return out;
  };

  // 14 days of benign history (10 weekdays).
  histDays.forEach((d, di) => {
    for (const p of people) {
      if (holiday.includes(p.name)) {
        if (di < 5) events.push(...workday(d, p, rng, 0.06, 5));
      } else events.push(...workday(d, p, rng, 0.06));
    }
    for (let h = 8; h <= 17; h++) events.push({ ...ev(d + h * HOUR + rng.int(0, 5) * MIN, SVC.name, SVC.ip, 'success', rng), tag: 'bg' });
    events.push(...svcBurst(d + 9 * HOUR + rng.int(10, 30) * MIN), ...svcBurst(d + 15 * HOUR + rng.int(0, 15) * MIN));
    if ([2, 5, 8].includes(di)) {
      const t = d + 8 * HOUR + 40 * MIN;
      rng.shuffle(natUsers).slice(0, rng.int(2, 3)).forEach((u, i) => events.push(ev(t + i * 80_000, u, NAT, 'failure', rng), ev(t + i * 80_000 + 50_000, u, NAT, 'success', rng)));
    }
  });

  // Queue days: background plus labeled scenarios.
  const labels: { scenarioId: string; queueDay: number; label: string; kind: Kind; ids: Raw[] }[] = [];
  let attackerN = 0;
  const counters: Partial<Record<Kind, number>> = {};
  queueDays.forEach((d, qi) => {
    const bg: Raw[] = [];
    for (const p of people) if (!holiday.includes(p.name)) bg.push(...workday(d, p, rng, 0.05));
    for (let h = 8; h <= 17; h++) bg.push({ ...ev(d + h * HOUR + rng.int(0, 5) * MIN, SVC.name, SVC.ip, 'success', rng), tag: 'bg' });

    const used = new Set<number>();
    const todays = SCHEDULE.filter(([q]) => q === qi).map(([, kind]) => kind);
    const hourFor = new Map<number, number>();
    const order = [...todays.keys()].sort((a, b) => Number(FIXED_HOUR[todays[b]] !== undefined) - Number(FIXED_HOUR[todays[a]] !== undefined));
    for (const i of order) {
      const kind = todays[i];
      const h = FIXED_HOUR[kind] ?? rng.pick((HOURS[kind] ?? MAL_HOURS).filter((x) => !used.has(x)));
      used.add(h);
      hourFor.set(i, h);
    }
    const freeUsers = rng.shuffle(all);
    const scnEvents: Raw[] = [];
    todays.forEach((kind, i) => {
      const scn = `S${String(labels.length + 1).padStart(2, '0')}`;
      const k = (counters[kind] = (counters[kind] ?? 0) + 1) - 1;
      const t0 = d + hourFor.get(i)! * HOUR + rng.int(0, 15) * MIN + rng.int(0, 59) * 1000;
      const out: Raw[] = [];
      const f = (t: number, u: string, ip: string) => out.push(ev(t, u, ip, 'failure', rng, scn));
      const s = (t: number, u: string, ip: string) => out.push(ev(t, u, ip, 'success', rng, scn));
      const attacker = () => (attackerN++ % 2 ? `203.0.113.${100 + attackerN}` : `198.51.100.${10 + attackerN}`);
      const victims = (n: number) => freeUsers.splice(0, n);
      const ownIp = (u: string) => byName.get(u)!.ip;
      const spray = (n: number, gap: () => number, success: boolean) => {
        const ip = attacker();
        const v = victims(n);
        let t = t0;
        let last = t0;
        v.forEach((u) => {
          last = t;
          f(t, u, ip);
          t += gap();
        });
        if (success) s(last + rng.int(3, 8) * MIN, rng.pick(v), ip);
      };
      const brute = (n: number, step: number, success: boolean) => {
        const ip = attacker();
        const [u] = victims(1);
        for (let j = 0; j < n; j++) f(t0 + j * step, u, ip);
        if (success) s(t0 + (n - 1) * step + rng.int(2, 6) * MIN, u, ip);
      };
      const burstThenLogin = (u: string, n: number, lo: number, hi: number, success: boolean) => {
        let t = t0;
        let last = t0;
        for (let j = 0; j < n; j++) {
          last = t;
          f(t, u, ownIp(u));
          t += rng.int(lo, hi) * 1000;
        }
        if (success) s(last + rng.int(60, 180) * 1000, u, ownIp(u));
      };

      switch (kind) {
        case 'spray-success': spray(rng.int(6, 9), () => rng.int(35, 55) * 1000, true); break;
        case 'spray-nosuccess': spray(rng.int(5, 8), () => rng.int(35, 55) * 1000, false); break;
        case 'slow-spray': spray(4, () => 190_000, false); break;
        case 'spray-outside-window': spray(5, () => 210_000, false); break;
        case 'brute-success': brute(rng.int(12, 30), 15_000, true); break;
        case 'brute-nosuccess': brute(rng.int(12, 30), 15_000, false); break;
        case 'brute-outside-window': brute(8, 190_000, false); break;
        case 'mistype': {
          const u = freeUsers.splice(freeUsers.findIndex((x) => !holiday.includes(x)), 1)[0];
          burstThenLogin(u, rng.int(2, 3), 12, 25, true);
          break;
        }
        case 'nat-rush':
          rng.shuffle(natUsers).slice(0, rng.int(5, 6)).forEach((u, j) => {
            const t = t0 + j * 70_000 + rng.int(0, 20) * 1000;
            f(t, u, NAT);
            s(t + rng.int(40, 80) * 1000, u, NAT);
          });
          break;
        case 'holiday-return': burstThenLogin(holiday[k], rng.int(5, 6), 30, 50, true); break;
        case 'forgot-password': burstThenLogin(['mona', 'nina', 'oscar'][k], 6, 25, 45, true); break;
        case 'stale-credential': burstThenLogin(['peggy', 'quinn'][k], rng.int(6, 8), 60, 90, false); break;
        case 'service-chronic': out.push(...svcBurst(t0, scn)); break;
      }
      labels.push({ scenarioId: scn, queueDay: qi + 1, label: MALICIOUS.has(kind) ? 'malicious' : 'benign', kind, ids: out });
      scnEvents.push(...out);
    });
    events.push(...scnEvents);

    // Drop background activity that would blur a scenario: same user within 30 minutes of that user's scenario events.
    const span = new Map<string, [number, number]>();
    for (const e of scnEvents) {
      const [lo, hi] = span.get(e.user) ?? [Infinity, -Infinity];
      span.set(e.user, [Math.min(lo, e.tsMs), Math.max(hi, e.tsMs)]);
    }
    events.push(...bg.filter((e) => {
      const r = span.get(e.user);
      return !r || e.tsMs < r[0] - 30 * MIN || e.tsMs > r[1] + 30 * MIN;
    }));
  });

  const sorted = sortStable(events);
  const idOf = new Map(sorted.map((e, i) => [e, evtId(i + 1)]));
  return {
    text: sorted.map((e) => toLine(idOf.get(e)!, e)).join('\n') + '\n',
    labels: {
      seed: EVAL_SEED,
      version: EVAL_VERSION,
      queueDates: queueDays.map((d) => iso(d).slice(0, 10)),
      scenarios: labels.map((l) => ({
        scenarioId: l.scenarioId,
        queueDay: l.queueDay,
        label: l.label,
        kind: l.kind,
        eventIds: sortStable(l.ids).map((e) => idOf.get(e)!),
      })),
    },
  };
}

write(join('data', 'samples', 'auth-demo.jsonl'), generateDemo());
const ds = generateEval();
write(join('data', 'eval', 'auth-eval.jsonl'), ds.text);
write(join('data', 'eval', 'auth-eval-labels.json'), JSON.stringify(ds.labels, null, 2) + '\n');
console.log(`demo: data/samples/auth-demo.jsonl\neval: ${ds.text.trim().split('\n').length} events, ${ds.labels.scenarios.length} scenarios`);
