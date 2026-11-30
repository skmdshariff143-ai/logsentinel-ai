import { compareEvents } from './parse';
import type { AuthEvent, InvestigationConfig, RuleHit, RuleId, SuccessLink } from './types';

const MIN = 60_000;
const HOUR = 60 * MIN;

export const DEFAULT_CONFIG: InvestigationConfig = {
  windowMs: 10 * MIN,
  userFailureThreshold: 5,
  sprayDistinctAccounts: 4,
  successLinkMs: 10 * MIN,
  minHistoryEvents: 20,
};

const RANGES: Record<keyof InvestigationConfig, [number, number]> = {
  windowMs: [1000, 24 * HOUR],
  userFailureThreshold: [2, 1000],
  sprayDistinctAccounts: [2, 1000],
  successLinkMs: [0, 24 * HOUR],
  minHistoryEvents: [1, 10_000],
};

/** Overlays `partial` on the defaults, clamping each value to a sane range; non-finite values fall back to the default. */
export function mergeConfig(partial: Partial<InvestigationConfig> = {}): InvestigationConfig {
  const out = { ...DEFAULT_CONFIG };
  for (const k of Object.keys(RANGES) as (keyof InvestigationConfig)[]) {
    const v = partial[k];
    if (typeof v !== 'number' || !Number.isFinite(v)) continue;
    const [lo, hi] = RANGES[k];
    out[k] = Math.min(hi, Math.max(lo, Math.round(v)));
  }
  return out;
}

/**
 * Greedy maximal bursts over time-sorted events. A window is inclusive: lastTs - firstTs <= windowMs.
 * A window qualifies when it holds >= threshold distinct keys; qualifying windows that overlap are merged,
 * so one long attack yields one range (which may be longer than windowMs).
 */
function burstRanges(evs: AuthEvent[], windowMs: number, threshold: number, key: (e: AuthEvent) => string): [number, number][] {
  const counts = new Map<string, number>();
  const ranges: [number, number][] = [];
  let j = 0;
  for (let i = 0; i < evs.length; i++) {
    while (j < evs.length && evs[j].tsMs - evs[i].tsMs <= windowMs) {
      const k = key(evs[j++]);
      counts.set(k, (counts.get(k) ?? 0) + 1);
    }
    if (counts.size >= threshold) {
      const last = ranges[ranges.length - 1];
      if (last && i <= last[1]) last[1] = j - 1;
      else ranges.push([i, j - 1]);
    }
    const k = key(evs[i]);
    const c = (counts.get(k) ?? 1) - 1;
    if (c) counts.set(k, c);
    else counts.delete(k);
  }
  return ranges;
}

const sortedUnique = (xs: string[]) => [...new Set(xs)].sort();
const minutes = (ms: number) => `${(ms / MIN).toFixed(1)} min`;
const windowLabel = (ms: number) => (ms % MIN === 0 ? `${ms / MIN} min` : `${ms / 1000} s`);

/**
 * Detects R1 'user-failures' (>= userFailureThreshold failures for one account) and R2 'source-spray'
 * (failures against >= sprayDistinctAccounts distinct accounts from one source) inside an inclusive window,
 * then attaches linked successes. Input order does not matter.
 */
export function detectHits(events: AuthEvent[], config: InvestigationConfig): RuleHit[] {
  const sorted = [...events].sort(compareEvents);
  const failures = sorted.filter((e) => e.outcome === 'failure');
  const byUser = new Map<string, AuthEvent[]>();
  const bySource = new Map<string, AuthEvent[]>();
  const successesByUser = new Map<string, AuthEvent[]>();
  const push = (m: Map<string, AuthEvent[]>, k: string, e: AuthEvent) => (m.get(k) ?? m.set(k, []).get(k)!).push(e);
  for (const e of failures) {
    push(byUser, e.user, e);
    if (e.srcIp) push(bySource, e.srcIp, e);
  }
  for (const e of sorted) if (e.outcome === 'success') push(successesByUser, e.user, e);

  const { windowMs } = config;
  const hits: RuleHit[] = [];

  const make = (rule: RuleId, entity: string, burst: AuthEvent[]): RuleHit => {
    const users = sortedUnique(burst.map((e) => e.user));
    const sources = rule === 'source-spray' ? [entity] : sortedUnique(burst.flatMap((e) => (e.srcIp ? [e.srcIp] : [])));
    const first = burst[0];
    const last = burst[burst.length - 1];
    const span = minutes(last.tsMs - first.tsMs);
    const isR1 = rule === 'user-failures';
    const observed = isR1 ? burst.length : users.length;
    const threshold = isR1 ? config.userFailureThreshold : config.sprayDistinctAccounts;
    const text = isR1
      ? `${entity} had ${observed} failed logins within ${span} (threshold ${threshold} in ${windowLabel(windowMs)})`
      : `${entity} failed against ${observed} distinct accounts within ${span} (threshold ${threshold} in ${windowLabel(windowMs)})`;
    const successLinks: SuccessLink[] = [];
    for (const u of users) {
      for (const s of successesByUser.get(u) ?? []) {
        if (!s.srcIp || !sources.includes(s.srcIp) || s.tsMs <= first.tsMs || s.tsMs > last.tsMs + config.successLinkMs) continue;
        const m = Math.round(((s.tsMs - last.tsMs) / MIN) * 100) / 100;
        successLinks.push({
          eventId: s.id,
          user: s.user,
          srcIp: s.srcIp,
          ts: s.ts,
          minutesAfterLastFailure: m,
          reason: `${s.user} signed in from ${s.srcIp}, the same source as the failures, ${Math.abs(m)} min ${m < 0 ? 'before' : 'after'} the last of ${burst.length} failures`,
        });
      }
    }
    return { rule, entity, threshold, windowMs, observed, eventIds: burst.map((e) => e.id), firstTs: first.ts, lastTs: last.ts, firstMs: first.tsMs, lastMs: last.tsMs, users, sources, successLinks, text };
  };

  for (const [user, evs] of byUser) {
    for (const [a, b] of burstRanges(evs, windowMs, config.userFailureThreshold, (e) => e.id)) hits.push(make('user-failures', user, evs.slice(a, b + 1)));
  }
  for (const [ip, evs] of bySource) {
    for (const [a, b] of burstRanges(evs, windowMs, config.sprayDistinctAccounts, (e) => e.user)) hits.push(make('source-spray', ip, evs.slice(a, b + 1)));
  }
  return hits.sort((x, y) => x.firstMs - y.firstMs || (x.rule < y.rule ? -1 : x.rule > y.rule ? 1 : 0) || (x.entity < y.entity ? -1 : 1));
}
