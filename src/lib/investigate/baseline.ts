import { compareEvents } from './parse';
import type { AnomalyAssessment, AnomalyFeature, AnomalyObservation, AuthEvent, Incident, InvestigationConfig } from './types';

const MIN = 60_000;
const DAY = 86_400_000;
const MAX_HISTORY_DAYS = 60;
const MIN_HISTORY_DAYS = 3;

/** Floors keep z finite when history is flat: a count or distinct-account baseline never divides by less than 1, a rate by less than 0.1, a login hour by less than 1 h. */
const FLOOR: Record<AnomalyFeature, number> = { failureCount: 1, distinctAccounts: 1, failureRate: 0.1, loginHour: 1 };

const round = (x: number, dp: number) => Math.round(x * 10 ** dp) / 10 ** dp;

/** Unusualness index 0..100 = 100 * (1 - exp(-max(0, z) / 4)). Monotonic in z; z=4 gives 63.2. It is not a probability. */
export const unusualnessIndex = (z: number) => round(100 * (1 - Math.exp(-Math.max(0, z) / 4)), 1);

function meanStd(xs: number[]): { mean: number; std: number } {
  const mean = xs.reduce((a, b) => a + b, 0) / xs.length;
  return { mean, std: Math.sqrt(xs.reduce((a, b) => a + (b - mean) ** 2, 0) / xs.length) };
}

const circDist = (a: number, b: number) => Math.min(Math.abs(a - b), 24 - Math.abs(a - b));

/** Hour 0..23 minimizing the summed circular distance to `hours`; ties go to the earliest hour. */
function circularMedian(hours: number[]): number {
  let best = 0;
  let bestSum = Infinity;
  for (let c = 0; c < 24; c++) {
    const sum = hours.reduce((s, h) => s + circDist(h, c), 0);
    if (sum < bestSum) [best, bestSum] = [c, sum];
  }
  return best;
}

const median = (xs: number[]) => {
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};

const windowLabel = (ms: number) => (ms % MIN === 0 ? `${ms / MIN} min` : `${ms / 1000} s`);
const hh = (h: number) => `${String(h).padStart(2, '0')}:00 UTC`;
const pct = (x: number) => `${Math.round(x * 100)}%`;

/** Largest number of distinct keys inside any inclusive window of windowMs over time-sorted events. */
function maxInWindow(evs: AuthEvent[], windowMs: number, key: (e: AuthEvent) => string): number {
  let best = 0;
  let j = 0;
  const counts = new Map<string, number>();
  for (let i = 0; i < evs.length; i++) {
    for (; j < evs.length && evs[j].tsMs - evs[i].tsMs <= windowMs; j++) counts.set(key(evs[j]), (counts.get(key(evs[j])) ?? 0) + 1);
    best = Math.max(best, counts.size);
    const k = key(evs[i]);
    if (counts.get(k) === 1) counts.delete(k);
    else counts.set(k, counts.get(k)! - 1);
  }
  return best;
}

interface Entity {
  kind: 'user' | 'source';
  key: string;
  features: Set<AnomalyFeature>;
  observed: Map<AnomalyFeature, number>;
}

/**
 * Statistical baseline fitted ONLY on events strictly earlier than the incident start (no leakage).
 * Per entity (account for user-failures, source for source-spray, user for linked logins) history is bucketed
 * into windowMs-wide buckets counted back from the incident start, zero buckets included, over at most 60 days.
 * z = (observed - mean) / max(std, floor). Entities with fewer than minHistoryEvents earlier events or fewer than
 * 3 distinct earlier days are skipped; if none remain the status is 'insufficient-history' and the score is null.
 * Limitation: the observed burst is a sliding-window maximum while history uses fixed buckets, so z can read slightly high.
 */
export function assessIncident(incident: Incident, events: AuthEvent[], config: InvestigationConfig): AnomalyAssessment {
  const { windowMs, minHistoryEvents } = config;
  const start = incident.startMs;
  const sorted = [...events].sort(compareEvents);
  const byId = new Map(sorted.map((e) => [e.id, e]));
  const w = windowLabel(windowMs);
  const cap = Math.ceil((MAX_HISTORY_DAYS * DAY) / windowMs);

  const entities = new Map<string, Entity>();
  const entity = (kind: Entity['kind'], key: string) => {
    const k = `${kind}:${key}`;
    return entities.get(k) ?? entities.set(k, { kind, key, features: new Set(), observed: new Map() }).get(k)!;
  };
  const observe = (e: Entity, f: AnomalyFeature, v: number) => {
    e.features.add(f);
    e.observed.set(f, Math.max(e.observed.get(f) ?? -Infinity, v));
  };
  for (const h of incident.hits) {
    const burst = h.eventIds.map((id) => byId.get(id)!);
    if (h.rule === 'user-failures') {
      const e = entity('user', h.entity);
      observe(e, 'failureCount', maxInWindow(burst, windowMs, (x) => x.id));
      observe(e, 'failureRate', 0);
    } else {
      const e = entity('source', h.entity);
      observe(e, 'distinctAccounts', maxInWindow(burst, windowMs, (x) => x.user));
      observe(e, 'failureRate', 0);
    }
  }
  for (const l of incident.successLinks) observe(entity('user', l.user), 'loginHour', new Date(l.ts).getUTCHours());

  const observations: AnomalyObservation[] = [];
  const skipped: string[] = [];
  let best = { events: 0, days: 0 };

  for (const ent of entities.values()) {
    const mine = (e: AuthEvent) => (ent.kind === 'user' ? e.user === ent.key : e.srcIp === ent.key);
    const earlier = sorted.filter((e) => e.tsMs < start && mine(e));
    const nBuckets = earlier.length ? Math.min(cap, Math.ceil((start - earlier[0].tsMs) / windowMs)) : 0;
    const inHistory = earlier.filter((e) => Math.floor((start - 1 - e.tsMs) / windowMs) < nBuckets);
    const days = new Set(inHistory.map((e) => Math.floor(e.tsMs / DAY))).size;
    if (inHistory.length > best.events || (inHistory.length === best.events && days > best.days)) best = { events: inHistory.length, days };
    if (inHistory.length < minHistoryEvents || days < MIN_HISTORY_DAYS) {
      skipped.push(`${ent.key} (${inHistory.length} events over ${days} days)`);
      continue;
    }
    const bucket = (e: AuthEvent) => Math.floor((start - 1 - e.tsMs) / windowMs);
    const spanDays = Math.max(1, Math.round((nBuckets * windowMs) / DAY));
    const noun = ent.kind === 'user' ? 'account' : 'source';
    const push = (feature: AnomalyFeature, observed: number, mean: number, std: number, text: string, deviation = observed - mean) => {
      const z = deviation / Math.max(std, FLOOR[feature]);
      observations.push({ feature, entity: ent.key, observed: round(observed, 3), baselineMean: round(mean, 3), baselineStd: round(std, 3), z: round(z, 3), text });
    };

    if (ent.features.has('failureCount')) {
      const counts = new Array<number>(nBuckets).fill(0);
      for (const e of inHistory) if (e.outcome === 'failure') counts[bucket(e)]++;
      const { mean, std } = meanStd(counts);
      const n = ent.observed.get('failureCount')!;
      push('failureCount', n, mean, std, `${n} failed logins for ${ent.key} in ${w}; in the earlier ${spanDays} days this ${noun} averaged ${mean.toFixed(1)} per ${w} (std ${std.toFixed(1)})`);
    }
    if (ent.features.has('distinctAccounts')) {
      const sets = Array.from({ length: nBuckets }, () => new Set<string>());
      for (const e of inHistory) if (e.outcome === 'failure') sets[bucket(e)].add(e.user);
      const { mean, std } = meanStd(sets.map((s) => s.size));
      const n = ent.observed.get('distinctAccounts')!;
      push('distinctAccounts', n, mean, std, `${n} distinct accounts failed from ${ent.key} in ${w}; in the earlier ${spanDays} days this ${noun} averaged ${mean.toFixed(1)} per ${w} (std ${std.toFixed(1)})`);
    }
    if (ent.features.has('failureRate')) {
      const inWindow = sorted.filter((e) => e.tsMs >= start && e.tsMs <= incident.endMs && mine(e));
      const rate = inWindow.filter((e) => e.outcome === 'failure').length / inWindow.length;
      const per = new Map<number, [number, number]>();
      for (const e of inHistory) {
        const c = per.get(bucket(e)) ?? [0, 0];
        c[e.outcome === 'failure' ? 0 : 1]++;
        per.set(bucket(e), c);
      }
      const { mean, std } = meanStd([...per.values()].map(([f, s]) => f / (f + s)));
      push('failureRate', rate, mean, std, `${pct(rate)} of attempts by ${ent.key} failed during this incident; in earlier active ${w} windows the average was ${pct(mean)} (std ${pct(std)})`);
    }
    if (ent.features.has('loginHour')) {
      const hours = inHistory.filter((e) => e.outcome === 'success').map((e) => new Date(e.tsMs).getUTCHours());
      if (hours.length) {
        const mid = circularMedian(hours);
        const std = 1.4826 * median(hours.map((h) => circDist(h, mid)));
        const obs = ent.observed.get('loginHour')!;
        const near = hours.filter((h) => circDist(h, obs) <= 1).length;
        push('loginHour', obs, mid, std, `${ent.key} signed in at ${hh(obs)}; earlier successful logins centre on ${hh(mid)} (${circDist(obs, mid)} h away) and ${pct(near / hours.length)} of ${hours.length} earlier successes were within +/-1 h of this hour`, circDist(obs, mid));
      }
    }
  }

  if (!observations.length) {
    return {
      status: 'insufficient-history',
      score: null,
      historyEvents: best.events,
      historyDays: best.days,
      observations,
      note: `Insufficient history: ${skipped.join(', ')}; at least ${minHistoryEvents} earlier events over ${MIN_HISTORY_DAYS} distinct days are needed per entity. No anomaly score was computed and priority uses rules only.`,
    };
  }
  const score = unusualnessIndex(Math.max(...observations.map((o) => o.z)));
  const skippedNote = skipped.length ? ` Not assessed for insufficient history: ${skipped.join(', ')}.` : '';
  return {
    status: 'ok',
    score,
    historyEvents: best.events,
    historyDays: best.days,
    observations,
    note: `Score is an unusualness index relative to this entity's earlier activity, not a probability of compromise.${skippedNote}`,
  };
}
