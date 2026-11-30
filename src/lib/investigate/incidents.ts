import { hash53 } from './hash';
import { compareEvents } from './parse';
import { detectHits } from './rules';
import type { AuthEvent, Incident, InvestigationConfig, RuleHit, SuccessLink } from './types';

/** Hits join one incident when they share a user or a source and their spans overlap or are within windowMs. */
function groupHits(hits: RuleHit[], windowMs: number): RuleHit[][] {
  const parent = hits.map((_, i) => i);
  const find = (i: number): number => (parent[i] === i ? i : (parent[i] = find(parent[i])));
  const byEntity = new Map<string, number[]>();
  hits.forEach((h, i) => {
    for (const k of [...h.users.map((u) => `u:${u}`), ...h.sources.map((s) => `s:${s}`)]) (byEntity.get(k) ?? byEntity.set(k, []).get(k)!).push(i);
  });
  for (const idxs of byEntity.values()) {
    let holder = idxs[0];
    let maxEnd = hits[holder].lastMs;
    for (const i of idxs.slice(1)) {
      if (hits[i].firstMs - maxEnd <= windowMs) parent[find(i)] = find(holder);
      if (hits[i].lastMs > maxEnd || hits[i].firstMs - maxEnd > windowMs) {
        holder = i;
        maxEnd = hits[i].lastMs;
      }
    }
  }
  const groups = new Map<number, RuleHit[]>();
  hits.forEach((h, i) => (groups.get(find(i)) ?? groups.set(find(i), []).get(find(i))!).push(h));
  return [...groups.values()];
}

const uniq = (xs: string[]) => [...new Set(xs)].sort();

function title(hits: RuleHit[], users: string[], linked: boolean): string {
  const spray = hits.filter((h) => h.rule === 'source-spray');
  let t: string;
  if (spray.length) {
    const top = spray.reduce((a, b) => (b.observed > a.observed ? b : a));
    const sources = new Set(spray.map((h) => h.entity)).size;
    t = `Password spray from ${sources > 1 ? `${sources} sources, e.g. ${top.entity},` : top.entity} against ${top.observed} accounts`;
  } else {
    t = `Repeated failed logins for ${users.length <= 3 ? users.join(', ') : `${users.length} accounts`}`;
  }
  return linked ? `${t}, followed by a successful login` : t;
}

/** Runs detection and groups hits into incidents, ordered by start time. Pure; input order does not matter. */
export function detectIncidents(events: AuthEvent[], config: InvestigationConfig): Incident[] {
  const hits = detectHits(events, config);
  if (!hits.length) return [];
  const order = new Map([...events].sort(compareEvents).map((e, i) => [e.id, i]));
  const incidents = groupHits(hits, config.windowMs).map((group): Incident => {
    const users = uniq(group.flatMap((h) => h.users));
    const sources = uniq(group.flatMap((h) => h.sources));
    const links = new Map<string, SuccessLink>();
    for (const l of group.flatMap((h) => h.successLinks)) links.set(l.eventId, l);
    const successLinks = [...links.values()].sort((a, b) => order.get(a.eventId)! - order.get(b.eventId)!);
    const eventIds = [...new Set([...group.flatMap((h) => h.eventIds), ...links.keys()])].sort((a, b) => order.get(a)! - order.get(b)!);
    const startMs = Math.min(...group.map((h) => h.firstMs));
    const endMs = Math.max(...group.map((h) => h.lastMs), ...successLinks.map((l) => Date.parse(l.ts)));
    const primary = [...users.map((u) => `u:${u}`), ...sources.map((s) => `s:${s}`)].sort();
    return {
      id: `inc-${hash53(`${eventIds[0]}|${primary.join(',')}`)}`,
      title: title(group, users, successLinks.length > 0),
      entities: { users, sources },
      start: new Date(startMs).toISOString(),
      end: new Date(endMs).toISOString(),
      startMs,
      endMs,
      hits: group,
      successLinks,
      eventIds,
      ruleSignals: uniq(group.map((h) => h.rule)) as Incident['ruleSignals'],
    };
  });
  return incidents.sort((a, b) => a.startMs - b.startMs || (a.id < b.id ? -1 : 1));
}
