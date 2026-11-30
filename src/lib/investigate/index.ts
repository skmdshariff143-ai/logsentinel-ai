import { assessIncident } from './baseline';
import { detectIncidents } from './incidents';
import { contextFor, prioritize, rankIncidents } from './priority';
import { mergeConfig } from './rules';
import type { AuthEvent, InvestigationConfig, InvestigationResult, PriorityLabel, ScoredIncident } from './types';

export { ImportError, parseAuthJsonl, MAX_EVENTS, MAX_TEXT_CHARS } from './parse';
export { DEFAULT_CONFIG, mergeConfig, detectHits } from './rules';
export { detectIncidents } from './incidents';
export { assessIncident, unusualnessIndex } from './baseline';
export { contextFor, labelFor, prioritize, rankIncidents } from './priority';
export type * from './types';

/**
 * Detects incidents in `events` (any order), scores each against earlier history only, and returns them ranked
 * with the anomaly adjustment. Pure and deterministic: the same events and config give the same result.
 */
export function investigate(events: AuthEvent[], partial?: Partial<InvestigationConfig>): InvestigationResult {
  const config = mergeConfig(partial);
  const incidents = detectIncidents(events, config);
  const scored: ScoredIncident[] = incidents.map((inc) => {
    const anomaly = assessIncident(inc, events, config);
    return { ...inc, anomaly, priority: prioritize(inc, anomaly, config), context: contextFor(inc, events) };
  });
  const byLabel: Record<PriorityLabel, number> = { High: 0, Medium: 0, Low: 0 };
  for (const i of scored) byLabel[i.priority.label]++;
  return {
    incidents: rankIncidents(scored, { useAnomaly: true }),
    config,
    stats: { events: events.length, hits: incidents.reduce((n, i) => n + i.hits.length, 0), incidents: incidents.length, byLabel },
  };
}
