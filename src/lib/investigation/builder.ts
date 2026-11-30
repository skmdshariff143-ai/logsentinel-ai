import type { AnalysisResult, AttackCategory, DetectionEvent, LogFormat, Severity } from '@/lib/detection/types';
import type { StoredScan } from '@/lib/storage/history';
import { formatEventId } from './eventId';
import { computeLoginLinks, linkedLogins } from './loginLinks';
import { ruleThresholdFor } from './rulesCatalog';
import type {
  HistoricalBaseline,
  InvestigationBuildResult,
  InvestigationCase,
  InvestigationEvent,
  LoginLink,
  RuleEvidence,
} from './types';

const PRIORITY_RANK: Record<Severity, number> = {
  Critical: 4,
  High: 3,
  Medium: 2,
  Low: 1,
  Benign: 0,
};

export { formatEventId };

export function formatReadableTimestamp(iso: string | null): string {
  if (!iso) return 'Unknown time';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return 'Unknown time';
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${months[d.getUTCMonth()]} ${pad(d.getUTCDate())}, ${d.getUTCFullYear()} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`;
}

export function formatDuration(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds) || seconds < 0) return 'Unknown duration';
  if (seconds < 60) return `${Math.round(seconds)}s`;
  const mins = Math.floor(seconds / 60);
  const rem = Math.round(seconds % 60);
  if (mins < 60) return rem > 0 ? `${mins}m ${rem}s` : `${mins}m`;
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  return remMins > 0 ? `${hrs}h ${remMins}m` : `${hrs}h`;
}

/** Spelled-out duration for sentences ("4 minutes 52 seconds"); formatDuration stays the compact form for table cells. */
export function formatDurationLong(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds) || seconds < 0) return 'an unknown time';
  const total = Math.round(seconds);
  const unit = (n: number, w: string): string => `${n} ${w}${n === 1 ? '' : 's'}`;
  const parts: string[] = [];
  const hrs = Math.floor(total / 3600);
  const mins = Math.floor((total % 3600) / 60);
  const secs = total % 60;
  if (hrs > 0) parts.push(unit(hrs, 'hour'));
  if (mins > 0) parts.push(unit(mins, 'minute'));
  // Seconds only matter below an hour; an hour-scale figure is already approximate.
  if (hrs === 0 && (secs > 0 || parts.length === 0)) parts.push(unit(secs, 'second'));
  return parts.join(' ');
}

export function formatTimeWindowLabel(start: string | null, end: string | null, durationSeconds: number | null): string {
  if (!start) return 'Timestamp unavailable';
  const startLabel = formatReadableTimestamp(start);
  if (!end || start === end) return `${startLabel} (single event)`;
  const dEnd = new Date(end);
  const pad = (n: number) => String(n).padStart(2, '0');
  const sameDay = start.slice(0, 10) === end.slice(0, 10);
  const endLabel = sameDay
    ? `${pad(dEnd.getUTCHours())}:${pad(dEnd.getUTCMinutes())}:${pad(dEnd.getUTCSeconds())} UTC`
    : formatReadableTimestamp(end);
  return `${startLabel} - ${endLabel} (${formatDuration(durationSeconds)})`;
}

function fnv1aHex(input: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, '0');
}

function makeCaseKey(kind: 'incident' | 'benign', format: LogFormat, sourceIp: string, events: InvestigationEvent[]): string {
  const safeIp = sourceIp.replace(/[^a-zA-Z0-9._:-]+/g, '_').slice(0, 48) || 'unknown';
  const fingerprint = events.map((e) => `${e.lineNo}|${e.raw}`).join('\n');
  return `case-${kind}-${format}-${safeIp}-${fnv1aHex(fingerprint)}`;
}

function toInvestigationEvent(e: DetectionEvent): InvestigationEvent {
  return {
    eventId: formatEventId(e.log.lineNo),
    lineNo: e.log.lineNo,
    timestamp: e.log.timestamp,
    ip: e.log.ip,
    username: e.log.username ?? null,
    sshEvent: e.log.sshEvent ?? null,
    method: e.log.method ?? null,
    path: e.log.path ?? null,
    status: e.log.status ?? null,
    category: e.category,
    severity: e.severity,
    riskScore: e.riskScore,
    isThreat: e.isThreat,
    ruleIds: e.rule.matches.map((m) => m.ruleId),
    anomalyScore: e.anomaly.score,
    anomalyTriggers: e.anomaly.triggers,
    raw: e.log.raw,
    sourceEvent: e,
  };
}

function isLoginAttempt(e: InvestigationEvent): boolean {
  if (e.sourceEvent.log.format === 'ssh') {
    return e.sshEvent === 'failed_password' || e.sshEvent === 'invalid_user' || e.sshEvent === 'accepted';
  }
  return true;
}

function isFailure(e: InvestigationEvent): boolean {
  if (e.sourceEvent.log.format === 'ssh') {
    return e.sshEvent === 'failed_password' || e.sshEvent === 'invalid_user';
  }
  return (e.status ?? 0) >= 400;
}

function isSuccess(e: InvestigationEvent): boolean {
  if (e.sourceEvent.log.format === 'ssh') {
    return e.sshEvent === 'accepted';
  }
  const s = e.status ?? 0;
  return s >= 200 && s < 400;
}

function describeLegacyAssociation(rules: RuleEvidence[], links: LoginLink[], linkedCount: number): string | null {
  const ssh003 = rules.find((r) => r.ruleId === 'SSH-003');
  if (!ssh003 || linkedCount > 0) return null;
  const flagged = links.filter((l) => ssh003.eventIds.includes(l.successEventId));
  const subject = flagged.find((l) => l.status === 'uncertain') ?? flagged[0];
  return `Earlier version linked these by source IP only; re-checked: ${subject?.status === 'uncertain' ? 'uncertain' : 'not linked'}. ${subject?.observed ?? 'No same-account failures were found.'}`;
}

function computeHistoricalBaseline(sourceIp: string, priorScans: StoredScan[]): HistoricalBaseline {
  if (!priorScans.length || !sourceIp || sourceIp === 'unknown') {
    return {
      available: false,
      priorScanCount: priorScans.length,
      sourceSeenInPriorScans: 0,
      avgPriorThreatEvents: null,
      maxPriorRiskScore: null,
      note: 'No historical baseline available (0 prior scans recorded for comparison).',
    };
  }
  let seenScans = 0;
  let totalPriorThreatEvents = 0;
  let maxRisk = 0;
  for (const scan of priorScans) {
    const ipEntry = scan.summary.topIps.find((x) => x.ip === sourceIp);
    const flaggedCount = scan.flagged.filter((f) => f.log.ip === sourceIp).length;
    const count = ipEntry ? Math.max(ipEntry.count, flaggedCount) : flaggedCount;
    if (count > 0) {
      seenScans++;
      totalPriorThreatEvents += count;
      const risk = ipEntry?.maxRisk ?? Math.max(0, ...scan.flagged.filter((f) => f.log.ip === sourceIp).map((f) => f.riskScore));
      if (risk > maxRisk) maxRisk = risk;
    }
  }
  if (seenScans === 0) {
    return {
      available: true,
      priorScanCount: priorScans.length,
      sourceSeenInPriorScans: 0,
      avgPriorThreatEvents: 0,
      maxPriorRiskScore: 0,
      note: `Source ${sourceIp} did not appear in ${priorScans.length} prior scan${priorScans.length === 1 ? '' : 's'} (first-seen source).`,
    };
  }
  const avg = Math.round((totalPriorThreatEvents / seenScans) * 10) / 10;
  return {
    available: true,
    priorScanCount: priorScans.length,
    sourceSeenInPriorScans: seenScans,
    avgPriorThreatEvents: avg,
    maxPriorRiskScore: maxRisk,
    note: `Seen in ${seenScans} of ${priorScans.length} prior scan${priorScans.length === 1 ? '' : 's'} (avg ${avg} flagged events/scan, max prior risk ${maxRisk}).`,
  };
}

function summarizeCaseTitleAndReason(
  kind: 'incident' | 'benign',
  format: LogFormat,
  category: AttackCategory,
  sourceIp: string,
  accounts: string[],
  failures: number,
  successes: number,
  links: LoginLink[],
  rules: RuleEvidence[],
  totalEvents: number,
): { title: string; reason: string } {
  const linked = linkedLogins(links);
  const unlinked = links.find((l) => l.status !== 'linked');
  const unlinkedNote = unlinked ? ` ${unlinked.observed}` : '';
  const ruleList = rules.map((r) => r.ruleId).join(', ');
  const acctSummary =
    accounts.length === 0
      ? 'no named account'
      : accounts.length === 1
        ? `1 account (${accounts[0]})`
        : `${accounts.length} distinct accounts (${accounts.slice(0, 3).join(', ')}${accounts.length > 3 ? ', ...' : ''})`;

  if (kind === 'benign') {
    if (format === 'ssh') {
      return {
        title: `Benign SSH Activity (${sourceIp})`,
        reason: `${failures} failed login${failures === 1 ? '' : 's'} amid ${successes} successful login${successes === 1 ? '' : 's'} across ${acctSummary}; stayed below all rule thresholds.`,
      };
    }
    return {
      title: `Benign Web Activity (${sourceIp})`,
      reason: `${totalEvents} HTTP request${totalEvents === 1 ? '' : 's'} (${failures} 4xx/5xx, ${successes} 2xx/3xx) from ${sourceIp}; no attack signature or anomaly threshold crossed.`,
    };
  }

  if (linked.length > 0) {
    return {
      title: `${category}: Successful Login After Repeated Failures`,
      reason: `${failures} failed SSH logins for ${acctSummary} from ${sourceIp} (${ruleList}). ${linked[0].observed}${linked.length > 1 ? ` (+${linked.length - 1} more linked login${linked.length === 2 ? '' : 's'})` : ''}`,
    };
  }
  if (format === 'ssh' && category === 'Credential Stuffing') {
    return {
      title: `Failed SSH Logins Across ${accounts.length} Accounts`,
      reason: `${failures} failed SSH logins across ${acctSummary} from ${sourceIp} with ${successes} successful logins (${ruleList}).${unlinkedNote}`,
    };
  }
  if (format === 'ssh') {
    return {
      title: `Repeated Failed SSH Logins for ${accounts[0] ?? sourceIp}`,
      reason: `${failures} failed SSH logins for ${acctSummary} from ${sourceIp} with ${successes} successful logins (${ruleList}).${unlinkedNote}`,
    };
  }
  const topRule = rules[0];
  return {
    title: `${category} from ${sourceIp}`,
    reason: topRule
      ? `${topRule.observedCount} event${topRule.observedCount === 1 ? '' : 's'} matched ${ruleList} (${topRule.description}) from ${sourceIp}.`
      : `Statistical anomaly flagged across ${totalEvents} event${totalEvents === 1 ? '' : 's'} from ${sourceIp}.`,
  };
}

export function isSyntheticSourceName(source: string): boolean {
  const s = source.toLowerCase();
  return (
    s.includes('sample') ||
    s.includes('synthetic') ||
    s.includes('demo') ||
    s.includes('simulation') ||
    s.includes('clean apache') ||
    s.includes('ssh brute-force') ||
    s.includes('web attack')
  );
}

export function buildInvestigations(
  result: AnalysisResult,
  meta: { datasetSource: string; isSynthetic?: boolean },
  priorScans: StoredScan[] = [],
): InvestigationBuildResult {
  const isSynthetic = meta.isSynthetic ?? isSyntheticSourceName(meta.datasetSource);
  const groups = new Map<string, { format: LogFormat; sourceIp: string; events: InvestigationEvent[] }>();

  for (const rawEvent of result.events) {
    const ev = toInvestigationEvent(rawEvent);
    const sourceIp = ev.ip ?? 'unknown';
    const key = `${rawEvent.log.format}::${sourceIp}`;
    let group = groups.get(key);
    if (!group) {
      group = { format: rawEvent.log.format, sourceIp, events: [] };
      groups.set(key, group);
    }
    group.events.push(ev);
  }

  const incidents: InvestigationCase[] = [];
  const benignWindows: InvestigationCase[] = [];

  for (const group of groups.values()) {
    group.events.sort((a, b) => {
      const ta = a.timestamp ? Date.parse(a.timestamp) : NaN;
      const tb = b.timestamp ? Date.parse(b.timestamp) : NaN;
      if (!Number.isNaN(ta) && !Number.isNaN(tb) && ta !== tb) return ta - tb;
      return a.lineNo - b.lineNo;
    });

    const threatEvents = group.events.filter((e) => e.isThreat);
    const kind: 'incident' | 'benign' = threatEvents.length > 0 ? 'incident' : 'benign';

    // Collect rule evidence across events in the group
    const ruleMap = new Map<string, RuleEvidence>();
    for (const ev of group.events) {
      for (const m of ev.sourceEvent.rule.matches) {
        let entry = ruleMap.get(m.ruleId);
        if (!entry) {
          entry = {
            ruleId: m.ruleId,
            category: m.category,
            description: m.description,
            threshold: ruleThresholdFor(m.ruleId),
            observedCount: 0,
            maxConfidence: 0,
            eventIds: [],
          };
          ruleMap.set(m.ruleId, entry);
        }
        entry.observedCount++;
        entry.maxConfidence = Math.max(entry.maxConfidence, Math.round(m.confidence));
        if (!entry.eventIds.includes(ev.eventId)) entry.eventIds.push(ev.eventId);
      }
    }
    const rules = [...ruleMap.values()].sort((a, b) => b.maxConfidence - a.maxConfidence || b.observedCount - a.observedCount);

    // Compute counts & failure -> success ordering
    const accountsSet = new Set<string>();
    const sourcesSet = new Set<string>();
    const failureEventIds: string[] = [];
    let loginAttempts = 0;
    let failures = 0;
    let successes = 0;

    for (const ev of group.events) {
      if (ev.ip) sourcesSet.add(ev.ip);
      if (ev.username) accountsSet.add(ev.username);
      if (isLoginAttempt(ev)) loginAttempts++;
      if (isFailure(ev)) {
        failures++;
        failureEventIds.push(ev.eventId);
      } else if (isSuccess(ev)) {
        successes++;
      }
    }

    const loginLinks = group.format === 'ssh' ? computeLoginLinks(group.events) : [];
    const linked = linkedLogins(loginLinks);
    const successAfterFailureEventIds = linked.map((l) => l.successEventId);
    const legacyAssociation = describeLegacyAssociation(rules, loginLinks, linked.length);

    const affectedAccounts = [...accountsSet];
    const primaryAccount = affectedAccounts[0] ?? null;

    // Anomaly aggregation
    let maxAnomaly = 0;
    let sumAnomaly = 0;
    const anomalyTriggersSet = new Set<string>();
    const anomalyEventIds: string[] = [];
    for (const ev of group.events) {
      sumAnomaly += ev.anomalyScore;
      if (ev.anomalyScore > maxAnomaly) maxAnomaly = ev.anomalyScore;
      if (ev.anomalyScore > 0 || ev.anomalyTriggers.length > 0) {
        anomalyEventIds.push(ev.eventId);
        for (const t of ev.anomalyTriggers) anomalyTriggersSet.add(t);
      }
    }
    const avgAnomaly = group.events.length ? Math.round((sumAnomaly / group.events.length) * 10) / 10 : 0;

    // Time window
    const timestamps = group.events
      .map((e) => (e.timestamp ? { iso: e.timestamp, ms: Date.parse(e.timestamp) } : null))
      .filter((x): x is { iso: string; ms: number } => x !== null && !Number.isNaN(x.ms));
    const start = timestamps.length ? timestamps[0].iso : null;
    const end = timestamps.length ? timestamps[timestamps.length - 1].iso : null;
    const durationSeconds = timestamps.length >= 2 ? Math.max(0, Math.round((timestamps[timestamps.length - 1].ms - timestamps[0].ms) / 1000)) : timestamps.length === 1 ? 0 : null;

    // Priority & category from detection engine (never fabricated)
    // SSH-003 is a source-level signal: an accepted login that the account+window check did not link
    // must not set the case's priority (e.g. a different user behind the same shared IP).
    const unlinkedSsh003 = (ev: InvestigationEvent) =>
      ev.ruleIds.includes('SSH-003') && !successAfterFailureEventIds.includes(ev.eventId);
    const rankable = group.events.some((ev) => ev.isThreat && !unlinkedSsh003(ev))
      ? group.events.filter((ev) => !unlinkedSsh003(ev))
      : group.events;
    let topEvent = rankable[0];
    for (const ev of rankable) {
      if (ev.riskScore > topEvent.riskScore || (ev.riskScore === topEvent.riskScore && PRIORITY_RANK[ev.severity] > PRIORITY_RANK[topEvent.severity])) {
        topEvent = ev;
      }
    }
    const priority: Severity = kind === 'incident' ? topEvent.severity : 'Benign';
    const riskScore = kind === 'incident' ? topEvent.riskScore : Math.max(0, ...group.events.map((e) => e.riskScore));
    const category: AttackCategory = kind === 'incident' ? topEvent.category : 'Benign';

    const { title, reason } = summarizeCaseTitleAndReason(
      kind,
      group.format,
      category,
      group.sourceIp,
      affectedAccounts,
      failures,
      successes,
      loginLinks,
      rules,
      group.events.length,
    );

    const caseObj: InvestigationCase = {
      caseKey: makeCaseKey(kind, group.format, group.sourceIp, group.events),
      id: '', // assigned after ranking
      kind,
      title,
      reason,
      priority,
      riskScore,
      category,
      format: group.format,
      sourceIp: group.sourceIp,
      affectedAccounts,
      primaryAccount,
      timeWindow: {
        start,
        end,
        durationSeconds,
        label: formatTimeWindowLabel(start, end, durationSeconds),
      },
      counts: {
        totalEvents: group.events.length,
        loginAttempts,
        failures,
        successes,
        successAfterFailure: linked.length,
        distinctAccounts: affectedAccounts.length,
        distinctSources: sourcesSet.size || (group.sourceIp !== 'unknown' ? 1 : 0),
        threatEvents: threatEvents.length,
      },
      rules,
      anomaly: {
        maxScore: Math.round(maxAnomaly),
        avgScore: avgAnomaly,
        triggers: [...anomalyTriggersSet],
        eventIds: anomalyEventIds,
      },
      baseline: computeHistoricalBaseline(group.sourceIp, priorScans),
      events: group.events,
      eventIds: group.events.map((e) => e.eventId),
      failureEventIds,
      successAfterFailureEventIds,
      loginLinks,
      legacyAssociation,
      datasetSource: meta.datasetSource,
      isSynthetic,
    };

    if (kind === 'incident') {
      incidents.push(caseObj);
    } else {
      benignWindows.push(caseObj);
    }
  }

  // Rank incidents: highest riskScore, then severity, then a linked login after failures (same account and source, inside the window), then threat count, then earliest timestamp
  incidents.sort((a, b) => {
    if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
    if (PRIORITY_RANK[b.priority] !== PRIORITY_RANK[a.priority]) return PRIORITY_RANK[b.priority] - PRIORITY_RANK[a.priority];
    if ((b.counts.successAfterFailure > 0 ? 1 : 0) !== (a.counts.successAfterFailure > 0 ? 1 : 0)) {
      return (b.counts.successAfterFailure > 0 ? 1 : 0) - (a.counts.successAfterFailure > 0 ? 1 : 0);
    }
    if (b.counts.threatEvents !== a.counts.threatEvents) return b.counts.threatEvents - a.counts.threatEvents;
    return (a.timeWindow.start ?? '').localeCompare(b.timeWindow.start ?? '');
  });

  // Sort benign windows so the most informative plausible comparison (with failures + successes + multi-user activity) appears first
  benignWindows.sort((a, b) => {
    const scoreA = a.counts.failures * 5 + a.counts.loginAttempts + a.counts.distinctAccounts * 3;
    const scoreB = b.counts.failures * 5 + b.counts.loginAttempts + b.counts.distinctAccounts * 3;
    if (scoreB !== scoreA) return scoreB - scoreA;
    return b.counts.totalEvents - a.counts.totalEvents;
  });

  incidents.forEach((c, idx) => {
    c.id = `INC-${String(idx + 1).padStart(2, '0')}`;
  });
  benignWindows.forEach((c, idx) => {
    c.id = `BEN-${String(idx + 1).padStart(2, '0')}`;
  });

  return {
    incidents,
    benignWindows,
    allCases: [...incidents, ...benignWindows],
  };
}
