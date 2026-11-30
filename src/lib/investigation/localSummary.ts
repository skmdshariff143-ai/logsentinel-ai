import type {
  BriefCitationCheck,
  BriefObservation,
  InvestigationBrief,
  InvestigationCase,
} from './types';
import { EVENT_ID_SCAN, EVENT_ID_TOKEN } from './eventId';
import { sortLoginLinks, uncertainLinkGaps } from './loginLinks';

export const PACKET_EVENT_CAP = 40;
const PACKET_LINK_CAP = 3;
const PACKET_FAILURES_PER_LINK = 6;

function stripDelimiters(s: string): string {
  let prev: string;
  do {
    prev = s;
    s = s.replace(/<{2,}|>{2,}/g, '');
  } while (s !== prev);
  return s;
}

export function redactSensitiveText(input: string, maxLen = 240): string {
  let s = String(input ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ');
  // Redact common secret query parameters and credentials
  s = s.replace(
    /\b(password|passwd|pwd|secret|token|api[_-]?key|access_token|auth|session|cookie)\s*([=:])\s*([^\s&;,]+)/gi,
    '$1$2[REDACTED]',
  );
  // Redact Bearer / Basic auth tokens
  s = s.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/-]+=*/gi, '$1 [REDACTED]');
  // Redact email addresses
  s = s.replace(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, '[REDACTED_EMAIL]');
  s = stripDelimiters(s);
  return s.trim().slice(0, maxLen);
}

export interface RedactedEventSummary {
  eventId: string;
  timestamp: string | null;
  action: string;
  account: string | null;
  target: string | null;
  ruleIds: string[];
  riskScore: number;
}

export interface RedactedLoginLink {
  status: InvestigationCase['loginLinks'][number]['status'];
  account: string | null;
  sourceIp: string;
  failureEventIds: string[];
  successEventId: string;
  elapsedSeconds: number | null;
  windowSeconds: number;
  observed: string;
}

export interface RedactedEvidencePacket {
  caseId: string;
  title: string;
  priority: InvestigationCase['priority'];
  riskScore: number;
  category: InvestigationCase['category'];
  format: InvestigationCase['format'];
  sourceIp: string;
  timeWindowLabel: string;
  durationSeconds: number | null;
  counts: InvestigationCase['counts'];
  affectedAccounts: string[];
  rules: {
    ruleId: string;
    description: string;
    threshold: string;
    observedCount: number;
    maxConfidence: number;
    eventIds: string[];
  }[];
  anomaly: {
    maxScore: number;
    avgScore: number;
    triggers: string[];
    eventIds: string[];
  };
  baseline: {
    available: boolean;
    note: string;
  };
  validEventIds: string[];
  failureEventIds: string[];
  successAfterFailureEventIds: string[];
  loginLinks: RedactedLoginLink[];
  events: RedactedEventSummary[];
  datasetSource: string;
  isSynthetic: boolean;
}

/**
 * Picks at most PACKET_EVENT_CAP events, chronologically. Login-link events come first so a linked sequence is never cut
 * off by the cap; then a few events per rule; then the earliest remaining events.
 */
function selectPacketEvents(c: InvestigationCase): InvestigationCase['events'] {
  const known = new Set(c.eventIds);
  const chosen = new Set<string>();
  const add = (id: string) => {
    if (chosen.size < PACKET_EVENT_CAP && known.has(id)) chosen.add(id);
  };
  for (const l of sortLoginLinks(c.loginLinks).slice(0, PACKET_LINK_CAP)) {
    add(l.successEventId);
    l.failureEventIds.slice(0, PACKET_FAILURES_PER_LINK).forEach(add);
  }
  for (const r of c.rules.slice(0, 12)) r.eventIds.slice(0, 4).forEach(add);
  c.eventIds.forEach(add);
  return c.events.filter((e) => chosen.has(e.eventId));
}

export function buildRedactedEvidence(c: InvestigationCase): RedactedEvidencePacket {
  const packetEvents = selectPacketEvents(c);
  const inPacket = new Set(packetEvents.map((e) => e.eventId));
  const keep = (ids: string[], max: number) => ids.filter((id) => inPacket.has(id)).slice(0, max);
  const events: RedactedEventSummary[] = packetEvents.map((e) => {
    const action =
      c.format === 'ssh'
        ? e.sshEvent ?? 'other'
        : `${e.method ?? 'HTTP'} ${e.status ?? ''}`.trim();
    return {
      eventId: e.eventId,
      timestamp: e.timestamp,
      action: redactSensitiveText(action, 48),
      account: e.username ? redactSensitiveText(e.username, 48) : null,
      target: e.path ? redactSensitiveText(e.path, 120) : null,
      ruleIds: e.ruleIds.slice(0, 6),
      riskScore: e.riskScore,
    };
  });

  return {
    caseId: c.id,
    title: redactSensitiveText(c.title, 120),
    priority: c.priority,
    riskScore: c.riskScore,
    category: c.category,
    format: c.format,
    sourceIp: redactSensitiveText(c.sourceIp, 64),
    timeWindowLabel: c.timeWindow.label,
    durationSeconds: c.timeWindow.durationSeconds,
    counts: { ...c.counts },
    affectedAccounts: c.affectedAccounts.slice(0, 15).map((a) => redactSensitiveText(a, 48)),
    rules: c.rules.slice(0, 12).map((r) => ({
      ruleId: r.ruleId,
      description: redactSensitiveText(r.description, 160),
      threshold: r.threshold,
      observedCount: r.observedCount,
      maxConfidence: r.maxConfidence,
      eventIds: keep(r.eventIds, 20),
    })),
    anomaly: {
      maxScore: c.anomaly.maxScore,
      avgScore: c.anomaly.avgScore,
      triggers: c.anomaly.triggers.slice(0, 6).map((t) => redactSensitiveText(t, 120)),
      eventIds: keep(c.anomaly.eventIds, 20),
    },
    baseline: {
      available: c.baseline.available,
      note: redactSensitiveText(c.baseline.note, 200),
    },
    validEventIds: packetEvents.map((e) => e.eventId),
    failureEventIds: keep(c.failureEventIds, 50),
    successAfterFailureEventIds: keep(c.successAfterFailureEventIds, 20),
    loginLinks: sortLoginLinks(c.loginLinks)
      .slice(0, PACKET_LINK_CAP)
      .map((l) => ({
        status: l.status,
        account: l.account ? redactSensitiveText(l.account, 48) : null,
        sourceIp: redactSensitiveText(l.sourceIp, 64),
        failureEventIds: keep(l.failureEventIds, PACKET_FAILURES_PER_LINK),
        successEventId: l.successEventId,
        elapsedSeconds: l.elapsedSeconds,
        windowSeconds: l.windowSeconds,
        observed: redactSensitiveText(l.observed, 500),
      })),
    events,
    datasetSource: redactSensitiveText(c.datasetSource, 120),
    isSynthetic: c.isSynthetic,
  };
}

export function allowedMetricKeys(evidence: RedactedEvidencePacket): Set<string> {
  return new Set([
    `metric:login_attempts=${evidence.counts.loginAttempts}`,
    `metric:total_events=${evidence.counts.totalEvents}`,
    `metric:failures=${evidence.counts.failures}`,
    `metric:successes=${evidence.counts.successes}`,
    `metric:success_after_failure=${evidence.counts.successAfterFailure}`,
    `metric:distinct_accounts=${evidence.counts.distinctAccounts}`,
    `metric:distinct_sources=${evidence.counts.distinctSources}`,
    `metric:threat_events=${evidence.counts.threatEvents}`,
    `metric:anomaly_score=${evidence.anomaly.maxScore}`,
    `metric:risk_score=${evidence.riskScore}`,
  ]);
}

function isMetricCitation(token: string, allowedMetrics: Set<string>): boolean {
  if (allowedMetrics.has(token)) return true;
  return /^metric:[a-z0-9_]+=[0-9.]+$/i.test(token) && allowedMetrics.has(token.toLowerCase());
}

export function validateBriefCitations(
  raw: {
    observedFacts: BriefObservation[];
    possibleInterpretation: BriefObservation[];
    missingEvidence: string[];
    nextManualCheck: string[];
  },
  evidence: RedactedEvidencePacket,
): {
  observedFacts: BriefObservation[];
  possibleInterpretation: BriefObservation[];
  missingEvidence: string[];
  nextManualCheck: string[];
  citationCheck: BriefCitationCheck;
} {
  const validIds = new Set(evidence.validEventIds);
  const validMetrics = allowedMetricKeys(evidence);
  const verifiedEventIds = new Set<string>();
  const verifiedMetrics = new Set<string>();
  const rejectedEventIds = new Set<string>();
  let strippedStatements = 0;

  const sanitizeList = (items: BriefObservation[], requireCitation: boolean): BriefObservation[] => {
    const out: BriefObservation[] = [];
    for (const item of items.slice(0, 8)) {
      const statement = String(item?.statement ?? '').trim().slice(0, 400);
      if (!statement) continue;

      const inlineIds = statement.match(EVENT_ID_SCAN) ?? [];
      let hasInvalidInline = false;
      for (const id of inlineIds) {
        if (validIds.has(id)) {
          verifiedEventIds.add(id);
        } else {
          rejectedEventIds.add(id);
          hasInvalidInline = true;
        }
      }
      if (hasInvalidInline) {
        strippedStatements++;
        continue;
      }

      const cleanCitations: string[] = [];
      const rawCites = Array.isArray(item.citations) ? item.citations : [];
      for (const rawCite of rawCites) {
        const token = String(rawCite ?? '').trim();
        if (!token) continue;
        if (EVENT_ID_TOKEN.test(token)) {
          if (validIds.has(token)) {
            verifiedEventIds.add(token);
            if (!cleanCitations.includes(token)) cleanCitations.push(token);
          } else {
            rejectedEventIds.add(token);
          }
        } else if (isMetricCitation(token, validMetrics)) {
          verifiedMetrics.add(token);
          if (!cleanCitations.includes(token)) cleanCitations.push(token);
        }
      }

      for (const id of inlineIds) {
        if (validIds.has(id) && !cleanCitations.includes(id)) {
          cleanCitations.push(id);
        }
      }

      if (requireCitation && cleanCitations.length === 0) {
        strippedStatements++;
        continue;
      }
      out.push({ statement, citations: cleanCitations });
    }
    return out;
  };

  const sanitizeStrings = (list: string[]): string[] =>
    (Array.isArray(list) ? list : [])
      .map((x) => String(x ?? '').trim().slice(0, 320))
      .filter((s) => {
        if (!s) return false;
        const inlineIds = s.match(EVENT_ID_SCAN) ?? [];
        for (const id of inlineIds) {
          if (!validIds.has(id)) {
            rejectedEventIds.add(id);
            return false;
          }
          verifiedEventIds.add(id);
        }
        return true;
      })
      .slice(0, 6);

  const observedFacts = sanitizeList(raw.observedFacts ?? [], true);
  const possibleInterpretation = sanitizeList(raw.possibleInterpretation ?? [], false);
  const missingEvidence = sanitizeStrings(raw.missingEvidence ?? []);
  const nextManualCheck = sanitizeStrings(raw.nextManualCheck ?? []);

  return {
    observedFacts,
    possibleInterpretation,
    missingEvidence,
    nextManualCheck,
    citationCheck: {
      valid: rejectedEventIds.size === 0 && observedFacts.length > 0,
      verifiedEventIds: [...verifiedEventIds],
      verifiedMetrics: [...verifiedMetrics],
      rejectedEventIds: [...rejectedEventIds],
      strippedStatements,
    },
  };
}

/**
 * Deterministic local summary generator that produces a structured, citation-checked
 * investigation brief directly from redacted incident evidence without requiring an API key
 * or network connectivity.
 */
export function buildLocalEvidenceSummary(
  evidence: RedactedEvidencePacket,
  fallbackReason?: string,
): InvestigationBrief {
  const firstId = evidence.validEventIds[0];
  const lastId = evidence.validEventIds[evidence.validEventIds.length - 1];
  const windowCites = [
    ...(firstId ? [firstId] : []),
    ...(lastId && lastId !== firstId ? [lastId] : []),
    `metric:login_attempts=${evidence.counts.loginAttempts}`,
  ];

  const accountSummary =
    evidence.counts.distinctAccounts > 0
      ? `across ${evidence.counts.distinctAccounts} account${evidence.counts.distinctAccounts === 1 ? '' : 's'}${
          evidence.affectedAccounts.length > 0
            ? ` (${evidence.affectedAccounts.slice(0, 3).join(', ')}${evidence.affectedAccounts.length > 3 ? ', ...' : ''})`
            : ''
        }`
      : 'with no authenticated username recorded';

  const observedFacts: BriefObservation[] = [
    {
      statement: `Recorded ${evidence.counts.loginAttempts} ${
        evidence.format === 'ssh' ? 'SSH authentication attempts' : 'HTTP requests'
      } (${evidence.counts.failures} failed, ${evidence.counts.successes} succeeded) from source ${evidence.sourceIp} ${accountSummary} during ${evidence.timeWindowLabel}.`,
      citations: windowCites,
    },
  ];

  if (evidence.rules.length > 0) {
    for (const rule of evidence.rules.slice(0, 3)) {
      observedFacts.push({
        statement: `Rule ${rule.ruleId} matched ${rule.observedCount} event${rule.observedCount === 1 ? '' : 's'} (threshold: ${rule.threshold}).`,
        citations: [...rule.eventIds.slice(0, 4), `metric:threat_events=${evidence.counts.threatEvents}`],
      });
    }
  } else {
    observedFacts.push({
      statement: `No deterministic attack rule crossed its threshold across ${evidence.counts.totalEvents} observed events.`,
      citations: [`metric:total_events=${evidence.counts.totalEvents}`, `metric:threat_events=${evidence.counts.threatEvents}`],
    });
  }

  for (const link of evidence.loginLinks) {
    observedFacts.push({
      statement: link.observed,
      citations: [
        link.successEventId,
        ...link.failureEventIds.slice(0, 2),
        ...(link.status === 'linked' ? [`metric:success_after_failure=${evidence.counts.successAfterFailure}`] : []),
      ],
    });
  }

  observedFacts.push({
    statement:
      evidence.anomaly.maxScore > 0
        ? `Anomaly engine reported max score ${evidence.anomaly.maxScore}/100 (${evidence.anomaly.triggers.join('; ') || 'no triggers'}).`
        : `Anomaly engine reported score 0/100 with no statistical anomaly triggers on this sequence.`,
    citations: [...evidence.anomaly.eventIds.slice(0, 3), `metric:anomaly_score=${evidence.anomaly.maxScore}`],
  });

  const possibleInterpretation: BriefObservation[] = [];
  const linkedLogin = evidence.loginLinks.find((l) => l.status === 'linked');
  if (linkedLogin) {
    possibleInterpretation.push({
      statement: `A successful login for ${linkedLogin.account ?? 'the same account'} from the same source followed repeated failures inside the ${linkedLogin.windowSeconds}s window; this is consistent with a guessed or reused password, but the logs do not show whether the session was authorized.`,
      citations: [...linkedLogin.failureEventIds.slice(0, 2), linkedLogin.successEventId],
    });
  } else if (evidence.rules.some((r) => r.ruleId === 'SSH-003')) {
    const unlinked = evidence.loginLinks[0];
    possibleInterpretation.push({
      statement: `Rule SSH-003 fired for this source, but the same-account and time-window check did not link the accepted login to its failures (${unlinked?.status ?? 'not-linked'}); the records do not show that they are related.`,
      citations: unlinked ? [unlinked.successEventId] : [`metric:risk_score=${evidence.riskScore}`],
    });
  } else if (evidence.rules.some((r) => r.ruleId === 'SSH-002')) {
    possibleInterpretation.push({
      statement: `Failures spread across ${evidence.counts.distinctAccounts} distinct usernames from one IP with ${evidence.counts.successes} successes is consistent with automated credential stuffing or account enumeration.`,
      citations: [`metric:distinct_accounts=${evidence.counts.distinctAccounts}`, `metric:failures=${evidence.counts.failures}`],
    });
  } else if (evidence.rules.some((r) => r.ruleId === 'SSH-001')) {
    possibleInterpretation.push({
      statement: `Concentrated failed SSH logins for ${evidence.affectedAccounts[0] ?? 'one account'} with zero accepted logins may indicate repeated password guessing that did not succeed, or a misconfigured automation script; the logs do not show intent.`,
      citations: [
        ...evidence.failureEventIds.slice(0, 2),
        `metric:failures=${evidence.counts.failures}`,
        `metric:successes=${evidence.counts.successes}`,
      ],
    });
  } else if (evidence.rules.length > 0) {
    possibleInterpretation.push({
      statement: `Deterministic rules flagged ${evidence.category} (${evidence.priority} priority, risk ${evidence.riskScore}/100). Check whether this source IP belongs to an authorized security test or to unrecognized activity.`,
      citations: [evidence.rules[0].eventIds[0] ?? firstId, `metric:risk_score=${evidence.riskScore}`].filter(Boolean) as string[],
    });
  } else {
    possibleInterpretation.push({
      statement: `Activity stayed below all rule and anomaly thresholds; occasional failures interspersed with normal successes are consistent with routine user typos or shared NAT traffic.`,
      citations: [`metric:failures=${evidence.counts.failures}`, `metric:successes=${evidence.counts.successes}`],
    });
  }

  const missingEvidence: string[] = uncertainLinkGaps(evidence.loginLinks);
  if (!evidence.baseline.available) {
    missingEvidence.push('Historical baseline is unavailable (no prior scans stored for this source IP).');
  }
  if (evidence.format === 'ssh') {
    missingEvidence.push('Post-login shell history, sudo commands, and endpoint process telemetry are not present in sshd auth logs.');
    missingEvidence.push('GeoIP/ASN ownership and internal asset inventory for the source IP are not included in this log file.');
  } else {
    missingEvidence.push('Application-layer response bodies and database query logs are not present in access logs.');
    missingEvidence.push('WAF/proxy block logs and authenticated session context are unavailable.');
  }

  const nextManualCheck: string[] = [];
  const linkedCheck = evidence.loginLinks.find((l) => l.status === 'linked');
  if (linkedCheck) {
    nextManualCheck.push(
      `Verify with the owner of account "${linkedCheck.account ?? 'target'}" whether login ${linkedCheck.successEventId} from ${evidence.sourceIp} was legitimate.`,
    );
    nextManualCheck.push('Inspect post-login commands, authorized_keys changes, and active SSH sessions on the host before closing.');
  } else if (evidence.rules.length > 0 && evidence.format === 'ssh') {
    nextManualCheck.push(`Check firewall and identity logs for any other connections from ${evidence.sourceIp} outside this time window.`);
    nextManualCheck.push('Confirm targeted accounts exist and enforce SSH key-only or MFA authentication.');
  } else if (evidence.rules.length > 0) {
    nextManualCheck.push(`Inspect web server error logs and application traces for requests from ${evidence.sourceIp} around ${evidence.timeWindowLabel}.`);
    nextManualCheck.push('Verify whether any flagged request returned HTTP 200 or modified backend data.');
  } else {
    nextManualCheck.push(`Confirm ${evidence.sourceIp} matches a known corporate NAT gateway or internal workstation range.`);
    nextManualCheck.push('Record disposition as Expected activity if the users and time window match normal operations.');
  }

  const validated = validateBriefCitations(
    { observedFacts, possibleInterpretation, missingEvidence, nextManualCheck },
    evidence,
  );

  return {
    mode: 'local',
    label: 'Local evidence summary',
    linkBasis: 'account-window',
    generatedAt: new Date().toISOString(),
    ...(fallbackReason ? { fallbackReason } : {}),
    ...validated,
  };
}

/**
 * Convenience helper for client or server callers to generate a structured local
 * investigation brief directly from an InvestigationCase without an API key.
 */
export function generateLocalInvestigationSummary(
  incident: InvestigationCase,
  fallbackReason?: string,
): InvestigationBrief {
  return buildLocalEvidenceSummary(buildRedactedEvidence(incident), fallbackReason);
}
