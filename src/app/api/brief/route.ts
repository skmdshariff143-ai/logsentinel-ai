import { readCappedBody } from '@/lib/http/readCappedBody';
import { briefRateLimiter, rateLimitResponse } from '@/lib/ai/rateLimit';
import { isEventId } from '@/lib/investigation/eventId';
import { generateInvestigationBrief, redactSensitiveText, type RedactedEvidencePacket } from '@/lib/investigation/brief';
import type { AttackCategory, LogFormat, Severity } from '@/lib/detection/types';
import type { LoginLinkStatus } from '@/lib/investigation/types';

const SEVERITIES: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Benign'];
const FORMATS: LogFormat[] = ['apache', 'ssh', 'unknown'];
const CATEGORIES: AttackCategory[] = [
  'SQL Injection',
  'Cross-Site Scripting',
  'Path Traversal',
  'Command Injection',
  'Brute Force',
  'Credential Stuffing',
  'Vulnerability Scanner',
  'Anomalous Behavior',
  'Benign',
];

const LINK_STATUSES: LoginLinkStatus[] = ['linked', 'uncertain', 'not-linked'];

const num = (v: unknown, min = 0, max = 1_000_000): number =>
  typeof v === 'number' && Number.isFinite(v) ? Math.max(min, Math.min(max, v)) : 0;

const str = (v: unknown, max: number): string =>
  typeof v === 'string' ? redactSensitiveText(v, max) : '';

const eventIdList = (v: unknown, max: number): string[] =>
  Array.isArray(v)
    ? v
        .filter((x): x is string => isEventId(x))
        .slice(0, max)
    : [];

function parseEvidence(raw: unknown): RedactedEvidencePacket | null {
  if (!raw || typeof raw !== 'object') return null;
  const o = raw as Record<string, unknown>;
  if (!SEVERITIES.includes(o.priority as Severity)) return null;
  if (!CATEGORIES.includes(o.category as AttackCategory)) return null;
  if (!FORMATS.includes(o.format as LogFormat)) return null;
  if (typeof o.caseId !== 'string' || !o.caseId.trim()) return null;

  const countsRaw = (o.counts && typeof o.counts === 'object' ? o.counts : {}) as Record<string, unknown>;
  const anomalyRaw = (o.anomaly && typeof o.anomaly === 'object' ? o.anomaly : {}) as Record<string, unknown>;
  const baselineRaw = (o.baseline && typeof o.baseline === 'object' ? o.baseline : {}) as Record<string, unknown>;


  const rules = Array.isArray(o.rules)
    ? o.rules
        .filter((r): r is Record<string, unknown> => Boolean(r && typeof r === 'object'))
        .slice(0, 12)
        .map((r) => ({
          ruleId: str(r.ruleId, 32),
          description: str(r.description, 160),
          threshold: str(r.threshold, 200),
          observedCount: num(r.observedCount),
          maxConfidence: num(r.maxConfidence, 0, 100),
          eventIds: eventIdList(r.eventIds, 20),
        }))
        .filter((r) => r.ruleId.length > 0)
    : [];

  const events = Array.isArray(o.events)
    ? o.events
        .filter((e): e is Record<string, unknown> => Boolean(e && typeof e === 'object'))
        .slice(0, 40)
        .map((e) => ({
          eventId: isEventId(e.eventId) ? e.eventId : '',
          timestamp: typeof e.timestamp === 'string' ? e.timestamp.slice(0, 40) : null,
          action: str(e.action, 48),
          account: typeof e.account === 'string' ? str(e.account, 48) : null,
          target: typeof e.target === 'string' ? str(e.target, 120) : null,
          ruleIds: Array.isArray(e.ruleIds)
            ? e.ruleIds.filter((x): x is string => typeof x === 'string').slice(0, 6).map((x) => str(x, 32))
            : [],
          riskScore: num(e.riskScore, 0, 100),
        }))
        .filter((e) => e.eventId.length > 0)
    : [];

  // An ID is citable only if its event is in the packet, so a forged validEventIds list cannot widen what the model may cite.
  const packetIds = new Set(events.map((e) => e.eventId));
  const validEventIds = eventIdList(o.validEventIds, 200).filter((id) => packetIds.has(id));
  if (validEventIds.length === 0) return null;
  const inPacket = (ids: string[], max: number) => ids.filter((id) => packetIds.has(id)).slice(0, max);

  const loginLinks = Array.isArray(o.loginLinks)
    ? o.loginLinks
        .filter((l): l is Record<string, unknown> => Boolean(l && typeof l === 'object'))
        .slice(0, 3)
        .filter((l) => LINK_STATUSES.includes(l.status as LoginLinkStatus) && isEventId(l.successEventId))
        .map((l) => ({
          status: l.status as LoginLinkStatus,
          account: typeof l.account === 'string' ? str(l.account, 48) : null,
          sourceIp: str(l.sourceIp, 64),
          failureEventIds: inPacket(eventIdList(l.failureEventIds, 6), 6),
          successEventId: l.successEventId as string,
          elapsedSeconds: typeof l.elapsedSeconds === 'number' && Number.isFinite(l.elapsedSeconds) ? l.elapsedSeconds : null,
          windowSeconds: num(l.windowSeconds),
          observed: str(l.observed, 500),
        }))
        .filter((l) => packetIds.has(l.successEventId))
    : [];

  return {
    caseId: str(o.caseId, 32),
    title: str(o.title, 120),
    priority: o.priority as Severity,
    riskScore: num(o.riskScore, 0, 100),
    category: o.category as AttackCategory,
    format: o.format as LogFormat,
    sourceIp: str(o.sourceIp, 64) || 'unknown',
    timeWindowLabel: str(o.timeWindowLabel, 120),
    durationSeconds: typeof o.durationSeconds === 'number' && Number.isFinite(o.durationSeconds) ? o.durationSeconds : null,
    counts: {
      totalEvents: num(countsRaw.totalEvents),
      loginAttempts: num(countsRaw.loginAttempts),
      failures: num(countsRaw.failures),
      successes: num(countsRaw.successes),
      successAfterFailure: num(countsRaw.successAfterFailure),
      distinctAccounts: num(countsRaw.distinctAccounts),
      distinctSources: num(countsRaw.distinctSources),
      threatEvents: num(countsRaw.threatEvents),
    },
    affectedAccounts: Array.isArray(o.affectedAccounts)
      ? o.affectedAccounts.filter((x): x is string => typeof x === 'string').slice(0, 15).map((x) => str(x, 48))
      : [],
    rules: rules.map((r) => ({ ...r, eventIds: inPacket(r.eventIds, 20) })),
    anomaly: {
      maxScore: num(anomalyRaw.maxScore, 0, 100),
      avgScore: num(anomalyRaw.avgScore, 0, 100),
      triggers: Array.isArray(anomalyRaw.triggers)
        ? anomalyRaw.triggers.filter((x): x is string => typeof x === 'string').slice(0, 6).map((x) => str(x, 120))
        : [],
      eventIds: inPacket(eventIdList(anomalyRaw.eventIds, 20), 20),
    },
    baseline: {
      available: Boolean(baselineRaw.available),
      note: str(baselineRaw.note, 200),
    },
    validEventIds,
    failureEventIds: inPacket(eventIdList(o.failureEventIds, 50), 50),
    successAfterFailureEventIds: inPacket(eventIdList(o.successAfterFailureEventIds, 20), 20),
    loginLinks,
    events,
    datasetSource: str(o.datasetSource, 120),
    isSynthetic: Boolean(o.isSynthetic),
  };
}

// Largest packet the UI can build (buildRedactedEvidence bounds every string and list): about 26,600 UTF-16 units of
// strings at <= 6 JSON bytes each (\uXXXX) = 160 KB, plus about 15 KB of keys and numbers. Measured through the real
// builder (body-caps.test.ts): worst case 171,031 bytes (multibyte 91,363; real 20,000-line case 13,537). 256 KiB leaves over 25% headroom.
export const MAX_BRIEF_BODY_BYTES = 256 * 1024;

export async function POST(request: Request): Promise<Response> {
  const rl = briefRateLimiter.check(request);
  if (!rl.allowed) {
    return rateLimitResponse(rl, '/api/brief');
  }

  let body: unknown;
  try {
    const raw = await readCappedBody(request, MAX_BRIEF_BODY_BYTES);
    if (raw === null) {
      return Response.json({ error: 'The evidence packet is too large for the server to accept.' }, { status: 413 });
    }
    body = JSON.parse(raw);
  } catch {
    return Response.json({ error: 'Request body must be valid JSON' }, { status: 400 });
  }
  const rawEvidence = body && typeof body === 'object' ? (body as { evidence?: unknown }).evidence : undefined;
  const evidence = parseEvidence(rawEvidence);
  if (!evidence) {
    return Response.json({ error: 'Invalid or incomplete structured evidence payload' }, { status: 400 });
  }
  const brief = await generateInvestigationBrief(evidence);
  return Response.json(brief, {
    headers: {
      'X-RateLimit-Limit': String(rl.limit),
      'X-RateLimit-Remaining': String(rl.remaining),
    },
  });
}
