import { briefRateLimiter, rateLimitResponse } from '@/lib/ai/rateLimit';
import { generateInvestigationBrief, redactSensitiveText, type RedactedEvidencePacket } from '@/lib/investigation/brief';
import type { AttackCategory, LogFormat, Severity } from '@/lib/detection/types';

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

const num = (v: unknown, min = 0, max = 1_000_000): number =>
  typeof v === 'number' && Number.isFinite(v) ? Math.max(min, Math.min(max, v)) : 0;

const str = (v: unknown, max: number): string =>
  typeof v === 'string' ? redactSensitiveText(v, max) : '';

const eventIdList = (v: unknown, max: number): string[] =>
  Array.isArray(v)
    ? v
        .filter((x): x is string => typeof x === 'string' && /^EVT-\d{4}$/.test(x))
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

  const validEventIds = eventIdList(o.validEventIds, 200);
  if (validEventIds.length === 0) return null;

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
          eventId: typeof e.eventId === 'string' && /^EVT-\d{4}$/.test(e.eventId) ? e.eventId : '',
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
    rules,
    anomaly: {
      maxScore: num(anomalyRaw.maxScore, 0, 100),
      avgScore: num(anomalyRaw.avgScore, 0, 100),
      triggers: Array.isArray(anomalyRaw.triggers)
        ? anomalyRaw.triggers.filter((x): x is string => typeof x === 'string').slice(0, 6).map((x) => str(x, 120))
        : [],
      eventIds: eventIdList(anomalyRaw.eventIds, 20),
    },
    baseline: {
      available: Boolean(baselineRaw.available),
      note: str(baselineRaw.note, 200),
    },
    validEventIds,
    failureEventIds: eventIdList(o.failureEventIds, 50),
    successAfterFailureEventIds: eventIdList(o.successAfterFailureEventIds, 20),
    events,
    datasetSource: str(o.datasetSource, 120),
    isSynthetic: Boolean(o.isSynthetic),
  };
}

export async function POST(request: Request): Promise<Response> {
  const rl = briefRateLimiter.check(request);
  if (!rl.allowed) {
    return rateLimitResponse(rl, '/api/brief');
  }

  let body: unknown;
  try {
    body = await request.json();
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
