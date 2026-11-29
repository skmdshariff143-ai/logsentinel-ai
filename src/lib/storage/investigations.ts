import type { AnalysisResult } from '@/lib/detection/types';
import {
  INVESTIGATION_STATUSES,
  type AnalystRecord,
  type InvestigationDisposition,
  type InvestigationStatus,
} from '@/lib/investigation/types';

export const LS_RECORDS_KEY = 'logsentinel.investigations.v1';
export const LS_ACTIVE_SESSION_KEY = 'logsentinel.activeSession.v1';

export interface ActiveSession {
  source: string;
  isSynthetic: boolean;
  loadedAt: string;
  result: AnalysisResult;
}

function hasBrowserStorage(): boolean {
  return typeof window !== 'undefined' && typeof window.localStorage !== 'undefined';
}

export function normalizeAnalystRecord(raw: unknown, fallbackKey?: string): AnalystRecord | null {
  if (!raw || typeof raw !== 'object') return null;
  const o = raw as Record<string, unknown>;
  const caseKey = typeof o.caseKey === 'string' && o.caseKey.trim() ? o.caseKey.trim().slice(0, 128) : fallbackKey ?? '';
  if (!caseKey) return null;

  const status: InvestigationStatus = INVESTIGATION_STATUSES.includes(o.status as InvestigationStatus)
    ? (o.status as InvestigationStatus)
    : 'New';
  const rawDisposition =
    typeof o.disposition === 'string'
      ? o.disposition.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, 160)
      : '';
  const disposition: InvestigationDisposition = rawDisposition || 'Unreviewed';
  const note = typeof o.note === 'string' ? o.note.slice(0, 4000) : '';
  const updatedAt =
    typeof o.updatedAt === 'string' && !Number.isNaN(Date.parse(o.updatedAt))
      ? o.updatedAt
      : new Date().toISOString();

  const record: AnalystRecord = {
    caseKey,
    status,
    disposition,
    note,
    updatedAt,
  };

  if (o.brief && typeof o.brief === 'object') {
    const b = o.brief as Record<string, unknown>;
    if ((b.mode === 'gemini' || b.mode === 'local') && typeof b.label === 'string') {
      record.brief = o.brief as AnalystRecord['brief'];
    }
  }

  return record;
}

export function parseLocalAnalystRecords(rawJson: string | null): Record<string, AnalystRecord> {
  if (!rawJson) return {};
  try {
    const parsed = JSON.parse(rawJson);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const out: Record<string, AnalystRecord> = {};
    for (const [key, value] of Object.entries(parsed)) {
      const normalized = normalizeAnalystRecord(value, key);
      if (normalized) out[normalized.caseKey] = normalized;
    }
    return out;
  } catch {
    return {};
  }
}

export function readLocalAnalystRecords(): Record<string, AnalystRecord> {
  if (!hasBrowserStorage()) return {};
  try {
    return parseLocalAnalystRecords(window.localStorage.getItem(LS_RECORDS_KEY));
  } catch {
    return {};
  }
}

export function writeLocalAnalystRecords(records: Record<string, AnalystRecord>): boolean {
  if (!hasBrowserStorage()) return false;
  try {
    window.localStorage.setItem(LS_RECORDS_KEY, JSON.stringify(records));
    return true;
  } catch {
    return false;
  }
}

export function upsertLocalAnalystRecord(record: AnalystRecord): Record<string, AnalystRecord> {
  const normalized = normalizeAnalystRecord(record) ?? record;
  const current = readLocalAnalystRecords();
  const next = { ...current, [normalized.caseKey]: normalized };
  writeLocalAnalystRecords(next);
  return next;
}

export function removeLocalAnalystRecord(caseKey: string): Record<string, AnalystRecord> {
  const current = readLocalAnalystRecords();
  if (!(caseKey in current)) return current;
  const next = { ...current };
  delete next[caseKey];
  writeLocalAnalystRecords(next);
  return next;
}

export function clearLocalAnalystRecords(): void {
  if (!hasBrowserStorage()) return;
  try {
    window.localStorage.removeItem(LS_RECORDS_KEY);
  } catch {
    /* ignore storage errors */
  }
}

export function mergeAnalystRecords(
  local: Record<string, AnalystRecord>,
  remote: Record<string, AnalystRecord>,
): Record<string, AnalystRecord> {
  const merged: Record<string, AnalystRecord> = { ...local };
  for (const [key, remoteRec] of Object.entries(remote)) {
    const localRec = merged[key];
    if (!localRec) {
      merged[key] = remoteRec;
      continue;
    }
    const localTime = Date.parse(localRec.updatedAt) || 0;
    const remoteTime = Date.parse(remoteRec.updatedAt) || 0;
    merged[key] = remoteTime >= localTime ? remoteRec : localRec;
  }
  return merged;
}

export async function loadAnalystRecords(): Promise<Record<string, AnalystRecord>> {
  const local = readLocalAnalystRecords();
  try {
    const res = await fetch('/api/investigations', { cache: 'no-store' });
    if (res.ok) {
      const data = (await res.json()) as { records?: Record<string, AnalystRecord> };
      const merged = mergeAnalystRecords(local, data.records ?? {});
      writeLocalAnalystRecords(merged);
      return merged;
    }
  } catch {
    /* offline or server unavailable — keep localStorage records */
  }
  return local;
}

export async function saveAnalystRecord(record: AnalystRecord): Promise<AnalystRecord> {
  const stamped: AnalystRecord = { ...record, updatedAt: new Date().toISOString() };
  upsertLocalAnalystRecord(stamped);

  try {
    const res = await fetch('/api/investigations', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ record: stamped }),
    });
    if (res.ok) {
      const data = (await res.json()) as { record?: AnalystRecord };
      if (data.record) {
        upsertLocalAnalystRecord(data.record);
        return data.record;
      }
    }
  } catch {
    /* keep localStorage copy even if network call fails */
  }
  return stamped;
}

export function saveActiveSession(session: ActiveSession): void {
  if (!hasBrowserStorage()) return;
  try {
    // Store up to 500 events to stay well within localStorage quota
    const trimmed: ActiveSession = {
      ...session,
      result: {
        summary: session.result.summary,
        events: session.result.events.slice(0, 500),
      },
    };
    window.localStorage.setItem(LS_ACTIVE_SESSION_KEY, JSON.stringify(trimmed));
  } catch {
    /* ignore quota errors */
  }
}

export function loadActiveSession(): ActiveSession | null {
  if (!hasBrowserStorage()) return null;
  try {
    const raw = window.localStorage.getItem(LS_ACTIVE_SESSION_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as ActiveSession;
    if (!parsed || typeof parsed.source !== 'string' || !parsed.result?.events || !parsed.result?.summary) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}
