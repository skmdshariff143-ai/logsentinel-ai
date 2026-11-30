import type { AnalysisResult } from '@/lib/detection/types';
import {
  INVESTIGATION_STATUSES,
  type AnalystRecord,
  type InvestigationDisposition,
  type InvestigationStatus,
} from '@/lib/investigation/types';

export const LS_RECORDS_KEY = 'logsentinel.investigations.v1';
export const LS_ACTIVE_SESSION_KEY = 'logsentinel.activeSession.v1';

export const SESSION_NOT_RESTORED =
  'This upload was too large to keep across refresh; re-import the file — saved notes will reattach';
// localStorage holds about 5M characters per origin; leave room for analyst notes and scan history
const MAX_SESSION_CHARS = 3_000_000;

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

export type SaveState = 'saved' | 'browser-only' | 'failed' | 'conflict';

export interface SaveOutcome {
  record: AnalystRecord;
  state: SaveState;
  /** For 'conflict': when the newer server copy was saved. */
  conflictAt?: string;
}

// The workspace cookie is HttpOnly, so "a workspace exists" is learned from the first successful PUT response.
// Until then PUTs run one at a time so two first saves cannot mint two workspaces.
let workspaceConfirmed = false;
let bootstrapQueue: Promise<unknown> = Promise.resolve();

interface PutReply {
  res: Response;
  data: { record?: AnalystRecord; persistedToDisk?: boolean; stale?: boolean; workspace?: string };
}

async function putRecord(stamped: AnalystRecord): Promise<PutReply> {
  const reply = await fetch('/api/investigations', {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ record: stamped }),
  });
  const data = reply.ok ? ((await reply.json()) as PutReply['data']) : {};
  if (reply.ok && data.workspace) workspaceConfirmed = true;
  return { res: reply, data };
}

function putSerializedUntilWorkspaceExists(stamped: AnalystRecord): Promise<PutReply> {
  if (workspaceConfirmed) return putRecord(stamped);
  const run = bootstrapQueue.then(() => putRecord(stamped));
  bootstrapQueue = run.catch(() => undefined);
  return run;
}

export async function saveAnalystRecord(record: AnalystRecord): Promise<SaveOutcome> {
  const stamped: AnalystRecord = { ...record, updatedAt: new Date().toISOString() };
  const localOk = writeLocalAnalystRecords({ ...readLocalAnalystRecords(), [stamped.caseKey]: stamped });
  const browserState: SaveState = localOk ? 'browser-only' : 'failed';

  try {
    const { res, data } = await putSerializedUntilWorkspaceExists(stamped);
    if (res.status === 503) return { record: stamped, state: browserState };
    if (!res.ok) return { record: stamped, state: 'failed' };
    // A newer server copy means this write was ignored: keep the local edit pending instead of reporting success
    if (data.stale) return { record: stamped, state: 'conflict', conflictAt: data.record?.updatedAt };
    const saved = data.record ?? stamped;
    // A late response must not roll back a newer local save for the same case
    const current = readLocalAnalystRecords()[saved.caseKey];
    if (!current || Date.parse(current.updatedAt) <= Date.parse(saved.updatedAt)) upsertLocalAnalystRecord(saved);
    return { record: saved, state: data.persistedToDisk ? 'saved' : browserState };
  } catch {
    return { record: stamped, state: browserState };
  }
}

export function saveActiveSession(session: ActiveSession): void {
  if (!hasBrowserStorage()) return;
  try {
    // Dropped first so a failed write can never leave an older session to come back
    window.localStorage.removeItem(LS_ACTIVE_SESSION_KEY);
    const report = session.result.importReport;
    const full: ActiveSession = {
      ...session,
      result: {
        ...session.result,
        // Skipped-line text is raw upload content: counts persist, previews stay in memory
        importReport: report && { ...report, skippedPreview: [] },
      },
    };
    const json = JSON.stringify(full);
    // All events or none: a partial restore would show counts that disagree with the visible cases
    if (json.length <= MAX_SESSION_CHARS) {
      try {
        window.localStorage.setItem(LS_ACTIVE_SESSION_KEY, json);
        return;
      } catch {
        /* over quota: fall through to the marker */
      }
    }
    window.localStorage.setItem(LS_ACTIVE_SESSION_KEY, JSON.stringify({ source: session.source, notRestored: true }));
  } catch {
    /* ignore quota errors */
  }
}

/** Why a stored session cannot be restored, or null when there is nothing to explain. */
export function loadActiveSessionNotice(): string | null {
  if (!hasBrowserStorage() || loadActiveSession()) return null;
  try {
    return window.localStorage.getItem(LS_ACTIVE_SESSION_KEY) ? SESSION_NOT_RESTORED : null;
  } catch {
    return null;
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
    // Earlier versions stored only the first 500 events beside the full summary
    return parsed.result.events.length === parsed.result.summary.total ? parsed : null;
  } catch {
    return null;
  }
}
