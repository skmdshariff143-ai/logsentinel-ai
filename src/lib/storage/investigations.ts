import type { AnalysisResult } from '@/lib/detection/types';
import {
  INVESTIGATION_STATUSES,
  type AnalystRecord,
  type InvestigationDisposition,
  type InvestigationStatus,
} from '@/lib/investigation/types';
import {
  isRefusedStatus,
  readStoredOutcomes,
  SAVE_OUTCOMES_KEY,
  writeStoredOutcome,
  type RecordSaveState,
  type SaveState,
} from './save-outcome';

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
    window.localStorage.removeItem(SAVE_OUTCOMES_KEY);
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

/** An edit this tab still holds because no save of it was confirmed. */
export interface HeldRecord {
  record: AnalystRecord;
  state: RecordSaveState;
  /** For 'conflict': when the newer version was saved. */
  conflictAt?: string;
}

/** A failed or conflicting edit that is still the one on screen exists nowhere else this tab can rely on. */
function isShownUnsaved({ record, state }: HeldRecord, onScreen: AnalystRecord | undefined): boolean {
  return (state === 'failed' || state === 'conflict') && onScreen?.updatedAt === record.updatedAt;
}

/** What Retry re-sends. A held record never goes over a newer browser copy, unless it is the unsaved edit on screen. */
export function retryTarget(
  held: HeldRecord | undefined,
  local: AnalystRecord | undefined,
  onScreen: AnalystRecord | undefined,
): AnalystRecord | undefined {
  if (!held) return local;
  // After a conflict, a reload copies the newer server record into the browser; Retry is still for the edit shown
  if (isShownUnsaved(held, onScreen)) return held.record;
  return !local || Date.parse(held.record.updatedAt) >= Date.parse(local.updatedAt) ? held.record : local;
}

/**
 * Applies `next` (a load merged into the screen, or the map another tab wrote) without losing an on-screen edit that
 * only this tab holds. A strictly newer version in `next` leaves the edit shown and returns it as a conflict.
 */
export function keepUnsavedEdits(
  onScreen: Record<string, AnalystRecord>,
  next: Record<string, AnalystRecord>,
  held: Record<string, HeldRecord>,
  browser: Record<string, AnalystRecord>,
): { records: Record<string, AnalystRecord>; conflicts: Record<string, HeldRecord> } {
  const records = { ...next };
  const conflicts: Record<string, HeldRecord> = {};
  for (const [key, entry] of Object.entries(held)) {
    const { record, state, conflictAt } = entry;
    const savingOnlyHere = state === 'saving' && browser[key]?.updatedAt !== record.updatedAt;
    if (!isShownUnsaved(entry, onScreen[key]) && !(savingOnlyHere && onScreen[key]?.updatedAt === record.updatedAt)) continue;
    records[key] = record;
    const newer = next[key]?.updatedAt;
    if (newer && Date.parse(newer) > Date.parse(conflictAt ?? record.updatedAt)) {
      conflicts[key] = { record, state: 'conflict', conflictAt: newer };
    }
  }
  return { records, conflicts };
}

export async function loadAnalystRecords(): Promise<Record<string, AnalystRecord>> {
  try {
    const res = await fetch('/api/investigations', { cache: 'no-store' });
    if (res.ok) {
      const data = (await res.json()) as { records?: Record<string, AnalystRecord> };
      // Read after the reply so a save made while it was in flight is not rolled back
      const merged = mergeAnalystRecords(readLocalAnalystRecords(), data.records ?? {});
      writeLocalAnalystRecords(merged);
      return merged;
    }
  } catch {
    /* offline or server unavailable — keep localStorage records */
  }
  return readLocalAnalystRecords();
}

export interface SaveOutcome {
  record: AnalystRecord;
  state: SaveState;
  /** For 'conflict': when the newer server copy was saved. */
  conflictAt?: string;
}

const PUT_TIMEOUT_MS = 15_000;

// The workspace cookie is HttpOnly, so "a workspace exists" is learned from the first successful PUT response.
// Until then PUTs run one at a time so two first saves cannot mint two workspaces.
let workspaceConfirmed = false;
let bootstrapQueue: Promise<unknown> = Promise.resolve();

interface PutData {
  record?: AnalystRecord;
  persistedToDisk?: unknown;
  disabled?: boolean;
  stale?: boolean;
  workspace?: string;
}

interface PutReply {
  status: number;
  /** Null for an error status or a body that could not be read. */
  data: PutData | null;
}

async function putRecord(stamped: AnalystRecord, timeoutMs: number): Promise<PutReply> {
  const res = await fetch('/api/investigations', {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ record: stamped }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const data = res.ok ? ((await res.json()) as PutData | null) : null;
  if (data?.workspace) workspaceConfirmed = true;
  return { status: res.status, data };
}

function putSerializedUntilWorkspaceExists(stamped: AnalystRecord, timeoutMs: number): Promise<PutReply> {
  if (workspaceConfirmed) return putRecord(stamped, timeoutMs);
  const run = bootstrapQueue.then(() => putRecord(stamped, timeoutMs));
  bootstrapQueue = run.catch(() => undefined);
  return run;
}

/** What the server's reply proves. Only a boolean persistedToDisk or a known refusal counts as an answer. */
function classifyReply({ status, data }: PutReply): SaveState {
  if (isRefusedStatus(status)) return `refused-${status}`;
  if (typeof data?.persistedToDisk !== 'boolean') return 'unconfirmed';
  if (data.stale) return 'conflict';
  if (data.persistedToDisk) return 'saved';
  return data.disabled ? 'server-off' : 'server-memory';
}

export async function saveAnalystRecord(
  record: AnalystRecord,
  { updatedAt = new Date().toISOString(), timeoutMs = PUT_TIMEOUT_MS } = {},
): Promise<SaveOutcome> {
  const stamped: AnalystRecord = { ...record, updatedAt };
  const key = stamped.caseKey;
  const localOk = writeLocalAnalystRecords({ ...readLocalAnalystRecords(), [key]: stamped });
  // Written before sending, so a reload in the middle of a save never reads as saved on the server
  if (localOk) writeStoredOutcome(key, { state: 'unconfirmed', updatedAt });

  let reply: PutReply = { status: 0, data: null };
  try {
    reply = await putSerializedUntilWorkspaceExists(stamped, timeoutMs);
  } catch {
    /* network error, timeout or unreadable body: the server may or may not have the record */
  }
  const answer = classifyReply(reply);
  let state: SaveState = answer;
  if (!localOk && answer !== 'conflict') state = answer === 'saved' ? 'saved-server-only' : 'failed';
  // A newer save of this case owns the stored entry, so a late older reply leaves it alone
  if (localOk && readStoredOutcomes()[key]?.updatedAt === updatedAt) writeStoredOutcome(key, { state, updatedAt });
  // The browser copy keeps what was sent; a conflict also keeps the local edit instead of the newer server copy
  return { record: stamped, state, ...(state === 'conflict' ? { conflictAt: reply.data?.record?.updatedAt } : {}) };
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
