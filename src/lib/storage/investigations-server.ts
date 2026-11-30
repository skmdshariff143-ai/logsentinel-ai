import { mkdir, readdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import type { AnalystRecord, InvestigationDisposition, InvestigationStatus } from '@/lib/investigation/types';
import { INVESTIGATION_STATUSES } from '@/lib/investigation/types';

const DATA_DIR = path.resolve(process.cwd(), '.data');
const STORE_FILE = path.join(DATA_DIR, 'investigations.json');

export const MAX_NOTE_LENGTH = 4000;
const WORKSPACE_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MAX_CLOCK_SKEW_MS = 5 * 60_000;

// Fallback when the host filesystem is read-only (e.g. serverless); keyed by store file path
const memoryStores = new Map<string, Record<string, AnalystRecord>>();
// Per-file promise chain so read-modify-write cycles never interleave
const writeLocks = new Map<string, Promise<unknown>>();

export function activeWriteLockCount(): number {
  return writeLocks.size;
}

const DEFAULT_MAX_WORKSPACES = 500;

// shortcut: concurrent first saves can overshoot the cap by the number in flight; add a counter lock if that matters
export async function workspaceLimitReached(): Promise<boolean> {
  const configured = Number(process.env.MAX_WORKSPACES);
  const max = Number.isInteger(configured) && configured > 0 ? configured : DEFAULT_MAX_WORKSPACES;
  const { dir, name } = path.parse(getLegacyStorePath());
  try {
    const files = await readdir(dir);
    const prefix = `${name}.`;
    const isWorkspaceFile = (f: string): boolean =>
      f.startsWith(prefix) && f.endsWith('.json') && isValidWorkspaceId(f.slice(prefix.length, -'.json'.length));
    return files.filter(isWorkspaceFile).length >= max;
  } catch {
    return false;
  }
}

export function isServerStorageEnabled(): boolean {
  return process.env.INVESTIGATION_STORAGE?.trim().toLowerCase() !== 'browser';
}

export function isValidWorkspaceId(id: string | undefined): id is string {
  return typeof id === 'string' && WORKSPACE_ID_RE.test(id);
}

// Each workspace gets its own file next to the base store file, so one visitor never reads another's notes.
function getStorePath(workspaceId: string): string {
  if (!isValidWorkspaceId(workspaceId)) throw new Error('Invalid workspace id');
  const override = process.env.LOGSENTINEL_STORE_FILE?.trim();
  const base = override ? path.resolve(override) : STORE_FILE;
  const { dir, name } = path.parse(base);
  return path.join(dir, `${name}.${workspaceId}.json`);
}

function getLegacyStorePath(): string {
  const override = process.env.LOGSENTINEL_STORE_FILE?.trim();
  return override ? path.resolve(override) : STORE_FILE;
}

// Before workspaces existed every note lived in one shared file. The first workspace created on this
// server claims that file once (rename is atomic), so a local user's earlier notes keep loading and
// no later visitor can read them.
export async function adoptLegacyStore(workspaceId: string): Promise<boolean> {
  try {
    await rename(getLegacyStorePath(), getStorePath(workspaceId));
    return true;
  } catch {
    return false;
  }
}

export function sanitizeAnalystRecord(raw: unknown): AnalystRecord | null {
  if (!raw || typeof raw !== 'object') return null;
  const o = raw as Record<string, unknown>;
  const caseKey = typeof o.caseKey === 'string' ? o.caseKey.trim() : '';
  if (!caseKey || caseKey.length > 128 || !/^[a-zA-Z0-9._:-]+$/.test(caseKey)) return null;
  if (typeof o.note === 'string' && o.note.length > MAX_NOTE_LENGTH) return null;

  const status = INVESTIGATION_STATUSES.includes(o.status as InvestigationStatus)
    ? (o.status as InvestigationStatus)
    : 'New';
  const rawDisposition =
    typeof o.disposition === 'string'
      ? o.disposition.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, 160)
      : '';
  const disposition: InvestigationDisposition = rawDisposition || 'Unreviewed';
  const note = typeof o.note === 'string' ? o.note : '';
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

async function readStore(filePath: string): Promise<{ records: Record<string, AnalystRecord>; fromDisk: boolean }> {
  try {
    const parsed = JSON.parse(await readFile(filePath, 'utf8'));
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const records: Record<string, AnalystRecord> = {};
      for (const [k, v] of Object.entries(parsed)) {
        const rec = sanitizeAnalystRecord(v);
        if (rec) records[k] = rec;
      }
      return { records, fromDisk: true };
    }
  } catch {
    // File missing or unreadable; fall back to the in-memory copy
  }
  return { records: { ...memoryStores.get(filePath) }, fromDisk: false };
}

export async function readAllAnalystRecords(workspaceId: string): Promise<Record<string, AnalystRecord>> {
  return (await readStore(getStorePath(workspaceId))).records;
}

export interface UpsertResult {
  record: AnalystRecord;
  persistedToDisk: boolean;
  stale?: true;
}

export function upsertAnalystRecord(workspaceId: string, incoming: AnalystRecord): Promise<UpsertResult> {
  const filePath = getStorePath(workspaceId);
  const run = (writeLocks.get(filePath) ?? Promise.resolve()).then(async (): Promise<UpsertResult> => {
    const { records, fromDisk } = await readStore(filePath);
    const now = Date.now();
    const incomingTime = Date.parse(incoming.updatedAt);
    const record: AnalystRecord = {
      ...incoming,
      updatedAt: incomingTime > now + MAX_CLOCK_SKEW_MS ? new Date(now).toISOString() : incoming.updatedAt,
    };
    const existing = records[record.caseKey];
    if (existing && Date.parse(existing.updatedAt) > Date.parse(record.updatedAt)) {
      return { record: existing, persistedToDisk: fromDisk, stale: true };
    }
    const next = { ...records, [record.caseKey]: record };
    try {
      await mkdir(path.dirname(filePath), { recursive: true });
      const tmpPath = `${filePath}.${process.pid}.${now}.tmp`;
      await writeFile(tmpPath, JSON.stringify(next, null, 2) + '\n', 'utf8');
      await rename(tmpPath, filePath);
      memoryStores.delete(filePath);
      return { record, persistedToDisk: true };
    } catch {
      memoryStores.set(filePath, next);
      return { record, persistedToDisk: false };
    }
  });
  const tail = run.then(() => undefined, () => undefined);
  writeLocks.set(filePath, tail);
  void tail.then(() => {
    if (writeLocks.get(filePath) === tail) writeLocks.delete(filePath);
  });
  return run;
}
