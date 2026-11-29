import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import type { AnalystRecord, InvestigationDisposition, InvestigationStatus } from '@/lib/investigation/types';
import { INVESTIGATION_STATUSES } from '@/lib/investigation/types';

const DATA_DIR = path.resolve(process.cwd(), '.data');
const STORE_FILE = path.join(DATA_DIR, 'investigations.json');

// In-memory cache used as fallback if the host filesystem is read-only (e.g. serverless deployment)
let memoryStore: Record<string, AnalystRecord> = {};

function getStorePath(): string {
  const override = process.env.LOGSENTINEL_STORE_FILE?.trim();
  if (!override) return STORE_FILE;
  const resolved = path.resolve(override);
  return resolved;
}

export function sanitizeAnalystRecord(raw: unknown): AnalystRecord | null {
  if (!raw || typeof raw !== 'object') return null;
  const o = raw as Record<string, unknown>;
  const caseKey = typeof o.caseKey === 'string' ? o.caseKey.trim().slice(0, 128) : '';
  if (!caseKey || !/^[a-zA-Z0-9._:-]+$/.test(caseKey)) return null;

  const status = INVESTIGATION_STATUSES.includes(o.status as InvestigationStatus)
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

export async function readAllAnalystRecords(): Promise<Record<string, AnalystRecord>> {
  const filePath = getStorePath();
  try {
    const raw = await readFile(filePath, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const clean: Record<string, AnalystRecord> = {};
      for (const [k, v] of Object.entries(parsed)) {
        const rec = sanitizeAnalystRecord(v);
        if (rec) clean[k] = rec;
      }
      memoryStore = { ...memoryStore, ...clean };
      return clean;
    }
  } catch {
    // File does not exist yet or cannot be read; fall back to in-memory store
  }
  return { ...memoryStore };
}

export async function upsertAnalystRecord(record: AnalystRecord): Promise<{ record: AnalystRecord; persistedToDisk: boolean }> {
  const existing = await readAllAnalystRecords();
  const next = { ...existing, [record.caseKey]: record };
  memoryStore = next;

  const filePath = getStorePath();
  try {
    await mkdir(path.dirname(filePath), { recursive: true });
    const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
    await writeFile(tmpPath, JSON.stringify(next, null, 2) + '\n', 'utf8');
    await rename(tmpPath, filePath);
    return { record, persistedToDisk: true };
  } catch {
    return { record, persistedToDisk: false };
  }
}
