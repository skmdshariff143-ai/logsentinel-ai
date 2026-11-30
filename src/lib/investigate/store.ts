// Server-only: uses node:fs. Keep imports of this file out of client components and out of the pure engine.
import { mkdir, readFile, rename, writeFile, rm } from 'node:fs/promises';
import path from 'node:path';
import { compareEvents } from './parse';
import { investigate, parseAuthJsonl } from './index';
import type { AuthEvent, ImportReport, InvestigationConfig, InvestigationStats, ScoredIncident } from './index';

export const MAX_STORED_EVENTS = 200_000;
export const MAX_NOTE_CHARS = 2000;
const MAX_IMPORTS = 20;
const FILE = 'investigate.json';

export const STATUSES = ['New', 'Investigating', 'Closed'] as const;
export type DecisionStatus = (typeof STATUSES)[number];
export interface Decision {
  status: DecisionStatus;
  note: string;
  updatedAt: string;
}
export interface ImportRecord {
  at: string;
  label: string;
  total: number;
  accepted: number;
  rejected: number;
  duplicates: number;
}
interface StoreFile {
  version: 1;
  events: AuthEvent[];
  decisions: Record<string, Decision>;
  imports: ImportRecord[];
}
export type QueueIncident = ScoredIncident & { decision: Decision };
export interface Queue {
  incidents: QueueIncident[];
  imports: ImportRecord[];
  stats: InvestigationStats;
  config: InvestigationConfig;
  eventCount: number;
}
export interface IncidentDetail {
  incident: QueueIncident;
  timeline: AuthEvent[];
}

export class StoreError extends Error {
  constructor(message: string, readonly code: 'invalid' | 'not-found') {
    super(message);
    this.name = 'StoreError';
  }
}

const CTRL_KEEP_NL = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/g;
const CTRL_ALL = /[\u0000-\u001f\u007f-\u009f]/g;

export const sanitizeNote = (s: string): string => s.replace(CTRL_KEEP_NL, '');
/** The label is shown in the import history only; it never touches the filesystem. */
export const sanitizeLabel = (s: unknown): string => {
  const out = typeof s === 'string' ? s.replace(CTRL_ALL, '').replace(/[\\/]/g, '').trim().slice(0, 80) : '';
  return out || 'upload';
};

const empty = (): StoreFile => ({ version: 1, events: [], decisions: {}, imports: [] });
const isStoreFile = (v: unknown): v is StoreFile => {
  const o = v as StoreFile | null;
  return !!o && typeof o === 'object' && o.version === 1 && Array.isArray(o.events) && !!o.decisions && typeof o.decisions === 'object' && Array.isArray(o.imports);
};

export class InvestigateStore {
  private readonly file: string;
  private tail: Promise<unknown> = Promise.resolve();

  constructor(private readonly dir: string) {
    this.file = path.join(dir, FILE);
  }

  /** Reads fresh from disk each time so a new instance (or process) sees what was saved. */
  private async load(): Promise<StoreFile> {
    let raw: string;
    try {
      raw = await readFile(this.file, 'utf8');
    } catch {
      return empty();
    }
    try {
      const v: unknown = JSON.parse(raw);
      if (isStoreFile(v)) return v;
    } catch {
      // fall through to quarantine
    }
    // Keep the unreadable file for the user instead of deleting it.
    await rename(this.file, `${this.file}.bak-${Date.now()}`).catch(() => {});
    return empty();
  }

  private async save(data: StoreFile): Promise<void> {
    await mkdir(this.dir, { recursive: true });
    const tmp = path.join(this.dir, `.${FILE}.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2)}.tmp`);
    try {
      await writeFile(tmp, JSON.stringify(data), 'utf8');
      await rename(tmp, this.file);
    } catch (e) {
      await rm(tmp, { force: true }).catch(() => {});
      throw e;
    }
  }

  /** Serializes read-modify-write cycles so concurrent requests cannot lose updates. */
  private mutate<T>(fn: (d: StoreFile) => T): Promise<T> {
    const run = this.tail.then(async () => {
      const d = await this.load();
      const out = fn(d);
      await this.save(d);
      return out;
    });
    this.tail = run.catch(() => {});
    return run;
  }

  private read<T>(fn: (d: StoreFile) => T): Promise<T> {
    const run = this.tail.then(async () => fn(await this.load()));
    this.tail = run.catch(() => {});
    return run;
  }

  importText(text: string, label?: string): Promise<{ report: ImportReport; label: string }> {
    const name = sanitizeLabel(label);
    return this.mutate((d) => {
      const { events, report } = parseAuthJsonl(text, { existingIds: d.events.map((e) => e.id) });
      d.events = [...d.events, ...events].sort(compareEvents).slice(-MAX_STORED_EVENTS);
      d.imports = [...d.imports, { at: new Date().toISOString(), label: name, total: report.total, accepted: report.accepted, rejected: report.rejected, duplicates: report.duplicates }].slice(-MAX_IMPORTS);
      return { report, label: name };
    });
  }

  private static queue(d: StoreFile): Queue {
    const r = investigate(d.events);
    const incidents = r.incidents.map((i) => ({ ...i, decision: d.decisions[i.id] ?? { status: 'New' as const, note: '', updatedAt: '' } }));
    return { incidents, imports: d.imports, stats: r.stats, config: r.config, eventCount: d.events.length };
  }

  getQueue(): Promise<Queue> {
    return this.read((d) => InvestigateStore.queue(d));
  }

  getIncident(id: string): Promise<IncidentDetail | null> {
    return this.read((d) => {
      const incident = InvestigateStore.queue(d).incidents.find((i) => i.id === id);
      if (!incident) return null;
      const wanted = new Set(incident.eventIds);
      return { incident, timeline: d.events.filter((e) => wanted.has(e.id)) };
    });
  }

  setDecision(id: string, input: { status: DecisionStatus; note: string }): Promise<Decision> {
    if (!STATUSES.includes(input?.status)) return Promise.reject(new StoreError(`status must be one of ${STATUSES.join(', ')}`, 'invalid'));
    if (typeof input.note !== 'string' || input.note.length > MAX_NOTE_CHARS) return Promise.reject(new StoreError(`note must be a string of at most ${MAX_NOTE_CHARS} characters`, 'invalid'));
    const decision: Decision = { status: input.status, note: sanitizeNote(input.note), updatedAt: new Date().toISOString() };
    return this.mutate((d) => {
      if (!InvestigateStore.queue(d).incidents.some((i) => i.id === id)) throw new StoreError('Incident not found', 'not-found');
      d.decisions[id] = decision;
      return decision;
    });
  }

  reset(): Promise<void> {
    return this.mutate((d) => {
      Object.assign(d, empty());
    });
  }
}

const instances = new Map<string, InvestigateStore>();
/** The path is fixed by the environment, never by request input. */
export function getStore(): InvestigateStore {
  const dir = path.resolve(process.env.LOGSENTINEL_DATA_DIR || path.join(process.cwd(), '.data'));
  let s = instances.get(dir);
  if (!s) instances.set(dir, (s = new InvestigateStore(dir)));
  return s;
}
