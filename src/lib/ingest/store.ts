import { createClient } from '@supabase/supabase-js';
import type { DetectionEvent } from '../detection/types';
import type { IngestEvent, IngestFeedResponse, IngestSource } from './types';

const MAX_MEMORY_EVENTS = 500;
const MAX_RAW_CHARS = 2000;

export interface IngestStore {
  push(events: DetectionEvent[], source: IngestSource): Promise<number[]>;
  since(cursor: number, limit?: number): Promise<IngestFeedResponse>;
  /** Newest cursor with no events, so a new client starts from "now" instead of replaying history. */
  latest(): Promise<IngestFeedResponse>;
  /** Backend that served the most recent call (differs from the configured one after a Supabase fallback). */
  lastBackend: 'supabase' | 'memory';
}

let buffer: IngestEvent[] = [];
let nextSeq = 1;

export function resetMemoryIngestStore(): void {
  buffer = [];
  nextSeq = 1;
}

const capRaw = (e: DetectionEvent): DetectionEvent => (e.log.raw.length > MAX_RAW_CHARS ? { ...e, log: { ...e.log, raw: e.log.raw.slice(0, MAX_RAW_CHARS) } } : e);

function memPush(events: DetectionEvent[], source: IngestSource): number[] {
  const receivedAt = new Date().toISOString();
  const seqs = events.map((e) => {
    const seq = nextSeq++;
    buffer.push({ seq, receivedAt, source, event: capRaw(e) });
    return seq;
  });
  if (buffer.length > MAX_MEMORY_EVENTS) buffer = buffer.slice(-MAX_MEMORY_EVENTS);
  return seqs;
}

function memSince(cursor: number, limit: number): IngestFeedResponse {
  const events = buffer.filter((e) => e.seq > cursor).slice(0, limit);
  return { events, cursor: events.length ? events[events.length - 1].seq : cursor, store: 'memory' };
}

const memLatest = (): IngestFeedResponse => ({ events: [], cursor: buffer.length ? buffer[buffer.length - 1].seq : 0, store: 'memory' });

interface Row {
  seq: number;
  received_at: string;
  source: IngestSource;
  event: DetectionEvent;
}

export function getIngestStore(): IngestStore {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
  const key = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
  const db = url && key ? createClient(url, key, { auth: { persistSession: false } }) : null;
  const store: IngestStore = {
    lastBackend: db ? 'supabase' : 'memory',
    async push(events, source) {
      if (db) {
        try {
          const { data, error } = await db.from('ingest_events').insert(events.map((e) => ({ source, event: capRaw(e) }))).select('seq');
          if (!error && data) {
            store.lastBackend = 'supabase';
            return (data as { seq: number }[]).map((r) => Number(r.seq));
          }
        } catch {
          // fall through to memory
        }
      }
      store.lastBackend = 'memory';
      return memPush(events, source);
    },
    async since(cursor, limit = 100) {
      if (db) {
        try {
          const { data, error } = await db.from('ingest_events').select('seq, received_at, source, event').gt('seq', cursor).order('seq', { ascending: true }).limit(limit);
          if (!error && data) {
            const events = (data as Row[]).map((r) => ({ seq: Number(r.seq), receivedAt: r.received_at, source: r.source, event: r.event }));
            store.lastBackend = 'supabase';
            return { events, cursor: events.length ? events[events.length - 1].seq : cursor, store: 'supabase' as const };
          }
        } catch {
          // fall through to memory
        }
      }
      store.lastBackend = 'memory';
      return memSince(cursor, limit);
    },
    async latest() {
      if (db) {
        try {
          const { data, error } = await db.from('ingest_events').select('seq').order('seq', { ascending: false }).limit(1);
          if (!error && data) {
            store.lastBackend = 'supabase';
            return { events: [], cursor: data.length ? Number((data[0] as { seq: number }).seq) : 0, store: 'supabase' as const };
          }
        } catch {
          // fall through to memory
        }
      }
      store.lastBackend = 'memory';
      return memLatest();
    },
  };
  return store;
}
