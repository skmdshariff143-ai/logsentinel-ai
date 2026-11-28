import type { DetectionEvent } from '../detection/types';

export type IngestSource = 'live-feed' | 'webhook';

export interface IngestEvent {
  seq: number;
  receivedAt: string;
  source: IngestSource;
  event: DetectionEvent;
}

export interface IngestPostResponse {
  events: DetectionEvent[];
  latencyMs: number;
  stored: 'supabase' | 'memory' | 'none';
}

export interface IngestFeedResponse {
  events: IngestEvent[];
  cursor: number;
  store: 'supabase' | 'memory';
}
