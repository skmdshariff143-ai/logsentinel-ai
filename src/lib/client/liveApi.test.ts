import { describe, it, expect } from 'vitest';
import { validFeed as validate } from './liveApi';
import type { IngestFeedResponse } from '../ingest/types';

// rows come from the network, so tests feed deliberately malformed shapes
const validFeed = (f: unknown) => validate(f as IngestFeedResponse);

const ev = (over: Record<string, unknown> = {}) => ({
  seq: 1,
  receivedAt: 'x',
  source: 'webhook',
  event: { id: 1, severity: 'High', category: 'SQL Injection', riskScore: 80, isThreat: true, log: { raw: 'a' }, ...over },
});

describe('validFeed', () => {
  it('keeps well-formed rows', () => {
    expect(validFeed({ events: [ev()], cursor: 1, store: 'memory' }).events).toHaveLength(1);
  });
  it.each([[{ severity: 'Bogus' }], [{ riskScore: 'hi' }], [{ log: null }], [{ log: undefined }]])('drops row with %j', (o) => {
    expect(validFeed({ events: [ev(o), ev()], cursor: 2, store: 'memory' }).events).toHaveLength(1);
  });
  it('drops null rows and null events', () => {
    expect(validFeed({ events: [null, { seq: 1, event: null }], cursor: 1, store: 'memory' }).events).toHaveLength(0);
  });
});
