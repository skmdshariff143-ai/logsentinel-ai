import { describe, expect, it } from 'vitest';
import { EVENT_ID_SCAN, MAX_LINES, formatEventId, isEventId } from '../eventId';

describe('event id contract', () => {
  it('formats 4 digits up to 9999 and 5 digits beyond', () => {
    expect(formatEventId(1)).toBe('EVT-0001');
    expect(formatEventId(9999)).toBe('EVT-9999');
    expect(formatEventId(10000)).toBe('EVT-10000');
    expect(formatEventId(20000)).toBe('EVT-20000');
    expect(formatEventId(0)).toBe('EVT-0001');
  });

  it('MAX_LINES is 20000', () => {
    expect(MAX_LINES).toBe(20_000);
  });

  it.each(['EVT-0001', 'EVT-9999', 'EVT-10000', 'EVT-20000'])('accepts %s', (id) => {
    expect(isEventId(id)).toBe(true);
  });

  it.each(['EVT-20001', 'EVT-00001', 'EVT-0000', 'EVT-00000', 'EVT-123', 'EVT-1', 'evt-0001', 'EVT-0001x', ' EVT-0001', 'EVT-123456', 7, null])(
    'rejects %j',
    (id) => {
      expect(isEventId(id)).toBe(false);
    },
  );

  it('scan regex finds every well-formed or malformed EVT token in text', () => {
    expect('see EVT-0001, EVT-10000 and EVT-00001.'.match(EVENT_ID_SCAN)).toEqual(['EVT-0001', 'EVT-10000', 'EVT-00001']);
  });
});
