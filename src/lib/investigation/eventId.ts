export const MAX_LINES = 20_000;

export function formatEventId(lineNo: number): string {
  return `EVT-${String(Math.max(1, Math.floor(lineNo))).padStart(4, '0')}`;
}

/** Well-formed means canonical: EVT- plus 4 digits (1..9999) or 5 digits (10000..MAX_LINES). */
export function isEventId(value: unknown): value is string {
  if (typeof value !== 'string' || !/^EVT-\d{4,5}$/.test(value)) return false;
  const n = Number(value.slice(4));
  return n >= 1 && n <= MAX_LINES && formatEventId(n) === value;
}

/** Scans text for EVT tokens of any digit count so malformed ones can be rejected by the caller. Use with String.match only. */
export const EVENT_ID_SCAN = /\bEVT-\d+\b/g;

/** Whole-token form of EVENT_ID_SCAN: any EVT-<digits> string, valid or not, so callers can reject it explicitly. */
export const EVENT_ID_TOKEN = /^EVT-\d+$/;
