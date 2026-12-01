import type { AnalystRecord } from '@/lib/investigation/types';

/** Last confirmed outcome per case, kept apart from the records and holding no note text. */
export const SAVE_OUTCOMES_KEY = 'logsentinel.saveOutcomes.v1';

const REFUSAL_REASONS = {
  400: 'it rejected the record as invalid',
  413: 'the record is too large',
  429: 'too many saves, try again shortly',
  500: 'server error',
  503: 'workspace limit reached or server unavailable',
} as const;

export type RefusedStatus = keyof typeof REFUSAL_REASONS;

export const isRefusedStatus = (status: number): status is RefusedStatus => status in REFUSAL_REASONS;

/** Honest scope of held text: nothing stores it, so a reload loses it. */
export const HELD_UNTIL_RELOAD = 'Your text is kept on this page until you reload or close it.';

/** `short` sits beside a save time; it is null when nothing acknowledged the save. */
interface OutcomeCopy {
  text: string;
  short: string | null;
  retry: boolean;
}

const browserOnly = (text: string, short: string, retry = false): OutcomeCopy => ({
  text,
  short: `in this browser; ${short}`,
  retry,
});

const refused = (status: RefusedStatus, retry: boolean): OutcomeCopy =>
  browserOnly(`Saved in this browser. The server did not save it: ${REFUSAL_REASONS[status]}.`, 'server did not save it', retry);

const OUTCOMES = {
  saved: { text: 'Saved on server', short: 'on server', retry: false },
  'saved-server-only': {
    text: 'Saved on server. This browser could not keep a copy.',
    short: 'on server; this browser could not keep a copy',
    retry: false,
  },
  'server-memory': browserOnly(
    'Saved in this browser. The server could not save it to disk; it received the note and may keep a temporary copy.',
    'server could not save to disk',
  ),
  'server-off': browserOnly(
    'Saved in this browser. Server storage is off: the note was sent to the server but not stored.',
    'server storage off',
  ),
  unconfirmed: browserOnly('Saved in this browser; server save unconfirmed.', 'server save unconfirmed', true),
  'refused-400': refused(400, false),
  'refused-413': refused(413, false),
  'refused-429': refused(429, true),
  'refused-500': refused(500, true),
  'refused-503': refused(503, true),
  unrecorded: browserOnly('Saved in this browser; server status not recorded.', 'server status not recorded'),
  // Claims neither storage: this browser lacks the version, and a GET may come from the server's temporary memory
  'server-copy': {
    text: 'Loaded from the server; this browser has no copy of this version.',
    short: 'loaded from the server; no browser copy of this version',
    retry: false,
  },
  failed: { text: `No save confirmed. ${HELD_UNTIL_RELOAD}`, short: null, retry: true },
  conflict: { text: `Not saved: a newer version of this note exists. ${HELD_UNTIL_RELOAD}`, short: null, retry: true },
} satisfies Record<string, OutcomeCopy>;

export type SaveState = keyof typeof OUTCOMES;
export type RecordSaveState = SaveState | 'saving';

export const outcomeText = (state: RecordSaveState): string => (state === 'saving' ? 'Saving...' : OUTCOMES[state].text);

export const canRetry = (state: RecordSaveState): boolean => state !== 'saving' && OUTCOMES[state].retry;

/** Where a save landed, for text beside a save time. While saving, nothing is claimed beyond an unconfirmed server. */
export const savedWhere = (state: RecordSaveState): string | null =>
  state === 'saving' ? 'server save unconfirmed' : OUTCOMES[state].short;

export interface VersionedState {
  state: RecordSaveState;
  /** The record version this state belongs to. */
  updatedAt: string;
}

export function parseStoredOutcomes(raw: string | null): Record<string, VersionedState> {
  try {
    const parsed: unknown = JSON.parse(raw ?? '{}');
    if (!parsed || typeof parsed !== 'object') return {};
    return Object.fromEntries(
      Object.entries(parsed as Record<string, VersionedState>).filter(
        ([, v]) => typeof v?.updatedAt === 'string' && Object.hasOwn(OUTCOMES, v.state),
      ),
    );
  } catch {
    return {};
  }
}

export function readStoredOutcomes(): Record<string, VersionedState> {
  try {
    return parseStoredOutcomes(window.localStorage.getItem(SAVE_OUTCOMES_KEY));
  } catch {
    return {};
  }
}

export function writeStoredOutcome(caseKey: string, outcome: VersionedState): void {
  try {
    window.localStorage.setItem(SAVE_OUTCOMES_KEY, JSON.stringify({ ...readStoredOutcomes(), [caseKey]: outcome }));
  } catch {
    // A missing entry reads as "server status not recorded", which claims nothing
  }
}

/**
 * One state per record, taken only from an entry for that exact version: this visit's first, then the stored one.
 * Without an entry, the browser is claimed only if its copy (`local`) is that version.
 */
export function resolveSaveStates(
  records: Record<string, AnalystRecord>,
  session: Record<string, VersionedState>,
  stored: Record<string, VersionedState>,
  local: Record<string, AnalystRecord>,
): Record<string, RecordSaveState> {
  return Object.fromEntries(
    Object.entries(records).map(([key, record]) => {
      const match = [session[key], stored[key]].find((o) => o?.updatedAt === record.updatedAt);
      return [key, match?.state ?? (local[key]?.updatedAt === record.updatedAt ? 'unrecorded' : 'server-copy')];
    }),
  );
}
