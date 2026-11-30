import { SSH_LINK_WINDOW_MS } from '@/lib/detection/ruleEngine';
import type { InvestigationEvent, LoginLink, LoginLinkStatus } from './types';

export type LoginLinkEvent = Pick<InvestigationEvent, 'eventId' | 'lineNo' | 'timestamp' | 'ip' | 'username' | 'sshEvent'>;

/** A success is "after repeated failures" only when at least this many same-account failures precede it inside the window. */
export const SSH_LINK_MIN_FAILURES = 2;

const WINDOW_SECONDS = SSH_LINK_WINDOW_MS / 1000;
const MAX_OTHER_ACCOUNT_IDS = 20;
export const MAX_FAILURE_EVENT_IDS = 50;

interface Item {
  e: LoginLinkEvent;
  t: number;
  user: string | null;
}

const at = (iso: string): string => `${iso.slice(0, 10)} ${iso.slice(11, 19)} UTC`;
const plural = (n: number, w: string): string => `${n} ${w}${n === 1 ? '' : 's'}`;
// `ids` may be a capped prefix of the real list; `total` is the true count so "+N more" stays correct.
const idList = (ids: string[], total = ids.length): string => (total > 3 ? `${ids.slice(0, 3).join(', ')}, +${total - 3} more` : ids.join(', '));
const before = (a: Item, b: Item): boolean => a.t < b.t || (a.t === b.t && a.e.lineNo < b.e.lineNo);
const byTime = (a: Item, b: Item): number => (a.t === b.t ? a.e.lineNo - b.e.lineNo : a.t - b.t);
const idsOf = (items: Item[]): string[] => items.map((f) => f.e.eventId);
/** The most recent `MAX_FAILURE_EVENT_IDS` event ids of items[lo, hi). */
const recentIds = (items: Item[], lo: number, hi: number): string[] => idsOf(items.slice(Math.max(lo, hi - MAX_FAILURE_EVENT_IDS), hi));

/** First index in `items` where `pred` is true; `pred` must be false then true along the array. */
function firstIndex(items: Item[], pred: (f: Item) => boolean): number {
  let lo = 0;
  let hi = items.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (pred(items[mid])) hi = mid;
    else lo = mid + 1;
  }
  return lo;
}

interface AccountFailures {
  timed: Item[];
  untimed: Item[];
}

/**
 * Relates each accepted SSH login to earlier failures from the same source IP for the SAME account, ordered by parsed
 * timestamps (line number only breaks ties). Accepted logins from a source with no failures at all are skipped: there is
 * nothing to relate. Failures with no username or timestamp make the result 'uncertain' only when they could change it.
 * Failures are grouped per (source, account) and sorted once, so each success costs O(log F). A link stores at most
 * MAX_FAILURE_EVENT_IDS failure ids (the most recent in the window); failureCount and the sentence keep the true count.
 */
export function computeLoginLinks(events: LoginLinkEvent[]): LoginLink[] {
  const bySource = new Map<string, { fails: Item[]; accepts: Item[] }>();
  for (const e of events) {
    const isFail = e.sshEvent === 'failed_password' || e.sshEvent === 'invalid_user';
    if (!e.ip || (!isFail && e.sshEvent !== 'accepted')) continue;
    const item: Item = { e, t: e.timestamp ? Date.parse(e.timestamp) : NaN, user: e.username?.trim() || null };
    let src = bySource.get(e.ip);
    if (!src) bySource.set(e.ip, (src = { fails: [], accepts: [] }));
    (isFail ? src.fails : src.accepts).push(item);
  }

  const links: LoginLink[] = [];
  for (const [ip, { fails, accepts }] of bySource) {
    if (fails.length === 0) continue;
    const byAccount = new Map<string, AccountFailures>();
    const anonymous: Item[] = [];
    const named: Item[] = [];
    for (const f of fails) {
      if (!f.user) {
        anonymous.push(f);
        continue;
      }
      named.push(f);
      let acct = byAccount.get(f.user);
      if (!acct) byAccount.set(f.user, (acct = { timed: [], untimed: [] }));
      (Number.isNaN(f.t) ? acct.untimed : acct.timed).push(f);
    }
    for (const acct of byAccount.values()) acct.timed.sort(byTime);
    const otherNames = [...byAccount.keys()];
    const otherIds = idsOf(named.slice(0, MAX_OTHER_ACCOUNT_IDS));
    const anonymousIds = idsOf(anonymous.slice(0, MAX_OTHER_ACCOUNT_IDS));

    for (const s of accepts) {
      const make = (status: LoginLinkStatus, observed: string, extra: Partial<LoginLink> = {}): void => {
        links.push({
          status,
          account: s.user,
          sourceIp: ip,
          failureEventIds: [],
          failureCount: 0,
          successEventId: s.e.eventId,
          firstFailureAt: null,
          successAt: Number.isNaN(s.t) ? null : s.e.timestamp,
          elapsedSeconds: null,
          windowSeconds: WINDOW_SECONDS,
          observed,
          ...extra,
        });
      };
      const id = s.e.eventId;
      if (!s.user) {
        make('uncertain', `Uncertain: accepted login ${id} has no username, so it cannot be matched to the ${plural(fails.length, 'failed attempt')} from ${ip}.`);
        continue;
      }
      if (Number.isNaN(s.t)) {
        make('uncertain', `Uncertain: accepted login ${id} has no parseable timestamp, so its order and window against the ${plural(fails.length, 'failed attempt')} from ${ip} cannot be established.`);
        continue;
      }

      const acct = byAccount.get(s.user);
      const timed = acct?.timed ?? [];
      const untimed = acct?.untimed ?? [];
      const priorEnd = firstIndex(timed, (f) => !before(f, s));
      const windowStart = firstIndex(timed, (f) => (s.t - f.t) / 1000 <= WINDOW_SECONDS);
      const inWindowCount = Math.max(0, priorEnd - windowStart);

      if (inWindowCount >= SSH_LINK_MIN_FAILURES) {
        const first = timed[windowStart];
        const last = timed[priorEnd - 1];
        const elapsed = Math.round((s.t - first.t) / 1000);
        const sinceLast = Math.round((s.t - last.t) / 1000);
        const ids = recentIds(timed, windowStart, priorEnd);
        make(
          'linked',
          `Linked: ${plural(inWindowCount, 'failed attempt')} for ${s.user} from ${ip} (${idList(ids, inWindowCount)}) between ${at(first.e.timestamp!)} and ${at(last.e.timestamp!)}, then an accepted login for the same account and source at ${at(s.e.timestamp!)} (${id}), ${elapsed}s after the first failure and ${sinceLast}s after the last failure, inside the ${WINDOW_SECONDS}s window.`,
          { failureEventIds: ids, failureCount: inWindowCount, firstFailureAt: first.e.timestamp, elapsedSeconds: elapsed },
        );
        continue;
      }

      if (untimed.length > 0 && inWindowCount + untimed.length >= SSH_LINK_MIN_FAILURES) {
        make(
          'uncertain',
          `Uncertain: ${idList(idsOf(untimed.slice(0, 3)), untimed.length)} ${untimed.length === 1 ? 'has' : 'have'} no parseable timestamp (${plural(untimed.length, 'failed attempt')} for ${s.user} from ${ip}), so ${untimed.length === 1 ? 'it' : 'they'} cannot be placed before login ${id}; only ${plural(inWindowCount, 'timed failure')} ${inWindowCount === 1 ? 'falls' : 'fall'} inside the ${WINDOW_SECONDS}s window.`,
          {
            failureEventIds: [...idsOf(untimed.slice(0, MAX_FAILURE_EVENT_IDS - inWindowCount)), ...recentIds(timed, windowStart, priorEnd)],
            failureCount: inWindowCount + untimed.length,
          },
        );
        continue;
      }
      if (anonymous.length > 0 && inWindowCount + anonymous.length >= SSH_LINK_MIN_FAILURES) {
        make(
          'uncertain',
          `Uncertain: ${plural(anonymous.length, 'failed attempt')} from ${ip} ${anonymous.length === 1 ? 'has' : 'have'} no username (${idList(anonymousIds, anonymous.length)}), so they cannot be tied to ${s.user} for login ${id}.`,
          { failureEventIds: anonymousIds, failureCount: anonymous.length },
        );
        continue;
      }

      if (!acct) {
        if (otherNames.length > 0) {
          let lastOther: Item | undefined;
          for (const { timed: t } of byAccount.values()) {
            const prior = t[firstIndex(t, (f) => !before(f, s)) - 1];
            if (prior && (!lastOther || byTime(prior, lastOther) > 0)) lastOther = prior;
          }
          const lastClause = lastOther ? `; the last of them, for ${lastOther.user}, came ${Math.round((s.t - lastOther.t) / 1000)}s before the login` : '';
          make(
            'not-linked',
            `Not linked: different accounts. Failed attempts from ${ip} were for ${otherNames.slice(0, 3).join(', ')}${otherNames.length > 3 ? ', ...' : ''} (${plural(named.length, 'attempt')}); login ${id} is for ${s.user}${lastClause}.`,
            { failureEventIds: otherIds, failureCount: named.length },
          );
        } else {
          make('not-linked', `Not linked: no failed attempt for ${s.user} from ${ip} precedes login ${id}.`);
        }
      } else if (priorEnd === 0) {
        make('not-linked', `Not linked: no failed attempt for ${s.user} from ${ip} precedes login ${id} by timestamp.`);
      } else if (inWindowCount === 0) {
        const last = timed[priorEnd - 1];
        const gap = Math.round((s.t - last.t) / 1000);
        make(
          'not-linked',
          `Not linked: the most recent failed attempt for ${s.user} from ${ip} (${last.e.eventId}) was ${gap}s before login ${id}, outside the ${WINDOW_SECONDS}s window.`,
          { failureEventIds: [last.e.eventId], failureCount: 1, firstFailureAt: last.e.timestamp, elapsedSeconds: gap },
        );
      } else {
        const first = timed[windowStart];
        const ids = recentIds(timed, windowStart, priorEnd);
        make(
          'not-linked',
          `Not linked: only ${plural(inWindowCount, 'failed attempt')} for ${s.user} from ${ip} (${idList(ids, inWindowCount)}) fell inside the ${WINDOW_SECONDS}s window before login ${id}; ${SSH_LINK_MIN_FAILURES} are required.`,
          { failureEventIds: ids, failureCount: inWindowCount, firstFailureAt: first.e.timestamp, elapsedSeconds: Math.round((s.t - first.t) / 1000) },
        );
      }
    }
  }
  return links;
}

const STATUS_ORDER: Record<LoginLinkStatus, number> = { linked: 0, uncertain: 1, 'not-linked': 2 };

/** Linked first, then uncertain, then not linked; stable within a status. */
export function sortLoginLinks(links: LoginLink[]): LoginLink[] {
  return [...links].sort((a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status]);
}

/** The one sentence list every surface (UI, brief, comparison, export) shows for a case's relationships. */
export function loginLinkSentences(links: LoginLink[], max = 5): string[] {
  return sortLoginLinks(links)
    .slice(0, max)
    .map((l) => l.observed);
}

/** Missing-evidence lines naming exactly what stops each 'uncertain' link from being reliable; shared by the local brief and the export. */
export function uncertainLinkGaps(links: Pick<LoginLink, 'status' | 'observed' | 'successEventId'>[]): string[] {
  return links
    .filter((l) => l.status === 'uncertain')
    .map((l) => l.observed.replace(/^Uncertain: /, `No reliable link for ${l.successEventId}: `));
}

export function linkedLogins(links: LoginLink[]): LoginLink[] {
  return links.filter((l) => l.status === 'linked');
}
