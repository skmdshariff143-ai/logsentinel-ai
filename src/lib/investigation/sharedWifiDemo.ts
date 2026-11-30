import { formatDurationLong } from './builder';
import { SSH_LINK_MIN_FAILURES, sortLoginLinks } from './loginLinks';
import type { InvestigationBuildResult, InvestigationCase, InvestigationEvent, LoginLink, RuleEvidence } from './types';

export type DemoSideId = 'same-account' | 'shared-ip';

export const SHARED_WIFI_DEMO_SIDES: { id: DemoSideId; label: string; short: string; file: string }[] = [
  { id: 'same-account', label: 'Shared Wi-Fi demo: same account', short: 'same account', file: 'same-account.log' },
  { id: 'shared-ip', label: 'Shared Wi-Fi demo: shared IP', short: 'shared IP', file: 'shared-ip.log' },
];

const STATUS_WORDS: Record<LoginLink['status'], string> = { linked: 'linked', uncertain: 'uncertain', 'not-linked': 'not linked' };
const sideInfo = (id: DemoSideId) => SHARED_WIFI_DEMO_SIDES.find((s) => s.id === id)!;

/** Screen-reader summary built from the computed statuses, never from fixed outcomes. */
export function comparisonAnnouncement(views: SharedWifiSideView[]): string {
  return `Shared Wi-Fi comparison loaded: ${views.map((v) => `${sideInfo(v.side).short} ${STATUS_WORDS[v.link.status]}`).join(', ')}`;
}

export function citationAnnouncement(eventId: string, view: SharedWifiSideView): string {
  return `Showing ${eventId} in ${sideInfo(view.side).label}, case ${view.incident.sourceIp}`;
}

/** The two fields of a failed attempt that decide whether it can be tied to a login. */
export interface FailureFacts {
  username: string | null;
  timestamp: string | null;
}

/** How long before the login the earliest and latest failure from the same source came. */
export interface FailureTiming {
  sinceFirst: number;
  sinceLast: number;
  /** Account named on the latest failure, null when it has no username. */
  lastFailureFor: string | null;
}

export interface SharedWifiSideView {
  side: DemoSideId;
  incident: InvestigationCase;
  link: LoginLink;
  failureAccounts: string[];
  explanation: string;
  timing: FailureTiming | null;
  reviewRules: RuleEvidence[];
}

// SSH-003 is the source-only "login after failures" signal that the account + window check replaces,
// so the review box keeps only the failure rules that still merit attention on their own.
const LINK_RULE_ID = 'SSH-003';

const isFailure = (e: InvestigationEvent): boolean => e.sshEvent === 'failed_password' || e.sshEvent === 'invalid_user';

/** Failures from the login's source that precede it; for a linked login only the account's failures inside the window. */
function failureTiming(link: LoginLink, events: InvestigationEvent[]): FailureTiming | null {
  const loginMs = link.successAt ? Date.parse(link.successAt) : NaN;
  if (Number.isNaN(loginMs)) return null;
  const prior = events
    .filter((e) => isFailure(e) && e.ip === link.sourceIp && e.timestamp)
    .map((e) => ({ e, t: Date.parse(e.timestamp as string) }))
    .filter(({ e, t }) => t <= loginMs && (link.status !== 'linked' || (e.username === link.account && (loginMs - t) / 1000 <= link.windowSeconds)))
    .sort((a, b) => a.t - b.t || a.e.lineNo - b.e.lineNo);
  if (prior.length === 0) return null;
  const last = prior[prior.length - 1];
  return {
    sinceFirst: Math.round((loginMs - prior[0].t) / 1000),
    sinceLast: Math.round((loginMs - last.t) / 1000),
    lastFailureFor: last.e.username,
  };
}

const plural = (n: number, w: string): string => `${n} ${w}${n === 1 ? '' : 's'}`;

function uncertainReason(link: LoginLink, failures: FailureFacts[]): string {
  const id = link.successEventId;
  if (!link.account) return `The login ${id} has no username, so it cannot be matched to the failed attempts from ${link.sourceIp}. The link is uncertain.`;
  if (!link.successAt) return `The login ${id} has no readable timestamp, so its order and time window cannot be checked. The link is uncertain.`;
  const noTime = failures.filter((f) => !f.timestamp).length;
  if (noTime > 0) return `${plural(noTime, 'failed attempt')} for ${link.account} from ${link.sourceIp} ${noTime === 1 ? 'has' : 'have'} no readable timestamp, so ${noTime === 1 ? 'it' : 'they'} cannot be placed before the login. The link is uncertain.`;
  const noUser = failures.filter((f) => !f.username).length;
  if (noUser > 0) return `${plural(noUser, 'failed attempt')} from ${link.sourceIp} ${noUser === 1 ? 'has' : 'have'} no username, so ${noUser === 1 ? 'it' : 'they'} cannot be tied to ${link.account}. The link is uncertain.`;
  return `Not enough information to decide. The link is uncertain. ${link.observed}`;
}

/** One visitor-facing sentence built only from the computed link; no names or counts are fixed in code. */
export function explainLoginLink(link: LoginLink, failures: FailureFacts[], timing: FailureTiming | null): string {
  const account = link.account ?? 'an unknown account';
  const window = `window of ${formatDurationLong(link.windowSeconds)}`;
  if (link.status === 'linked') {
    const first = formatDurationLong(link.elapsedSeconds);
    const sinceLast = timing ? ` and ${formatDurationLong(timing.sinceLast)} after the last failure` : '';
    return `${account} failed ${plural(link.failureCount, 'time')} from ${link.sourceIp}, then logged in as ${account} from the same address ${first} after the first failure${sinceLast}, inside the ${window}, so the login is linked to the failures.`;
  }
  if (link.status === 'uncertain') return uncertainReason(link, failures);
  const failedAccounts = [...new Set(failures.map((f) => f.username).filter((u): u is string => Boolean(u)))];
  if (link.failureCount === 0) return `No failed attempt for ${account} from ${link.sourceIp} came before the login, so there is nothing to link it to.`;
  if (!failedAccounts.includes(account)) {
    const gap = timing ? ` The last failure${timing.lastFailureFor ? `, for ${timing.lastFailureFor},` : ''} came ${formatDurationLong(timing.sinceLast)} before the login.` : '';
    return `The failures were for ${failedAccounts.join(', ')} but the successful login was for ${account}.${gap} Sharing an IP address is not enough, so the login is not linked.`;
  }
  if (link.elapsedSeconds !== null && link.elapsedSeconds > link.windowSeconds) {
    return `The most recent failure for ${account} came ${formatDurationLong(link.elapsedSeconds)} before the login, outside the ${window}, so the login is not linked.`;
  }
  return `Only ${plural(link.failureCount, 'failure')} for ${account} fell inside the ${window}, and ${SSH_LINK_MIN_FAILURES} are needed, so the login is not linked.`;
}

/** Picks the case holding the login-versus-failure relationship and prepares everything the side needs to render. */
export function describeSharedWifiSide(side: DemoSideId, build: InvestigationBuildResult): SharedWifiSideView | null {
  // Show the most decisive relationship in the log: linked before uncertain before not linked.
  const rank: Record<LoginLink['status'], number> = { linked: 0, uncertain: 1, 'not-linked': 2 };
  const best = build.allCases
    .filter((c) => c.loginLinks.length > 0)
    .map((c) => ({ incident: c, link: sortLoginLinks(c.loginLinks)[0] }))
    .sort((a, b) => rank[a.link.status] - rank[b.link.status])[0];
  if (!best) return null;
  const { incident, link } = best;
  const cited = new Set(link.failureEventIds);
  const failures = incident.events
    .filter((e) => cited.has(e.eventId))
    .map((e) => ({ username: e.username, timestamp: e.timestamp }));
  const failureAccounts = [...new Set(failures.map((f) => f.username).filter((u): u is string => Boolean(u)))];
  const timing = failureTiming(link, incident.events);
  return {
    side,
    incident,
    link,
    failureAccounts,
    explanation: explainLoginLink(link, failures, timing),
    timing,
    reviewRules: incident.rules.filter((r) => r.ruleId !== LINK_RULE_ID),
  };
}
