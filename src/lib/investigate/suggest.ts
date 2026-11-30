import type { Incident } from './types';

/** Deterministic next step for a junior analyst. Wording stays hedged: a rule hit is a lead, not proof. */
export function suggestedCheck(inc: Pick<Incident, 'successLinks' | 'entities'>): string {
  const link = inc.successLinks[0];
  if (link) {
    return `Check the successful login for ${link.user} from ${link.srcIp ?? 'an unknown address'}: confirm with the user that it was them, review the session activity, and consider resetting credentials if it was not. Misuse of this account is possible, but nothing here proves it.`;
  }
  const who = inc.entities.sources.length ? `the source ${inc.entities.sources.join(', ')}` : 'the source';
  return `Check whether ${who} is a known network (office, VPN, scanner) and whether the user was simply locked out or mistyping a password. No successful login followed the failures, so this is possibly a blocked attempt.`;
}
