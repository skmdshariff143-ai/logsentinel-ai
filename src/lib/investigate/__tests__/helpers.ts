import type { AuthEvent, Outcome } from '../types';

export const T0 = Date.UTC(2026, 2, 2, 9, 0, 0);
export const MIN = 60_000;

let seq = 0;
export function ev(offsetMs: number, user: string, srcIp: string | null, outcome: Outcome, id?: string, base = T0): AuthEvent {
  const tsMs = base + offsetMs;
  const n = ++seq;
  return { id: id ?? `e${String(n).padStart(6, '0')}`, ts: new Date(tsMs).toISOString(), tsMs, user, srcIp, outcome, lineNo: n };
}
export const fail = (offsetMs: number, user: string, ip: string | null = '198.51.100.7', base = T0) => ev(offsetMs, user, ip, 'failure', undefined, base);
export const ok = (offsetMs: number, user: string, ip: string | null = '198.51.100.7', base = T0) => ev(offsetMs, user, ip, 'success', undefined, base);
