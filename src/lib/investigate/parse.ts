import { hash53 } from './hash';
import type { AuthEvent, ImportReport, Outcome, ParseOptions, ParseResult } from './types';

export const MAX_TEXT_CHARS = 2_000_000;
export const MAX_EVENTS = 50_000;
const MAX_REJECTIONS = 20;
const MAX_EPOCH_MS = 4_102_444_800_000; // 2100-01-01

export class ImportError extends Error {
  constructor(message: string, readonly code: 'too-large' | 'too-many-events') {
    super(message);
    this.name = 'ImportError';
  }
}

const SUCCESS = new Set(['success', 'ok', 'accepted', 'allow', 'allowed', 'pass']);
const FAILURE = new Set(['failure', 'fail', 'failed', 'denied', 'invalid', 'reject', 'rejected', 'error']);
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/g;
const ISO = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?(Z|[+-]\d{2}:?\d{2})?$/i;

const clean = (v: unknown, max: number): string | undefined => {
  if (typeof v !== 'string') return undefined;
  const s = v.replace(CONTROL, '').trim().slice(0, max);
  return s || undefined;
};

function isIpv4(s: string): boolean {
  const p = s.split('.');
  return p.length === 4 && p.every((o) => /^\d{1,3}$/.test(o) && Number(o) <= 255);
}

function isIpv6(s: string): boolean {
  if (!/^[0-9a-f:.]+$/i.test(s)) return false;
  const halves = s.split('::');
  if (halves.length > 2) return false;
  const groups = halves.flatMap((h) => (h ? h.split(':') : []));
  let count = 0;
  for (let i = 0; i < groups.length; i++) {
    const g = groups[i];
    if (g.includes('.')) {
      if (i !== groups.length - 1 || !isIpv4(g) || (halves.length === 2 && halves[1] === '')) return false;
      count += 2;
    } else if (/^[0-9a-f]{1,4}$/i.test(g)) count++;
    else return false;
  }
  return halves.length === 2 ? count < 8 : count === 8;
}

function parseTs(v: unknown): number | null {
  if (typeof v === 'number') {
    if (!Number.isFinite(v) || v < 0) return null;
    const ms = v < 1e11 ? v * 1000 : v;
    return ms <= MAX_EPOCH_MS ? Math.round(ms) : null;
  }
  if (typeof v !== 'string') return null;
  const m = ISO.exec(v.trim());
  if (!m) return null;
  const [y, mo, d, h, mi, s = 0] = [m[1], m[2], m[3], m[4], m[5], m[6]].map(Number);
  const ms = m[7] ? Math.round(Number(`0.${m[7]}`) * 1000) : 0;
  const t = new Date(Date.UTC(y, mo - 1, d, h, mi, s, ms));
  if (mo < 1 || mo > 12 || t.getUTCDate() !== d || h > 23 || mi > 59 || s > 59) return null;
  let offset = 0;
  if (m[8] && m[8].toUpperCase() !== 'Z') {
    const z = m[8].replace(':', '');
    offset = (z[0] === '-' ? -1 : 1) * (Number(z.slice(1, 3)) * 60 + Number(z.slice(3, 5)));
  }
  return t.getTime() - offset * 60_000;
}

export const compareEvents = (a: AuthEvent, b: AuthEvent) => a.tsMs - b.tsMs || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

export function parseAuthJsonl(text: string, opts: ParseOptions = {}): ParseResult {
  if (text.length > MAX_TEXT_CHARS) {
    throw new ImportError(`Input is larger than ${MAX_TEXT_CHARS.toLocaleString('en-US')} characters`, 'too-large');
  }
  const lines = text.split(/\r?\n/);
  if (lines.filter((l) => l.trim()).length > MAX_EVENTS) {
    throw new ImportError(`Input has more than ${MAX_EVENTS.toLocaleString('en-US')} events`, 'too-many-events');
  }
  const seen = new Set(opts.existingIds);
  const report: ImportReport = { total: 0, accepted: 0, rejected: 0, duplicates: 0, rejections: [], warnings: { missingIp: 0, generatedId: 0, outOfOrder: 0 } };
  const events: AuthEvent[] = [];
  let maxTs = -Infinity;

  const reject = (lineNo: number, reason: string) => {
    report.rejected++;
    if (report.rejections.length < MAX_REJECTIONS) report.rejections.push({ lineNo, reason });
  };

  lines.forEach((line, i) => {
    if (!line.trim()) return;
    const lineNo = i + 1;
    report.total++;
    let obj: unknown;
    try {
      obj = JSON.parse(line);
    } catch {
      return reject(lineNo, 'invalid JSON');
    }
    if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) return reject(lineNo, 'not a JSON object');
    const o = obj as Record<string, unknown>;
    const user = clean(o.user, 128)?.toLowerCase();
    if (!user) return reject(lineNo, 'missing user');
    const rawOutcome = clean(o.outcome, 32)?.toLowerCase() ?? '';
    const outcome: Outcome | null = SUCCESS.has(rawOutcome) ? 'success' : FAILURE.has(rawOutcome) ? 'failure' : null;
    if (!outcome) return reject(lineNo, 'invalid outcome');
    const tsMs = parseTs(o.ts);
    if (tsMs === null) return reject(lineNo, 'invalid timestamp');
    const ts = new Date(tsMs).toISOString();

    const ipRaw = clean(o.src_ip, 64)?.toLowerCase();
    const srcIp = ipRaw && (isIpv4(ipRaw) || isIpv6(ipRaw)) ? ipRaw : null;
    const method = clean(o.method, 64);
    const host = clean(o.host, 64);
    let id = clean(o.id, 64);
    if (!id) {
      id = `ev-${hash53([ts, user, srcIp ?? '', outcome, method ?? '', host ?? ''].join('|'))}`;
      report.warnings.generatedId++;
    }
    if (seen.has(id)) {
      report.duplicates++;
      return;
    }
    seen.add(id);
    if (!srcIp) report.warnings.missingIp++;
    if (tsMs < maxTs) report.warnings.outOfOrder++;
    maxTs = Math.max(maxTs, tsMs);
    report.accepted++;
    const ev: AuthEvent = { id, ts, tsMs, user, srcIp, outcome, lineNo };
    if (method) ev.method = method;
    if (host) ev.host = host;
    events.push(ev);
  });

  events.sort(compareEvents);
  return { events, report };
}
