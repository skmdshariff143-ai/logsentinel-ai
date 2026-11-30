import { splitLines } from './lines';
import type { ImportReport, ParsedLog } from './types';

const APACHE_RE = /^(\S+) \S+ \S+ \[([^\]]+)\] "(.*?)" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)")?/;
const APACHE_TS_RE = /^(\d{1,2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/;
const SSH_RE = /^(\w{3})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) \S+ sshd(?:\[\d+\])?: (.*)$/;
const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];

// Date.UTC silently rolls impossible values over (Feb 31 -> Mar 3), so they are rejected here
function utcTime(year: number, mon: number, day: number, h: number, min: number, sec: number): number | null {
  const dayExists = new Date(Date.UTC(year, mon, day)).getUTCDate() === day;
  return dayExists && h <= 23 && min <= 59 && sec <= 59 ? Date.UTC(year, mon, day, h, min, sec) : null;
}

function apacheTime(s: string): string | null {
  const m = APACHE_TS_RE.exec(s);
  const mon = m ? MONTHS.indexOf(m[2].toLowerCase()) : -1;
  if (!m || mon < 0) return null;
  const off = (m[7] === '-' ? -1 : 1) * (Number(m[8]) * 60 + Number(m[9]));
  if (Number(m[8]) > 23 || Number(m[9]) > 59) return null;
  const t = utcTime(+m[3], mon, +m[1], +m[4], +m[5], +m[6]);
  return t === null ? null : new Date(t - off * 60000).toISOString();
}

function sshTime(m: RegExpExecArray, year: number): string | null {
  const mon = MONTHS.indexOf(m[1].toLowerCase());
  if (mon < 0) return null;
  const t = utcTime(year, mon, +m[2], +m[3], +m[4], +m[5]);
  return t === null ? null : new Date(t).toISOString();
}

function parseSshMessage(msg: string, out: ParsedLog): void {
  let m: RegExpExecArray | null;
  const ipPort = (s: string) => {
    const x = /from (?:(?:authenticating|invalid) user \S+ )?([0-9a-fA-F:.]+)(?: port (\d+))?/.exec(s);
    if (x) {
      out.ip = x[1];
      if (x[2]) out.port = Number(x[2]);
    }
  };
  if ((m = /^Failed \w+(?:-\w+)* for (?:invalid user )?(\S+) from /.exec(msg))) {
    out.sshEvent = 'failed_password';
    out.username = m[1];
  } else if ((m = /^Invalid user (\S*) from /.exec(msg))) {
    out.sshEvent = 'invalid_user';
    out.username = m[1];
  } else if ((m = /^Accepted \w+ for (\S+) from /.exec(msg))) {
    out.sshEvent = 'accepted';
    out.username = m[1];
  } else if ((m = /^Disconnected from (?:(?:authenticating|invalid) )?(?:user (\S+) )?/.exec(msg))) {
    out.sshEvent = 'disconnect';
    if (m[1]) out.username = m[1];
  } else {
    out.sshEvent = 'other';
  }
  ipPort(msg);
  // "Disconnected from user dev 10.0.0.3 port 22" has no "from" before the IP
  if (!out.ip && out.sshEvent === 'disconnect') {
    const x = /user \S+ ([0-9a-fA-F:.]+) port (\d+)/.exec(msg);
    if (x) {
      out.ip = x[1];
      out.port = Number(x[2]);
    }
  }
}

export function parseLine(raw: string, id: number, lineNo: number, referenceYear: number): ParsedLog {
  const base: ParsedLog = { id, lineNo, raw, format: 'unknown', timestamp: null, ip: null };
  try {
    let m = APACHE_RE.exec(raw);
    if (m) {
      const req = m[3];
      const sp = req.indexOf(' ');
      const last = req.lastIndexOf(' ');
      const hasProto = last > sp && /^HTTP\/[\d.]+$/i.test(req.slice(last + 1));
      return {
        ...base,
        format: 'apache',
        timestamp: apacheTime(m[2]),
        ip: m[1],
        method: sp > 0 ? req.slice(0, sp) : req,
        path: sp > 0 ? req.slice(sp + 1, hasProto ? last : undefined) : '',
        protocol: hasProto ? req.slice(last + 1) : undefined,
        status: Number(m[4]),
        bytes: m[5] === '-' ? 0 : Number(m[5]),
        referrer: m[6],
        userAgent: m[7],
      };
    }
    m = SSH_RE.exec(raw);
    if (m) {
      const out: ParsedLog = { ...base, format: 'ssh', timestamp: sshTime(m, referenceYear) };
      parseSshMessage(m[6], out);
      return out;
    }
  } catch {
    /* fall through to unknown */
  }
  return base;
}

// shortcut: lines are cut at 8k chars to bound regex work; raise if real logs are longer
const MAX_LINE = 8000;

// A syslog month that jumps back by at least this many months (Dec -> Jan) means the log crossed New Year
const YEAR_ROLLOVER_MONTHS = 6;

const MAX_PREVIEW = 20;
const MAX_PREVIEW_CHARS = 200;
// Control, zero-width and bidi characters would hide or reorder what the analyst sees
const INVISIBLE_RE = /[\u0000-\u001f\u007f-\u009f\u061C\u200B-\u200F\u2028-\u202E\u2060-\u2069\uFEFF]/g;

function previewText(raw: string): string {
  return raw
    .slice(0, MAX_PREVIEW_CHARS)
    .replace(INVISIBLE_RE, (c) => `\\u${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}`)
    .slice(0, MAX_PREVIEW_CHARS);
}

function isJson(raw: string): boolean {
  if (!raw.trimStart().startsWith('{')) return false;
  try {
    JSON.parse(raw);
    return true;
  } catch {
    return false;
  }
}

function skipReason(raw: string): string {
  if (isJson(raw)) return 'JSON lines are not supported';
  const program = /^\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2} \S+ ([^\s:[]+)(?:\[\d+\])?:/.exec(raw)?.[1];
  if (program && program !== 'sshd') return 'Looks like a syslog line from a program other than sshd';
  if (/^\S+ [^[]*\[\d{1,2}\/\w{3}\/\d{4}:[^\]]*\] "/.test(raw)) {
    return 'Looks like a web access log line but does not match the Apache combined/common format';
  }
  return 'Not a recognised Apache or sshd line';
}

/** Turns supported lines into events and accounts for every input line (see splitLines). */
export function importLogs(text: string, referenceYear: number = new Date().getFullYear()): { logs: ParsedLog[]; report: ImportReport } {
  const out: ParsedLog[] = [];
  const lines = splitLines(text);
  const report: ImportReport = {
    inputLines: lines.length,
    blankLines: 0,
    parsed: { apache: 0, ssh: 0 },
    skipped: 0,
    skippedByReason: {},
    unreadableTimestamp: 0,
    truncatedLines: 0,
    repeatedLines: 0,
    skippedPreview: [],
  };
  const seen = new Set<string>();
  let year = referenceYear;
  let prevMonth = -1;
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].trim()) {
      report.blankLines++;
      continue;
    }
    if (lines[i].length > MAX_LINE) report.truncatedLines++;
    const raw = lines[i].slice(0, MAX_LINE);
    let parsed = parseLine(raw, out.length, i + 1, year);
    if (parsed.format === 'unknown') {
      const reason = lines[i].length > MAX_LINE ? 'Longer than 8,000 characters and not recognised after being cut' : skipReason(raw);
      report.skipped++;
      report.skippedByReason[reason] = (report.skippedByReason[reason] ?? 0) + 1;
      if (report.skippedPreview.length < MAX_PREVIEW) report.skippedPreview.push({ lineNo: i + 1, text: previewText(raw), reason });
      continue;
    }
    if (parsed.format === 'ssh' && parsed.timestamp) {
      const month = Number(parsed.timestamp.slice(5, 7)) - 1;
      if (prevMonth - month >= YEAR_ROLLOVER_MONTHS) {
        year += 1;
        parsed = parseLine(raw, out.length, i + 1, year);
      }
      prevMonth = month;
    }
    report.parsed[parsed.format === 'apache' ? 'apache' : 'ssh']++;
    if (!parsed.timestamp) report.unreadableTimestamp++;
    if (seen.has(lines[i])) report.repeatedLines++;
    else seen.add(lines[i]);
    out.push(parsed);
  }
  return { logs: out, report };
}

export function parseLogs(text: string, referenceYear?: number): ParsedLog[] {
  return importLogs(text, referenceYear).logs;
}
