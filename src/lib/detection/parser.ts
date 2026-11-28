import type { ParsedLog } from './types';

const APACHE_RE = /^(\S+) \S+ \S+ \[([^\]]+)\] "(.*?)" (\d{3}) (\d+|-)(?: "([^"]*)" "([^"]*)")?/;
const APACHE_TS_RE = /^(\d{1,2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/;
const SSH_RE = /^(\w{3})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) \S+ sshd(?:\[\d+\])?: (.*)$/;
const MONTHS = ['jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'];

function apacheTime(s: string): string | null {
  const m = APACHE_TS_RE.exec(s);
  const mon = m ? MONTHS.indexOf(m[2].toLowerCase()) : -1;
  if (!m || mon < 0) return null;
  const off = (m[7] === '-' ? -1 : 1) * (Number(m[8]) * 60 + Number(m[9]));
  const t = Date.UTC(+m[3], mon, +m[1], +m[4], +m[5], +m[6]) - off * 60000;
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

function sshTime(m: RegExpExecArray, year: number): string | null {
  const mon = MONTHS.indexOf(m[1].toLowerCase());
  if (mon < 0) return null;
  const t = Date.UTC(year, mon, +m[2], +m[3], +m[4], +m[5]);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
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

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const text = (v: unknown) => (typeof v === 'string' && v ? v : typeof v === 'number' ? String(v) : undefined);
const PINO_LEVELS: Record<number, string> = { 10: 'trace', 20: 'debug', 30: 'info', 40: 'warn', 50: 'error', 60: 'fatal' };

function lowerKeys(o: Obj): Obj {
  const out: Obj = Object.create(null);
  for (const k of Object.keys(o)) {
    const l = k.toLowerCase();
    if (l !== '__proto__' && l !== 'constructor' && l !== 'prototype') out[l] = o[k];
  }
  return out;
}

/** The event itself plus the usual nested request holders and their headers. */
function sourcesOf(o: Obj): Obj[] {
  const out = [o];
  for (const k of ['req', 'request', 'http', 'httpRequest', 'context']) if (isObj(o[k])) out.push(o[k]);
  for (const s of [...out]) if (isObj(s.headers)) out.push(lowerKeys(s.headers));
  return out;
}

function pick<T>(srcs: Obj[], keys: string[], conv: (v: unknown) => T | undefined): T | undefined {
  for (const s of srcs) {
    for (const k of keys) {
      const v = conv(s[k]);
      if (v !== undefined) return v;
    }
  }
  return undefined;
}

function isoTime(v: unknown): string | null {
  let ms = NaN;
  if (typeof v === 'number') ms = v;
  else if (typeof v === 'string' && v) ms = /^\d{1,16}(?:\.\d+)?$/.test(v) ? Number(v) : Date.parse(v);
  // shortcut: bare numbers below 1e11 are read as epoch seconds, so dates before 1973 in ms are misread
  if (typeof v === 'number' || (typeof v === 'string' && /^\d/.test(v) && /^\d{1,16}(?:\.\d+)?$/.test(v))) ms = ms < 1e11 ? ms * 1000 : ms;
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function ipOf(v: unknown): string | undefined {
  return typeof v === 'string' ? cleanIp(v.split(',')[0]) : undefined;
}

// Rightmost valid entry is the hop our own proxy appended; earlier entries are client-supplied and spoofable. Trade-off: behind a multi-proxy chain it is a proxy, not the client, so an explicit ip/clientIp field wins.
function forwardedIp(v: unknown): string | undefined {
  if (typeof v !== 'string') return undefined;
  for (const part of v.split(',').reverse()) {
    const ip = cleanIp(part);
    if (ip) return ip;
  }
  return undefined;
}

function cleanIp(raw: string): string | undefined {
  let ip = raw.trim();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  if (ip.includes('.') && ip.split(':').length === 2) ip = ip.split(':')[0];
  return ip.length >= 2 && ip.length <= 45 && /^[0-9a-fA-F:.]+$/.test(ip) ? ip : undefined;
}

function pathOf(v: unknown): string | undefined {
  if (typeof v !== 'string' || !v) return undefined;
  const i = v.indexOf('://');
  if (v.startsWith('/') || i < 1 || i > 10) return v;
  const rest = v.slice(i + 3);
  const cut = rest.search(/[/?#]/);
  if (cut < 0) return '/';
  return rest[cut] === '/' ? rest.slice(cut) : `/${rest.slice(cut)}`;
}

const statusOf = (v: unknown) => (typeof v === 'number' && v >= 100 && v < 600 ? v : typeof v === 'string' && /^[1-5]\d\d$/.test(v) ? Number(v) : undefined);
const bytesOf = (v: unknown) => (typeof v === 'number' && v >= 0 ? v : typeof v === 'string' && /^\d{1,12}$/.test(v) ? Number(v) : undefined);
const strOf = (v: unknown) => (typeof v === 'string' && v ? v : undefined);

function levelOf(v: unknown): string | undefined {
  if (typeof v === 'number') return PINO_LEVELS[v] ?? String(v);
  return typeof v === 'string' && v ? v.toLowerCase() : undefined;
}

function userOf(v: unknown): string | undefined {
  if (isObj(v)) return strOf(v.email) ?? strOf(v.username) ?? strOf(v.name) ?? text(v.id);
  return text(v);
}

function messageOf(o: Obj): string | undefined {
  const err = isObj(o.err) ? o.err : isObj(o.error) ? o.error : undefined;
  return strOf(o.message) ?? strOf(o.msg) ?? strOf(o.error) ?? strOf(err?.message);
}

function fromObject(o: Obj, base: ParsedLog, year: number, depth = 0): ParsedLog {
  const stamp = isoTime(o.timestamp ?? o.time ?? o['@timestamp'] ?? o.ts ?? o.date);
  // Docker ({"log": "..."}) and CloudWatch ({"@message": "..."}) wrap another line: parse that instead
  const wrapped = strOf(o.log) ?? strOf(o['@message']);
  const inner = wrapped?.trim();
  if (inner && depth < 2) {
    if (inner.startsWith('{')) {
      try {
        const io: unknown = JSON.parse(inner);
        if (isObj(io)) {
          const p = fromObject(io, base, year, depth + 1);
          return { ...p, timestamp: p.timestamp ?? stamp };
        }
      } catch {
        /* treat as plain text below */
      }
    } else {
      const p = parseLine(inner, base.id, base.lineNo, year);
      if (p.format !== 'unknown') return { ...p, raw: base.raw, timestamp: p.timestamp ?? stamp };
    }
  }
  const srcs = sourcesOf(o);
  const resp = [o, ...(['res', 'response'] as const).flatMap((k) => (isObj(o[k]) ? [o[k] as Obj] : []))];
  return {
    ...base,
    format: 'json',
    timestamp: stamp,
    ip: pick(srcs, ['ip', 'clientIp', 'client_ip', 'remoteAddr', 'remote_addr', 'remoteAddress', 'remoteIp', 'sourceIp', 'sourceIPAddress'], ipOf) ?? pick(srcs, ['x-forwarded-for'], forwardedIp) ?? null,
    method: pick(srcs, ['method', 'requestMethod'], strOf),
    path: pick(srcs, ['path', 'url', 'uri', 'originalUrl', 'requestUri', 'requestUrl'], pathOf),
    status: pick(resp, ['status', 'statusCode', 'status_code'], statusOf),
    bytes: pick(resp, ['bytes', 'size', 'contentLength', 'content_length'], bytesOf),
    userAgent: pick(srcs, ['userAgent', 'user_agent', 'ua', 'user-agent'], strOf),
    message: messageOf(o) ?? inner,
    level: levelOf(o.level),
    username: pick(srcs, ['user', 'username', 'userId', 'email'], userOf),
  };
}

export function parseLine(raw: string, id: number, lineNo: number, referenceYear: number): ParsedLog {
  const base: ParsedLog = { id, lineNo, raw, format: 'unknown', timestamp: null, ip: null };
  try {
    const t = raw.trimStart();
    if (t.charCodeAt(0) === 123) {
      const o: unknown = JSON.parse(t);
      return isObj(o) ? fromObject(o, base, referenceYear) : base;
    }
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

export function parseLogs(text: string, referenceYear: number = new Date().getFullYear()): ParsedLog[] {
  const out: ParsedLog[] = [];
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].replace(/\r$/, '').slice(0, MAX_LINE);
    if (!raw.trim()) continue;
    out.push(parseLine(raw, out.length, i + 1, referenceYear));
  }
  return out;
}
