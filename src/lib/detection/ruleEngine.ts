import type { AttackCategory, ParsedLog, RuleMatch, RuleResult } from './types';

export interface IpContext {
  total: number;
  accepted: number;
  failures: { t: number; lineNo: number; user: string }[];
  users: Set<string>;
  attackLineNo: number | null; // line at which a brute-force/stuffing threshold was first crossed
  probeHits: number; // requests to sensitive paths that failed (4xx)
  // JSON logs: login failures (user set only for 401/403 on auth paths), repeated JWT failures, and healthy requests
  authFails: { t: number; lineNo: number; user: string }[];
  authUsers: Set<string>;
  jwtFails: { t: number; lineNo: number }[];
  successes: number;
  authAttackLineNo: number | null;
  jwtAttackLineNo: number | null;
}
export type IpContextMap = Map<string, IpContext>;

const BRUTE_WINDOW_MS = 60_000;
const BRUTE_IN_WINDOW = 5;
const BRUTE_TOTAL = 10;
const STUFFING_USERS = 4;
// the overall-count rule ignores IPs (e.g. office NAT) whose failures are mostly typos amid many good logins
const PROBE_BURST = 5;

const AUTH_PATHS = ['/login', '/auth', '/signin', '/oauth/token'];
const PW_FAIL = ['invalid password', 'login failed', 'authentication failed'];
const JWT_FAIL = ['invalid signature', 'jwt malformed', 'jwt expired'];
const JWT_FAILS_IN_WINDOW = 5;

const PROBE_PATH = /\/(?:\.env|\.git|\.svn|\.aws|\.ssh|\.htaccess|\.htpasswd|wp-login|wp-admin|xmlrpc\.php|phpmyadmin|pma|admin|administrator|manager\/html|config|backup|server-status|cgi-bin|phpinfo|actuator|console|id_rsa|web\.config)/i;

const timeOf = (l: ParsedLog) => (l.timestamp ? Date.parse(l.timestamp) : l.lineNo * 1000);
const messageHas = (l: ParsedLog, needles: string[]) => {
  const m = (l.message ?? '').toLowerCase();
  return needles.some((n) => m.includes(n));
};
const isAuthPath = (l: ParsedLog) => {
  const p = (l.path ?? '').split('?')[0].toLowerCase();
  return AUTH_PATHS.some((a) => p.includes(a));
};
const isJwtFailure = (l: ParsedLog) => l.format === 'json' && messageHas(l, JWT_FAIL);
const isAuthFailure = (l: ParsedLog) => l.format === 'json' && !isJwtFailure(l) && (l.status === 401 || messageHas(l, PW_FAIL) || (l.status === 403 && isAuthPath(l)));

export function buildIpContext(logs: ParsedLog[]): IpContextMap {
  const map: IpContextMap = new Map();
  for (const l of logs) {
    if (!l.ip) continue;
    let c = map.get(l.ip);
    if (!c) map.set(l.ip, (c = { total: 0, accepted: 0, failures: [], users: new Set(), attackLineNo: null, probeHits: 0, authFails: [], authUsers: new Set(), jwtFails: [], successes: 0, authAttackLineNo: null, jwtAttackLineNo: null }));
    c.total++;
    if (l.sshEvent === 'accepted') c.accepted++;
    if (l.format === 'ssh' && (l.sshEvent === 'failed_password' || l.sshEvent === 'invalid_user')) {
      c.failures.push({ t: timeOf(l), lineNo: l.lineNo, user: l.username ?? '' });
      c.users.add(l.username ?? '');
    }
    if ((l.format === 'apache' || l.format === 'json') && (l.status ?? 0) >= 400 && PROBE_PATH.test((l.path ?? '').split('?')[0])) c.probeHits++;
    if (l.format === 'json') {
      if (isJwtFailure(l)) c.jwtFails.push({ t: timeOf(l), lineNo: l.lineNo });
      else if (isAuthFailure(l)) {
        const user = (l.status === 401 || l.status === 403) && isAuthPath(l) ? (l.username ?? '') : '';
        c.authFails.push({ t: timeOf(l), lineNo: l.lineNo, user });
        if (user) c.authUsers.add(user);
      } else if (l.status !== undefined && l.status < 400) c.successes++;
    }
  }
  for (const c of map.values()) {
    let lo = 0;
    const seen = new Set<string>();
    for (let i = 0; i < c.failures.length && c.attackLineNo === null; i++) {
      while (c.failures[i].t - c.failures[lo].t > BRUTE_WINDOW_MS) lo++;
      seen.add(c.failures[i].user);
      if (i - lo + 1 >= BRUTE_IN_WINDOW || (i + 1 >= BRUTE_TOTAL && i + 1 > 2 * c.accepted) || seen.size >= STUFFING_USERS) c.attackLineNo = c.failures[i].lineNo;
    }
    c.jwtAttackLineNo = windowCrossing(c.jwtFails, JWT_FAILS_IN_WINDOW);
    // like the SSH overall-count guard: an IP with far more healthy requests than failures (shared NAT) is not an attacker
    if (c.successes <= 2 * c.authFails.length) {
      const seen = new Set<string>();
      c.authAttackLineNo = windowCrossing(c.authFails, BRUTE_IN_WINDOW, (f) => f.user && seen.add(f.user).size >= STUFFING_USERS);
    }
  }
  return map;
}

/** Line at which `min` events fall inside one 60 s window (or `extra` first holds); events must be in file order. */
function windowCrossing<T extends { t: number; lineNo: number }>(xs: T[], min: number, extra?: (x: T) => unknown): number | null {
  let lo = 0;
  for (let i = 0; i < xs.length; i++) {
    while (xs[i].t - xs[lo].t > BRUTE_WINDOW_MS) lo++;
    if (i - lo + 1 >= min || extra?.(xs[i])) return xs[i].lineNo;
  }
  return null;
}

/** URL-decode repeatedly (double encoding), '+' -> space, strip SQL inline comments' padding, lowercase. */
export function normalize(s: string): string {
  let cur = s.replace(/\+/g, ' ');
  for (let i = 0; i < 3; i++) {
    let next: string;
    try {
      next = decodeURIComponent(cur);
    } catch {
      next = cur.replace(/%([0-9a-fA-F]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
    }
    if (next === cur) break;
    cur = next.replace(/\+/g, ' ');
  }
  return cur.toLowerCase();
}

interface Sig {
  id: string;
  category: AttackCategory;
  description: string;
  confidence: number;
  re: RegExp;
}

const WS = String.raw`(?:\s|/\*[^*]*\*+(?:[^/*][^*]*\*+)*/)+`;
const CMDS = String.raw`(?:cat|ls|id|whoami|uname|wget|curl|nc|netcat|bash|sh|ping|echo|rm|chmod|python3?|perl|php|sleep|powershell|cmd)`;

const WEB_SIGS: Sig[] = [
  { id: 'SQLI-001', category: 'SQL Injection', description: 'UNION SELECT query injection', confidence: 95, re: new RegExp(String.raw`\bunion${WS}(?:all${WS})?select\b`) },
  { id: 'SQLI-002', category: 'SQL Injection', description: 'Boolean tautology (OR/AND 1=1)', confidence: 90, re: /['"\)]\s*(?:or|and)\s+['"]?\w+['"]?\s*(?:=|like)\s*['"]?\w+|\b(?:or|and)\s+(\d+)\s*=\s*\1\b/ },
  { id: 'SQLI-003', category: 'SQL Injection', description: 'Time-based blind injection (sleep/benchmark/waitfor)', confidence: 93, re: /\b(?:sleep|benchmark|pg_sleep)\s*\(|waitfor\s+delay/ },
  { id: 'SQLI-004', category: 'SQL Injection', description: 'Schema enumeration (information_schema etc.)', confidence: 92, re: /information_schema|sqlite_master|pg_catalog|mysql\.user|sys\.(?:tables|objects)/ },
  { id: 'SQLI-005', category: 'SQL Injection', description: 'Quote followed by SQL comment terminator', confidence: 80, re: /['"]\s*(?:--|#|\/\*)/ },
  { id: 'SQLI-006', category: 'SQL Injection', description: 'Stacked query', confidence: 90, re: /;\s*(?:drop|truncate|shutdown|exec(?:ute)?|insert\s+into|delete\s+from|update\s+\w+\s+set|create\s+table|alter\s+table)\b/ },
  { id: 'SQLI-007', category: 'SQL Injection', description: 'SQL error/extraction function', confidence: 88, re: /\b(?:extractvalue|updatexml|group_concat|load_file)\s*\(|into\s+(?:out|dump)file/ },
  { id: 'SQLI-008', category: 'SQL Injection', description: 'ORDER BY column probing', confidence: 75, re: /['"\d]\s*order\s+by\s+\d+/ },
  { id: 'XSS-001', category: 'Cross-Site Scripting', description: '<script> tag injection', confidence: 95, re: /<\s*script/ },
  { id: 'XSS-002', category: 'Cross-Site Scripting', description: 'javascript: URI with active code', confidence: 90, re: /javascript\s*:\s*(?:alert|eval|document|window|fetch|prompt|confirm|void|top|self)/ },
  { id: 'XSS-003', category: 'Cross-Site Scripting', description: 'Inline event handler attribute', confidence: 90, re: /\bon(?:error|load|click|mouseover|mouseenter|focus|toggle|begin|start|animationstart)\s*=/ },
  { id: 'XSS-004', category: 'Cross-Site Scripting', description: 'Dangerous embedded element (svg/iframe/object/embed)', confidence: 85, re: /<\s*(?:svg|iframe|object|embed|math)\b/ },
  { id: 'XSS-005', category: 'Cross-Site Scripting', description: 'Cookie/DOM access (document.cookie)', confidence: 88, re: /document\s*\.\s*(?:cookie|location|write|domain)/ },
  { id: 'XSS-006', category: 'Cross-Site Scripting', description: 'JS execution primitive (alert/eval/fromCharCode)', confidence: 80, re: /\b(?:alert|prompt|confirm|eval)\s*\(|fromcharcode/ },
  { id: 'PT-001', category: 'Path Traversal', description: 'Directory traversal sequence (../)', confidence: 92, re: /\.\.[\\/]|\.\.;\// },
  { id: 'PT-002', category: 'Path Traversal', description: 'Sensitive unix file access', confidence: 94, re: /\/etc\/(?:passwd|shadow|hosts|group|issue)|\/proc\/self|\/root\/\.ssh|\/var\/log\// },
  { id: 'PT-003', category: 'Path Traversal', description: 'Sensitive windows file access', confidence: 92, re: /win\.ini|boot\.ini|windows[\\/]system32|c:[\\/]windows/ },
  { id: 'PT-004', category: 'Path Traversal', description: 'Null-byte path truncation', confidence: 85, re: /\x00/ },
  { id: 'PT-005', category: 'Path Traversal', description: 'File inclusion wrapper (php://, file://, expect://)', confidence: 88, re: /\b(?:php|file|expect|zip|phar):\/\// },
  { id: 'CMD-001', category: 'Command Injection', description: 'Shell metacharacter followed by command', confidence: 95, re: new RegExp(String.raw`(?:;|\|\|?|\n)\s*${CMDS}\b`) },
  { id: 'CMD-002', category: 'Command Injection', description: 'Backtick command substitution', confidence: 90, re: new RegExp('`\\s*' + CMDS + '\\b[^`]*`') },
  { id: 'CMD-003', category: 'Command Injection', description: 'Shell substitution $(...) / ${IFS}', confidence: 90, re: /\$\(\s*\w+[^)]*\)|\$\{ifs\}/ },
  { id: 'CMD-004', category: 'Command Injection', description: 'Chained command (&&/||) or reverse shell', confidence: 92, re: new RegExp(String.raw`(?:&&|\|\|)\s*${CMDS}\b|\bnc\s+(?:-\w+\s+)*-e\b|/bin/(?:ba)?sh\b|\bcmd(?:\.exe)?\s*/c\b|\bwget\s+https?://|\bcurl\s+(?:-\w+\s+)*https?://`) },
  { id: 'CMD-005', category: 'Command Injection', description: 'Shellshock / JNDI lookup payload', confidence: 96, re: /\(\)\s*\{\s*[:;]|\$\{\s*(?:jndi|lower|upper|env):/ },
];
const UA_SIGS: Sig[] = [
  { id: 'SCAN-001', category: 'Vulnerability Scanner', description: 'Known scanner user-agent', confidence: 95, re: /sqlmap|nikto|nmap|dirbuster|dirb\b|gobuster|masscan|wpscan|zgrab|nuclei|ffuf|wfuzz|acunetix|nessus|openvas|havij/ },
  WEB_SIGS[WEB_SIGS.length - 1],
];

// Message-only matches use the stronger signatures at a lower confidence: log messages quote SQL and code far more often than requests do.
const MESSAGE_SIG_IDS = new Set(['SQLI-001', 'SQLI-002', 'SQLI-003', 'SQLI-006', 'XSS-001', 'XSS-002', 'XSS-003', 'CMD-004', 'CMD-005']);
const MESSAGE_SIGS: Sig[] = WEB_SIGS.filter((x) => MESSAGE_SIG_IDS.has(x.id)).map((x) => ({ ...x, description: `${x.description} (in log message)`, confidence: x.confidence - 20 }));

// SSRF: request parameters that carry a URL pointing at internal infrastructure. Host classification is plain string/number code, no regex over untrusted text.
const URL_PARAMS = new Set(['url', 'uri', 'target', 'dest', 'redirect', 'next', 'callback', 'feed', 'image', 'proxy', 'host']);
const METADATA_HOSTS = new Set(['169.254.169.254', '169.254.170.2', '100.100.100.200', 'metadata.google.internal', 'metadata', 'instance-data']);
const MAX_URL_SCANS = 20;

type HostClass = 'metadata' | 'internal' | 'encoded' | null;

function classifyHost(h: string): HostClass {
  if (METADATA_HOSTS.has(h)) return 'metadata';
  if (h === 'localhost' || h.endsWith('.localhost') || h === '0.0.0.0' || h === '[::1]' || h === '[::]') return 'internal';
  let n = NaN;
  let encoded = true;
  const parts = h.split('.');
  if (parts.length === 4 && parts.every((p) => p.length > 0 && p.length <= 3 && /^\d+$/.test(p) && Number(p) < 256)) {
    n = ((Number(parts[0]) << 24) | (Number(parts[1]) << 16) | (Number(parts[2]) << 8) | Number(parts[3])) >>> 0;
    encoded = false;
  } else if (/^0x[0-9a-f]{1,8}$/.test(h)) n = parseInt(h, 16);
  else if (/^\d{1,10}$/.test(h)) n = Number(h);
  else if (/^0[0-7]{1,11}$/.test(h)) n = parseInt(h, 8);
  if (!(n >= 0 && n <= 0xffffffff)) return null;
  const a = n >>> 24;
  const b = (n >>> 16) & 255;
  if (n === 0xa9fea9fe) return 'metadata';
  const internal = n === 0 || a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
  return internal ? (encoded ? 'encoded' : 'internal') : null;
}

function hostAfter(s: string, from: number): string {
  let e = from;
  while (e < s.length && e - from < 120 && !'/?#&'.includes(s[e])) e++;
  let h = s.slice(from, e);
  h = h.slice(h.lastIndexOf('@') + 1);
  if (h.startsWith('[')) return h.slice(0, h.indexOf(']') + 1 || h.length);
  const c = h.indexOf(':');
  return c < 0 ? h : h.slice(0, c);
}

/** Name of the query parameter whose value contains position `pos`, lowercased. */
function paramAt(s: string, pos: number): string {
  let a = pos;
  while (a > 0 && s[a - 1] !== '?' && s[a - 1] !== '&') a--;
  const eq = s.indexOf('=', a);
  return eq >= 0 && eq < pos ? s.slice(a, eq) : '';
}

function scanSsrf(p: string, out: RuleMatch[]): void {
  const hit = (ruleId: string, description: string, confidence: number) => out.push({ ruleId, category: 'SSRF', description, confidence });
  let from = 0;
  for (let n = 0; n < MAX_URL_SCANS; n++) {
    const i = p.indexOf('://', from);
    if (i < 0) break;
    from = i + 3;
    let a = i;
    while (a > 0 && i - a < 10 && p.charCodeAt(a - 1) >= 97 && p.charCodeAt(a - 1) <= 122) a--;
    const scheme = p.slice(a, i);
    if (scheme === 'gopher' || scheme === 'dict') hit('SSRF-003', `Request uses the ${scheme}:// scheme to reach internal services`, 92);
    else if (scheme === 'file' && URL_PARAMS.has(paramAt(p, i))) hit('SSRF-003', 'file:// URL passed in a URL parameter', 90);
    else if (scheme === 'http' || scheme === 'https' || scheme === 'ftp') {
      const kind = classifyHost(hostAfter(p, from));
      if (kind === 'metadata') hit('SSRF-001', 'Request targets a cloud metadata endpoint (169.254.169.254 / metadata.google.internal)', 96);
      else if (kind === 'internal') hit('SSRF-002', 'Request targets loopback or private-network address', 90);
      else if (kind === 'encoded') hit('SSRF-004', 'Request targets an internal address in encoded form (decimal/hex/octal)', 90);
    }
  }
  const q = p.indexOf('?');
  if (q < 0) return;
  for (const pair of p.slice(q + 1).split('&', 50)) {
    const eq = pair.indexOf('=');
    if (eq > 0 && URL_PARAMS.has(pair.slice(0, eq)) && !pair.includes('://') && METADATA_HOSTS.has(hostAfter(pair, eq + 1))) hit('SSRF-001', 'URL parameter names a cloud metadata host', 96);
  }
}

// JWT abuse: inspect the decoded header of every token-looking string ("eyJ" is base64 for '{"').
const MAX_JWT_SCANS = 20;
const isB64u = (c: number) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 95;

function jwtHeader(tok: string): Record<string, unknown> | null {
  try {
    const b = tok.replace(/-/g, '+').replace(/_/g, '/');
    const h: unknown = JSON.parse(atob(b + '='.repeat((4 - (b.length % 4)) % 4)));
    return typeof h === 'object' && h !== null && !Array.isArray(h) ? (h as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function scanJwt(text: string, out: RuleMatch[]): void {
  let from = 0;
  for (let n = 0; n < MAX_JWT_SCANS; n++) {
    const i = text.indexOf('eyJ', from);
    if (i < 0) break;
    let e = i;
    while (e < text.length && e - i < 600 && isB64u(text.charCodeAt(e))) e++;
    from = e;
    const h = jwtHeader(text.slice(i, e));
    if (!h) continue;
    const alg = typeof h.alg === 'string' ? h.alg.toLowerCase() : '';
    const kid = typeof h.kid === 'string' ? h.kid.slice(0, 200).toLowerCase() : '';
    if (alg === 'none') out.push({ ruleId: 'JWT-001', category: 'JWT Abuse', description: "JWT with alg 'none' (unsigned token, signature bypass attempt)", confidence: 95 });
    else if (alg.startsWith('hs') && kid && (kid.includes('../') || /['";]|--|\bunion\b|\bselect\b|\bor\s+\d/.test(kid))) {
      out.push({ ruleId: 'JWT-002', category: 'JWT Abuse', description: 'JWT kid header carries a path-traversal or SQL payload', confidence: 92 });
    }
  }
}

function scan(text: string, sigs: Sig[], out: RuleMatch[]): void {
  for (const s of sigs) if (s.re.test(text)) out.push({ ruleId: s.id, category: s.category, description: s.description, confidence: s.confidence });
}

function finish(matches: RuleMatch[]): RuleResult {
  if (!matches.length) return { matches, category: 'Benign', confidence: 0 };
  matches.sort((a, b) => b.confidence - a.confidence);
  const distinct = new Set(matches.map((m) => m.ruleId)).size;
  return { matches, category: matches[0].category, confidence: Math.min(99, matches[0].confidence + (distinct - 1) * 2) };
}

export function evaluateRules(log: ParsedLog, ctx: IpContextMap): RuleResult {
  const matches: RuleMatch[] = [];
  const c = log.ip ? ctx.get(log.ip) : undefined;
  if (log.format === 'apache' || log.format === 'json') {
    const path = normalize(log.path ?? '');
    scan(path, WEB_SIGS, matches);
    scan(normalize(log.userAgent ?? ''), UA_SIGS, matches);
    scanSsrf(path, matches);
    scanJwt(log.format === 'json' ? log.raw : (log.path ?? ''), matches);
    if (c && c.probeHits >= PROBE_BURST && (log.status ?? 0) >= 400 && PROBE_PATH.test((log.path ?? '').split('?')[0])) {
      matches.push({ ruleId: 'SCAN-002', category: 'Vulnerability Scanner', description: `Probing burst: ${c.probeHits} failed requests to sensitive paths`, confidence: 85 });
    }
    if (log.format === 'json') {
      if (log.message) scan(normalize(log.message), MESSAGE_SIGS, matches);
      if (c && c.jwtAttackLineNo !== null && isJwtFailure(log)) {
        matches.push({ ruleId: 'JWT-003', category: 'JWT Abuse', description: `Repeated token validation failures: ${c.jwtFails.length} from one IP`, confidence: 85 });
      } else if (c && c.authAttackLineNo !== null && isAuthFailure(log)) {
        matches.push(
          c.authUsers.size >= STUFFING_USERS
            ? { ruleId: 'AUTH-002', category: 'Credential Stuffing', description: `Credential stuffing: ${c.authUsers.size} distinct usernames failing login from one IP`, confidence: 88 }
            : { ruleId: 'AUTH-001', category: 'Brute Force', description: `Brute force: ${c.authFails.length} failed authentications from one IP`, confidence: 85 },
        );
      }
    }
  } else if (log.format === 'ssh' && c && c.attackLineNo !== null) {
    const stuffing = c.users.size >= STUFFING_USERS;
    const category: AttackCategory = stuffing ? 'Credential Stuffing' : 'Brute Force';
    if (log.sshEvent === 'failed_password' || log.sshEvent === 'invalid_user') {
      matches.push(
        stuffing
          ? { ruleId: 'SSH-002', category, description: `Credential stuffing: ${c.users.size} distinct usernames tried from one IP`, confidence: 88 }
          : { ruleId: 'SSH-001', category, description: `Brute force: ${c.failures.length} failed authentications from one IP`, confidence: 85 },
      );
    } else if (log.sshEvent === 'accepted' && log.lineNo > c.attackLineNo) {
      matches.push({ ruleId: 'SSH-003', category, description: 'Successful login after brute-force failures: probable account compromise', confidence: 99 });
    }
  }
  return finish(matches);
}
