import type { AttackCategory, ParsedLog, RuleMatch, RuleResult } from './types';

export interface IpContext {
  total: number;
  accepted: number;
  failures: { t: number; lineNo: number; user: string }[];
  users: Set<string>;
  attackLineNo: number | null; // line at which a brute-force/stuffing threshold was first crossed
  probeHits: number; // requests to sensitive paths that failed (4xx)
}
export type IpContextMap = Map<string, IpContext>;

const BRUTE_WINDOW_MS = 60_000;
// Failures count toward a login link only if they precede the success by at most this long. 60s (BRUTE_WINDOW_MS) is
// too tight for a human retrying after a burst; 15 min covers a burst plus manual retries without spanning unrelated sessions.
export const SSH_LINK_WINDOW_MS = 15 * 60_000;
const BRUTE_IN_WINDOW = 5;
const BRUTE_TOTAL = 10;
const STUFFING_USERS = 4;
// the overall-count rule ignores IPs (e.g. office NAT) whose failures are mostly typos amid many good logins
const PROBE_BURST = 5;

const PROBE_PATH = /\/(?:\.env|\.git|\.svn|\.aws|\.ssh|\.htaccess|\.htpasswd|wp-login|wp-admin|xmlrpc\.php|phpmyadmin|pma|admin|administrator|manager\/html|config|backup|server-status|cgi-bin|phpinfo|actuator|console|id_rsa|web\.config)/i;

const timeOf = (l: ParsedLog) => (l.timestamp ? Date.parse(l.timestamp) : l.lineNo * 1000);

export function buildIpContext(logs: ParsedLog[]): IpContextMap {
  const map: IpContextMap = new Map();
  for (const l of logs) {
    if (!l.ip) continue;
    let c = map.get(l.ip);
    if (!c) map.set(l.ip, (c = { total: 0, accepted: 0, failures: [], users: new Set(), attackLineNo: null, probeHits: 0 }));
    c.total++;
    if (l.sshEvent === 'accepted') c.accepted++;
    if (l.format === 'ssh' && (l.sshEvent === 'failed_password' || l.sshEvent === 'invalid_user')) {
      c.failures.push({ t: timeOf(l), lineNo: l.lineNo, user: l.username ?? '' });
      c.users.add(l.username ?? '');
    }
    if (l.format === 'apache' && (l.status ?? 0) >= 400 && PROBE_PATH.test((l.path ?? '').split('?')[0])) c.probeHits++;
  }
  for (const c of map.values()) {
    let lo = 0;
    const seen = new Set<string>();
    for (let i = 0; i < c.failures.length && c.attackLineNo === null; i++) {
      while (c.failures[i].t - c.failures[lo].t > BRUTE_WINDOW_MS) lo++;
      seen.add(c.failures[i].user);
      if (i - lo + 1 >= BRUTE_IN_WINDOW || (i + 1 >= BRUTE_TOTAL && i + 1 > 2 * c.accepted) || seen.size >= STUFFING_USERS) c.attackLineNo = c.failures[i].lineNo;
    }
  }
  return map;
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
  if (log.format === 'apache') {
    scan(normalize(log.path ?? ''), WEB_SIGS, matches);
    scan(normalize(log.userAgent ?? ''), UA_SIGS, matches);
    if (c && c.probeHits >= PROBE_BURST && (log.status ?? 0) >= 400 && PROBE_PATH.test((log.path ?? '').split('?')[0])) {
      matches.push({ ruleId: 'SCAN-002', category: 'Vulnerability Scanner', description: `Probing burst: ${c.probeHits} failed requests to sensitive paths`, confidence: 85 });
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
      matches.push({ ruleId: 'SSH-003', category, description: 'Accepted login from a source that crossed the SSH failure threshold (source-level signal; account and time window are checked separately)', confidence: 99 });
    }
  }
  return finish(matches);
}
