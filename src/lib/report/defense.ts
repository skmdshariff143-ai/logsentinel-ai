import type { AttackCategory, DetectionEvent } from "@/lib/detection/types";

const V4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const HEX_GROUP = /^[0-9a-f]{1,4}$/i;

function isIPv6(s: string): boolean {
  if (s.length > 45 || !/^[0-9a-f:]+$/i.test(s) || s.includes(":::")) return false;
  const parts = s.split("::");
  if (parts.length > 2) return false;
  const groups = (p: string) => (p === "" ? [] : p.split(":"));
  const all = parts.flatMap(groups);
  if (!all.every((g) => HEX_GROUP.test(g))) return false;
  return parts.length === 1 ? all.length === 8 : all.length < 8;
}

/** Strict IPv4/IPv6 check; the only gate between log text and generated shell/nginx output. */
export const isValidIp = (s: string): boolean => V4.test(s) || isIPv6(s);

function isInternalV4(s: string): boolean {
  const [a, b] = s.split(".").map(Number);
  return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
}

/** Loopback, private, link-local, unspecified, CGNAT, multicast and broadcast addresses must never reach a deny list. */
export function isInternalIp(ip: string): boolean {
  if (V4.test(ip)) return isInternalV4(ip);
  const first = parseInt(ip.split(":")[0] || "0", 16);
  return /^[0:]*1?$/.test(ip) || (first & 0xfe00) === 0xfc00 || (first & 0xffc0) === 0xfe80 || (first & 0xff00) === 0xff00;
}

/** Unique, validated, sorted public source IPs of High/Critical events, plus how many internal ones were skipped. */
function blockList(events: DetectionEvent[]): { ips: string[]; skipped: number } {
  const set = new Set<string>();
  const internal = new Set<string>();
  for (const e of events) {
    const ip = e.log.ip?.trim().toLowerCase();
    if ((e.severity === "Critical" || e.severity === "High") && ip && isValidIp(ip)) (isInternalIp(ip) ? internal : set).add(ip);
  }
  return { ips: [...set].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)), skipped: internal.size };
}

export const blockableIps = (events: DetectionEvent[]): string[] => blockList(events).ips;

export const NO_IPS_HINT = "No High or Critical source IPs in this scan.";
export const NO_SIGMA_HINT = "No detected attack category to build a Sigma rule from.";

export function nginxDenyList(events: DetectionEvent[], now: Date = new Date()): string {
  const { ips, skipped } = blockList(events);
  return [
    `# LogSentinel AI deny list, generated ${now.toISOString()}`,
    `# ${ips.length} High/Critical source IP${ips.length === 1 ? "" : "s"}`,
    `# ${skipped} internal address${skipped === 1 ? "" : "es"} skipped`,
    ...ips.map((ip) => `deny ${ip};`),
    "",
    "# Save as /etc/nginx/conf.d/logsentinel-deny.conf, then inside a server or http block use:",
    "#   include /etc/nginx/conf.d/logsentinel-deny.conf;",
    "# Test with `nginx -t` and reload with `nginx -s reload`.",
    "",
  ].join("\n");
}

export function firewallScript(events: DetectionEvent[], now: Date = new Date()): string {
  const { ips, skipped } = blockList(events);
  return [
    "#!/usr/bin/env bash",
    `# LogSentinel AI block script, generated ${now.toISOString()}`,
    `# Blocks ${ips.length} High/Critical source IP${ips.length === 1 ? "" : "s"}. Review the list and try --dry-run first.`,
    `# ${skipped} internal address${skipped === 1 ? "" : "es"} skipped`,
    "set -euo pipefail",
    "",
    "DRY_RUN=0",
    'for arg in "$@"; do',
    '  case "$arg" in',
    "    --dry-run) DRY_RUN=1 ;;",
    '    *) echo "Usage: $0 [--dry-run]" >&2; exit 2 ;;',
    "  esac",
    "done",
    "",
    'if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then',
    '  echo "Run as root, or use --dry-run." >&2',
    "  exit 1",
    "fi",
    "",
    "IPS=(",
    ...ips.map((ip) => `  "${ip}"`),
    ")",
    "",
    "run() {",
    '  if [ "$DRY_RUN" -eq 1 ]; then echo "[dry-run] $*"; else "$@"; fi',
    "}",
    "",
    'for ip in "${IPS[@]}"; do',
    "  if command -v ufw >/dev/null 2>&1; then",
    '    run ufw deny from "$ip" to any',
    "  else",
    "    ipt=iptables",
    '    case "$ip" in *:*) ipt=ip6tables ;; esac',
    '    if [ "$DRY_RUN" -eq 1 ]; then',
    '      echo "[dry-run] $ipt -I INPUT -s $ip -j DROP"',
    "    else",
    '      "$ipt" -C INPUT -s "$ip" -j DROP 2>/dev/null || "$ipt" -I INPUT -s "$ip" -j DROP',
    "    fi",
    "  fi",
    "done",
    "",
    'echo "Done: ${#IPS[@]} IP(s) processed."',
    "",
  ].join("\n");
}

interface SigmaMeta {
  tags: string[];
  refs: string[];
  tokens: string[];
  ssh?: boolean;
}
const mitre = (id: string) => `https://attack.mitre.org/techniques/${id.toUpperCase().replace(".", "/")}/`;

const SIGMA: Partial<Record<AttackCategory, SigmaMeta>> = {
  "SQL Injection": { tags: ["attack.initial_access", "attack.t1190"], refs: [mitre("t1190")], tokens: ["union select", "union all select", "information_schema", "sleep(", "benchmark(", "or 1=1", "' or ", "xp_cmdshell"] },
  "Cross-Site Scripting": { tags: ["attack.initial_access", "attack.t1190"], refs: [mitre("t1190")], tokens: ["<script", "javascript:", "onerror=", "onload=", "alert(", "document.cookie"] },
  "Path Traversal": { tags: ["attack.initial_access", "attack.t1190"], refs: [mitre("t1190")], tokens: ["../", "..\\", "/etc/passwd", "/etc/shadow", "boot.ini", "win.ini"] },
  "Command Injection": { tags: ["attack.execution", "attack.t1059", "attack.initial_access", "attack.t1190"], refs: [mitre("t1059"), mitre("t1190")], tokens: ["; cat ", "| cat ", "$(", "/bin/sh", "/bin/bash", "wget ", "curl "] },
  "Brute Force": { tags: ["attack.credential_access", "attack.t1110.001"], refs: [mitre("t1110.001")], tokens: ["Failed password", "Invalid user"], ssh: true },
  "Credential Stuffing": { tags: ["attack.credential_access", "attack.t1110.004"], refs: [mitre("t1110.004")], tokens: ["Failed password", "Invalid user"], ssh: true },
  "Vulnerability Scanner": { tags: ["attack.reconnaissance", "attack.t1595.002"], refs: [mitre("t1595.002")], tokens: ["wp-login", "wp-admin", ".env", ".git/", "phpmyadmin", "xmlrpc.php", "/actuator"] },
  SSRF: { tags: ["attack.initial_access", "attack.t1190", "attack.credential_access", "attack.t1552.005"], refs: [mitre("t1190"), mitre("t1552.005")], tokens: ["169.254.169.254", "metadata.google.internal", "localhost", "127.0.0.1", "file://", "gopher://"] },
  "JWT Abuse": { tags: ["attack.defense_evasion", "attack.t1550.001"], refs: [mitre("t1550.001")], tokens: ['"alg":"none"', "alg=none", "eyjhbgcioijub25l"] },
};

function decode(s: string): string {
  let cur = s.replace(/\+/g, " ");
  for (let i = 0; i < 2; i++) {
    try {
      cur = decodeURIComponent(cur);
    } catch {
      break;
    }
  }
  return cur.toLowerCase();
}

/** Single-quoted YAML scalar: control characters dropped, quotes doubled. */
export const yq = (s: string) => `'${s.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/'/g, "''")}'`;

function fnv(str: string, seed: number): number {
  let h = (0x811c9dc5 ^ seed) >>> 0;
  for (let i = 0; i < str.length; i++) h = Math.imul(h ^ str.charCodeAt(i), 0x01000193) >>> 0;
  return h;
}

/** Deterministic v4-format UUID from the input. */
export function stableUuid(input: string): string {
  const hex = [1, 2, 3, 4].map((s) => fnv(input, Math.imul(s, 0x9e3779b1)).toString(16).padStart(8, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-${"89ab"[parseInt(hex[16], 16) & 3]}${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

const list = (items: string[], indent: string) => items.map((i) => `${indent}- ${yq(i)}`).join("\n");

export function sigmaRule(events: DetectionEvent[], now: Date = new Date()): string {
  const groups = new Map<string, DetectionEvent[]>();
  for (const e of events) {
    if (e.isThreat && SIGMA[e.category]) groups.set(e.category, [...(groups.get(e.category) ?? []), e]);
  }
  const top = [...groups.entries()].sort((a, b) => b[1].length - a[1].length)[0];
  if (!top) return "";
  const category = top[0] as AttackCategory;
  const evs = top[1];
  const meta = SIGMA[category]!;
  const date = now.toISOString().slice(0, 10).replace(/-/g, "/");
  const level = evs.some((e) => e.severity === "Critical") ? "critical" : evs.some((e) => e.severity === "High") ? "high" : "medium";

  let body: string;
  if (meta.ssh) {
    body = `    Message|contains:\n${list(meta.tokens, "      ")}`;
  } else {
    const seen = evs.map((e) => decode(`${e.log.path ?? ""} ${e.log.raw}`));
    let tokens = meta.tokens.filter((t) => seen.some((h) => h.includes(t.toLowerCase())));
    if (!tokens.length) {
      tokens = evs.map((e) => (e.log.path ?? "").split("?")[0]).filter((p) => p.length > 1 && p.length <= 80);
    }
    if (!tokens.length) tokens = meta.tokens;
    tokens = [...new Set(tokens)].slice(0, 20);
    const queries = evs.map((e) => decode((e.log.path ?? "").split("?").slice(1).join("?")));
    const query = tokens.filter((t) => queries.some((q) => q.includes(t.toLowerCase())));
    const stem = tokens.filter((t) => !query.includes(t));
    body = [
      query.length ? `    - cs-uri-query|contains:\n${list(query, "        ")}` : "",
      stem.length ? `    - cs-uri-stem|contains:\n${list(stem, "        ")}` : "",
    ]
      .filter(Boolean)
      .join("\n");
  }

  return [
    `title: ${yq(`LogSentinel AI - ${category} activity`)}`,
    `id: ${stableUuid(`${category}|${date}`)}`,
    "status: experimental",
    `description: ${yq(`Detects ${category} indicators observed by LogSentinel AI (${evs.length} flagged event${evs.length === 1 ? "" : "s"}).`)}`,
    "references:",
    list(meta.refs, "  "),
    `author: ${yq("LogSentinel AI")}`,
    `date: ${date}`,
    "tags:",
    ...meta.tags.map((t) => `  - ${t}`),
    "logsource:",
    ...(meta.ssh ? ["  product: linux", "  service: sshd"] : ["  category: webserver"]),
    "detection:",
    "  selection:",
    body,
    "  condition: selection",
    "falsepositives:",
    `  - ${yq("Legitimate traffic or security testing that matches these keywords")}`,
    `level: ${level}`,
    "",
  ].join("\n");
}
