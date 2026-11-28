const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const p2 = (n: number) => String(n).padStart(2, "0");
const hms = (d: Date) => `${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;

function tzOffset(d: Date): string {
  const m = -d.getTimezoneOffset();
  return `${m < 0 ? "-" : "+"}${p2(Math.floor(Math.abs(m) / 60))}${p2(Math.abs(m) % 60)}`;
}

/** Apache combined-log time, e.g. 28/Nov/2026:19:35:27 +0530 */
export const apacheTime = (d: Date) => `${p2(d.getDate())}/${MON[d.getMonth()]}/${d.getFullYear()}:${hms(d)} ${tzOffset(d)}`;
/** Syslog time, e.g. Nov 28 19:35:27 */
export const syslogTime = (d: Date) => `${MON[d.getMonth()]} ${String(d.getDate()).padStart(2, " ")} ${hms(d)}`;

export type Rng = () => number;
export function mulberry32(seed: number): Rng {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const pick = <T,>(r: Rng, a: readonly T[]): T => a[Math.floor(r() * a.length)];
const int = (r: Rng, lo: number, hi: number) => lo + Math.floor(r() * (hi - lo + 1));
const hex = (r: Rng, n: number) => Array.from({ length: n }, () => "0123456789abcdef"[int(r, 0, 15)]).join("");
const uuid = (r: Rng) => `${hex(r, 8)}-${hex(r, 4)}-4${hex(r, 3)}-a${hex(r, 3)}-${hex(r, 12)}`;
const ip = (r: Rng) => `${pick(r, [10, 172, 192, 73, 104, 52])}.${int(r, 0, 250)}.${int(r, 0, 250)}.${int(r, 2, 250)}`;

const UA = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
];
const PAGES = ["/", "/about", "/pricing", "/blog/getting-started", "/docs/api", "/contact", "/login", "/dashboard"];
const USERS = ["alice", "bob", "deploy", "ubuntu", "carol"];

function apache(d: Date, addr: string, path: string, status: number, bytes: number, ua: string, method = "GET", ref = "-") {
  return `${addr} - - [${apacheTime(d)}] "${method} ${path} HTTP/1.1" ${status} ${bytes} "${ref}" "${ua}"`;
}

function benign(r: Rng, d: Date): string[] {
  const a = ip(r);
  const ua = pick(r, UA);
  const k = r();
  if (k < 0.3) return [apache(d, a, pick(r, PAGES), 200, int(r, 800, 24000), ua, "GET", "https://example.com/")];
  if (k < 0.5) return [apache(d, a, `/_next/static/chunks/${hex(r, 16)}.js`, 200, int(r, 4000, 90000), ua, "GET", "https://example.com/")];
  if (k < 0.62) {
    const q = `code=${hex(r, 40)}&state=${hex(r, 32)}`;
    return [apache(d, a, `/api/auth/callback/google?${q}`, 302, 0, ua)];
  }
  if (k < 0.78) return [apache(d, a, `/api/v1/orders/${uuid(r)}`, 200, int(r, 300, 3000), ua)];
  if (k < 0.86) return [apache(d, "10.0.0.5", "/healthz", 200, 2, "kube-probe/1.29")];
  const u = pick(r, USERS);
  return [`${syslogTime(d)} web01 sshd[${int(r, 1000, 30000)}]: Accepted password for ${u} from ${a} port ${int(r, 40000, 65000)} ssh2`];
}

function attack(r: Rng, d: Date): string[] {
  const a = `${pick(r, [45, 185, 91, 203])}.${int(r, 0, 250)}.${int(r, 0, 250)}.${int(r, 2, 250)}`;
  const k = r();
  const ua = pick(r, UA);
  if (k < 0.2) return [apache(d, a, "/products?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--", 200, 512, "sqlmap/1.8")];
  if (k < 0.38) return [apache(d, a, "/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E", 200, 640, ua)];
  if (k < 0.52) return [apache(d, a, "/download?file=../../../../etc/passwd", 200, 1200, ua)];
  if (k < 0.66) return [apache(d, a, "/ping?host=127.0.0.1%3B%20cat%20/etc/shadow", 200, 300, ua)];
  if (k < 0.78) return [apache(d, a, "/wp-login.php", 404, 196, "Nikto/2.5.0")];
  const port = int(r, 40000, 65000);
  const pid = int(r, 1000, 30000);
  return Array.from({ length: int(r, 5, 6) }, () => `${syslogTime(d)} web01 sshd[${pid}]: Failed password for ${pick(r, ["root", "admin"])} from ${a} port ${port} ssh2`);
}

const API_PATHS = ["/api/v2/orders", "/api/v2/users/me", "/api/v2/products", "/api/v2/checkout", "/api/health"];
const SSRF_URLS = [
  "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
  "http://metadata.google.internal/computeMetadata/v1/",
  "http://localhost:6379/",
];
// {"alg":"none","typ":"JWT"} . {"sub":"admin","role":"admin"} . (empty signature)
const ALG_NONE_JWT = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9.";

/** Pino/Vercel-style JSON access log line. */
function json(d: Date, fields: Record<string, unknown>): string {
  return JSON.stringify({ time: d.toISOString(), level: "info", ...fields });
}

function jsonBenign(r: Rng, d: Date): string {
  const path = pick(r, API_PATHS);
  return json(d, { msg: "request completed", ip: ip(r), method: "GET", path, status: pick(r, [200, 200, 200, 201, 304]), bytes: int(r, 200, 8000), userAgent: pick(r, UA), requestId: uuid(r) });
}

function jsonAttack(r: Rng, d: Date): string {
  const a = `${pick(r, [45, 185, 91, 203])}.${int(r, 0, 250)}.${int(r, 0, 250)}.${int(r, 2, 250)}`;
  const base = { level: "warn", ip: a, userAgent: "python-requests/2.32", requestId: uuid(r) };
  if (r() < 0.5) {
    const url = `/api/v2/fetch?url=${encodeURIComponent(pick(r, SSRF_URLS))}`;
    return json(d, { ...base, msg: "request completed", method: "GET", path: url, status: 200, bytes: 940 });
  }
  return json(d, { ...base, msg: "jwt accepted", method: "GET", path: "/api/v2/admin/users", status: 200, bytes: 2210, authorization: `Bearer ${ALG_NONE_JWT}` });
}

/** One POST worth of lines: usually 1 benign line, occasionally an attack, sometimes as a JSON line (SSH bursts return 5-6 lines). */
export function nextBatch(r: Rng, now: Date = new Date()): string[] {
  const k = r();
  if (k < 0.06) return attack(r, now);
  if (k < 0.1) return [jsonAttack(r, now)];
  if (k < 0.25) return [jsonBenign(r, now)];
  return benign(r, now);
}

export const nextDelay = (r: Rng) => int(r, 500, 1000);
