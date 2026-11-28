// Shared helpers for the synthetic log generators (seeded, deterministic).
export interface Rng {
  next(): number;
  int(lo: number, hi: number): number; // inclusive
  pick<T>(a: readonly T[]): T;
  chance(p: number): boolean;
}

export function makeRng(seed: number): Rng {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    next,
    int: (lo, hi) => lo + Math.floor(next() * (hi - lo + 1)),
    pick: (arr) => arr[Math.floor(next() * arr.length)],
    chance: (p) => next() < p,
  };
}

export const ipv4 = (r: Rng) => `${r.pick([23, 45, 66, 82, 91, 104, 130, 151, 176, 185, 203])}.${r.int(1, 254)}.${r.int(1, 254)}.${r.int(1, 254)}`;

const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const p2 = (n: number) => String(n).padStart(2, '0');

export function apacheLine(o: { ip: string; t: number; method?: string; path: string; status: number; bytes?: number; ref?: string; ua: string }): string {
  const d = new Date(o.t);
  const ts = `${p2(d.getUTCDate())}/${MON[d.getUTCMonth()]}/${d.getUTCFullYear()}:${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())} +0000`;
  return `${o.ip} - - [${ts}] "${o.method ?? 'GET'} ${o.path} HTTP/1.1" ${o.status} ${o.bytes ?? 512} "${o.ref ?? '-'}" "${o.ua}"`;
}

export function sshLine(t: number, msg: string, pid = 1000): string {
  const d = new Date(t);
  return `${MON[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, ' ')} ${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())} web01 sshd[${pid}]: ${msg}`;
}

export const BROWSER_UAS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15',
  'Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1',
] as const;
export const BOT_UAS = ['Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'curl/8.4.0', 'kube-probe/1.28', 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)'] as const;

const q = (s: string) => encodeURIComponent(s).replace(/%20/g, '+');
export const HARD_NEGATIVE_SEARCHES = [
  'select a seat', 'union station parking', "O'Brien catering", 'drop shipping guide', 'javascript tutorial', 'how to script a play',
  'order by date', "rock 'n' roll history", 'alert system manual', 'update your password', 'insert coin arcade', 'delete account help',
  'shell company law', 'ping pong table', 'echo dot setup', 'id card renewal', 'cat food', 'sql course for beginners', 'Mc\'Donald family',
];

export interface WebReq { method: string; path: string; status: number; ref: string; bytes: number }

/** One realistic benign web request. */
export function benignWebRequest(r: Rng): WebReq {
  const x = r.next();
  const ref = r.chance(0.4) ? 'https://www.google.com/' : '-';
  if (x < 0.22) return { method: 'GET', path: r.pick(['/', '/about', '/pricing', '/contact', '/blog', '/products', '/faq', '/careers']), status: 200, ref, bytes: r.int(2000, 40000) };
  if (x < 0.4) return { method: 'GET', path: `${r.pick(['/static/app.js', '/static/main.css', '/images/logo.png', '/images/hero.jpg', '/static/vendor.js'])}?v=${r.int(1, 9)}`, status: r.chance(0.2) ? 304 : 200, ref, bytes: r.int(500, 90000) };
  if (x < 0.55) return { method: 'GET', path: `/api/v1/items?id=${r.int(1, 500)}&sort=${r.pick(['name', 'price', 'date'])}`, status: 200, ref: '-', bytes: r.int(200, 5000) };
  if (x < 0.65) return { method: 'GET', path: `/products/${r.pick(['shoes', 'shirts', 'hats', 'bags'])}?page=${r.int(1, 8)}`, status: 200, ref, bytes: r.int(3000, 30000) };
  if (x < 0.78) return { method: 'GET', path: `/search?q=${q(r.pick(HARD_NEGATIVE_SEARCHES))}`, status: 200, ref, bytes: r.int(1000, 9000) };
  if (x < 0.84) return { method: 'POST', path: '/login', status: r.pick([302, 302, 401]), ref: 'https://shop.example.com/login', bytes: r.int(0, 600) };
  if (x < 0.88) return { method: 'POST', path: '/api/comments', status: 201, ref: '-', bytes: 128 };
  if (x < 0.93) return { method: 'GET', path: r.pick(['/favicon.ico', '/old-page', '/apple-touch-icon.png', '/missing-image.png']), status: 404, ref, bytes: 196 };
  if (x < 0.96) return { method: 'GET', path: '/blog/old-post', status: 301, ref, bytes: 0 };
  return { method: 'GET', path: r.pick(['/healthz', '/robots.txt', '/sitemap.xml']), status: 200, ref: '-', bytes: 64 };
}

export function benignUa(r: Rng, path: string): string {
  if (path === '/healthz') return r.pick(['curl/8.4.0', 'kube-probe/1.28']);
  return r.chance(0.08) ? r.pick(BOT_UAS) : r.pick(BROWSER_UAS);
}

export const urlEnc = (s: string) => encodeURI(s).replace(/'/g, '%27');
