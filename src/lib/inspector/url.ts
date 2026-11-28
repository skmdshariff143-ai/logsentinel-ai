import { domainToUnicode } from 'node:url';
import { clip, flag, type Flag } from './types';

export const BRANDS = [
  'paypal', 'microsoft', 'office365', 'apple', 'google', 'amazon', 'netflix', 'dhl', 'fedex', 'ups', 'usps', 'chase', 'wellsfargo', 'bankofamerica',
  'hsbc', 'sbi', 'hdfc', 'icici', 'paytm', 'phonepe', 'irs', 'gov', 'coinbase', 'binance', 'metamask', 'wetransfer', 'outlook', 'instagram', 'facebook', 'whatsapp', 'linkedin',
];
const SUSPICIOUS_TLDS = new Set(['top', 'xyz', 'zip', 'mov', 'click', 'country', 'gq', 'tk', 'ml', 'cf', 'ga', 'work', 'support', 'rest', 'cam', 'icu', 'cfd', 'sbs', 'lol']);
const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at', 'rb.gy', 't.ly', 'tiny.cc']);
const CRED_PATHS = ['/login', '/signin', '/verify', '/verify-account', '/reset-mfa', '/secure', '/update-billing', '/wallet', '/webscr', '/account/confirm'];
const BAD_SCHEMES = ['javascript:', 'data:', 'file:', 'vbscript:'];
const OFFICIAL = new Set([
  'microsoft.com', 'live.com', 'office.com', 'office365.com', 'microsoftonline.com', 'outlook.com', 'sharepoint.com', 'onedrive.com', 'google.com', 'googleapis.com', 'gstatic.com',
  'youtube.com', 'apple.com', 'icloud.com', 'amazon.com', 'amazonaws.com', 'paypal.com', 'facebook.com', 'fb.com', 'instagram.com', 'whatsapp.com', 'linkedin.com', 'github.com',
  'github.io', 'stackexchange.com', 'netflix.com', 'dhl.com', 'fedex.com', 'ups.com', 'usps.com', 'chase.com', 'wellsfargo.com', 'bankofamerica.com', 'hsbc.com', 'coinbase.com',
  'binance.com', 'metamask.io', 'irs.gov', 'onlinesbi.sbi', 'hdfcbank.com', 'icicibank.com', 'paytm.com', 'phonepe.com',
]);
const NEIGHBOURS = new Set(['finance', 'apply', 'phase', 'paypay']);
const FREE_HOST_SUFFIX = ['.blob.core.windows.net', '.s3.amazonaws.com', '.web.app', '.pages.dev', '.netlify.app', '.vercel.app', '.ipfs.io', '.dweb.link'];
const FREE_HOSTS = new Set(['storage.googleapis.com', 'firebasestorage.googleapis.com', 'ipfs.io', 'dweb.link', 'cloudflare-ipfs.com']);
const LOGIN_WORDS = ['login', 'signin', 'sign-in', 'verify', 'password', 'account'];
const REDIRECT_PARAMS = new Set(['q', 'u', 'url', 'redirect', 'next', 'continue', 'dest', 'redirect_uri', 'return', 'target']);
const SECOND_LEVEL = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'ne', 'or', 'go']);
const MAX_URL = 2048;

// shortcut: eTLD+1 is a heuristic (country code + common second level), not the full public suffix list.
export function registrable(host: string): { reg: string; label: string; suffix: string; count: number } {
  const p = host.slice(0, 253).split('.').filter(Boolean);
  if (p.length < 2) return { reg: host, label: p[0] ?? '', suffix: '', count: 1 };
  const multi = p.length >= 3 && p[p.length - 1].length === 2 && SECOND_LEVEL.has(p[p.length - 2]);
  const n = multi ? 3 : 2;
  const parts = p.slice(-n);
  return { reg: parts.join('.'), label: parts[0], suffix: parts.slice(1).join('.'), count: n };
}

const CONF: Record<string, string> = {
  '0': 'o', '1': 'l', 'i': 'l', '3': 'e', '5': 's', '$': 's',
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'l', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'ɡ': 'g', 'ӏ': 'l',
  'ο': 'o', 'α': 'a', 'ν': 'v', 'ρ': 'p', 'τ': 't', 'ı': 'l', 'ɑ': 'a', 'ո': 'n', 'ս': 'u',
};
export function skeleton(s: string): string {
  let o = '';
  for (let i = 0; i < s.length; i++) o += CONF[s[i]] ?? s[i];
  return o.split('rn').join('m').split('vv').join('w');
}
const BRAND_SKEL = new Map(BRANDS.map((b) => [b, skeleton(b)]));

/** Levenshtein distance, giving up (returning max+1) once the row minimum exceeds max. */
export function levenshtein(a: string, b: string, max: number): number {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    let min = i;
    for (let j = 1; j <= b.length; j++) {
      const v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      cur.push(v);
      if (v < min) min = v;
    }
    if (min > max) return max + 1;
    prev = cur;
  }
  return prev[b.length];
}

const allowed = (brand: string) => (brand.length >= 7 ? 2 : brand.length >= 5 ? 1 : 0);
const isIPv4 = (h: string) => {
  const p = h.split('.');
  return p.length === 4 && p.every((x) => x.length > 0 && x.length < 4 && Number(x) <= 255 && /^\d+$/.test(x));
};

type Match = 'exact' | 'confusable' | 'embedded' | 'near' | 'prefix' | null;
function matchBrand(label: string, brand: string, subdomain: boolean): Match {
  if (label.length > 63) return null;
  if (label === brand) return 'exact';
  const bs = BRAND_SKEL.get(brand)!;
  const ls = skeleton(label);
  if (ls === bs) return 'confusable';
  if (NEIGHBOURS.has(label)) return null;
  if (label.includes('-')) {
    const toks = label.split('-', 12);
    if (toks.includes(brand)) return 'embedded';
    if (toks.some((t) => skeleton(t) === bs)) return 'confusable';
  }
  if (subdomain && brand.length >= 5 && label.startsWith(brand)) return 'prefix';
  if (label.length >= 4 && label.length <= 30 && allowed(brand) > 0 && (ls !== label || label.includes(brand)) && levenshtein(ls, bs, allowed(brand)) <= allowed(brand)) return 'near';
  return null;
}

/** Signals that depend only on the host name. Never resolves or fetches anything. */
export function hostFlags(hostRaw: string): Flag[] {
  const host = hostRaw.toLowerCase().replace(/\.$/, '').slice(0, 253);
  const out: Flag[] = [];
  if (host.startsWith('[')) return [flag('Credential Phishing URL', 'medium', 'Raw IP address instead of a name', host, 'Real companies use their own web names. A bare number in the address often hides who really runs the site.')];
  if (isIPv4(host)) return [flag('Credential Phishing URL', 'medium', 'Raw IP address instead of a name', host, 'Real companies use their own web names. A bare number in the address often hides who really runs the site.')];

  const labels = host.split('.');
  let uni = host;
  if (labels.some((l) => l.startsWith('xn--'))) {
    uni = domainToUnicode(host) || host;
    out.push(flag('Credential Phishing URL', 'medium', 'Disguised international characters', `${host} displays as ${uni}`, 'The address uses special characters that can look like normal letters, a common trick to imitate a trusted site.'));
    for (const l of uni.split('.')) {
      let latin = false;
      let other = false;
      for (let i = 0; i < l.length; i++) {
        const c = l.charCodeAt(i);
        if ((c >= 97 && c <= 122) || (c >= 48 && c <= 57)) latin = true;
        else if (c >= 0x370) other = true;
      }
      if (latin && other) {
        out.push(flag('Credential Phishing URL', 'high', 'Mixed alphabets in one word', uni, 'Mixing letters from different alphabets is almost only done to fake a well-known name.'));
        break;
      }
    }
  }

  const ulabels = uni.split('.').slice(-12);
  const { reg, label: regLabel, suffix, count } = registrable(ulabels.join('.'));
  const tld = ulabels[ulabels.length - 1];
  const subs = ulabels.slice(0, Math.max(0, ulabels.length - count));
  const susTld = SUSPICIOUS_TLDS.has(tld);
  const regIsBrand = BRANDS.includes(regLabel) && !susTld;

  let brandHit = OFFICIAL.has(reg);
  for (const brand of brandHit ? [] : BRANDS) {
    if (brand === 'gov' && suffix.split('.').includes('gov')) continue;
    const m = matchBrand(regLabel, brand, false);
    if (m === 'exact' && susTld) {
      out.push(flag('Credential Phishing URL', 'high', `Famous brand name on an unusual ending`, reg, `"${brand}" is normally used with its official address, not a ".${tld}" one.`));
      brandHit = true;
    } else if (m === 'confusable' || m === 'near') {
      out.push(flag('Credential Phishing URL', 'high', 'Look-alike of a well-known brand', reg, `"${regLabel}" is made to look like "${brand}" using swapped or similar characters.`));
      brandHit = true;
    } else if (m === 'embedded') {
      out.push(flag('Credential Phishing URL', 'medium', 'Brand name inside a different domain', reg, `The real site name here is "${reg}", not ${brand}. Scammers add a brand name to borrow trust.`));
      brandHit = true;
    }
    if (brandHit) break;
  }
  if (!regIsBrand && !brandHit) {
    for (const brand of BRANDS) {
      if (brand === 'gov' && suffix.split('.').includes('gov')) continue;
      const hit = subs.find((s) => {
        const m = matchBrand(s, brand, true);
        return m === 'exact' || m === 'embedded' || m === 'prefix' || m === 'confusable';
      });
      if (hit) {
        out.push(flag('Credential Phishing URL', 'high', 'Brand name used as a decoy in the address', host, `The address starts with "${hit}" to look official, but the site really belongs to "${reg}".`));
        break;
      }
    }
  }

  if (ulabels.length > 4) out.push(flag('Credential Phishing URL', 'medium', 'Unusually many address parts', host, 'Very long chains of dots are used to bury the real site name where people will not look.'));
  if (susTld) out.push(flag('Credential Phishing URL', 'medium', 'Address ending often used in scams', `.${tld}`, `The ending ".${tld}" is cheap to buy and heavily used by scammers.`, tld === 'zip' || tld === 'mov' ? 30 : undefined));
  if (SHORTENERS.has(reg) || SHORTENERS.has(host)) out.push(flag('Suspicious Link', 'medium', 'Shortened link hides the destination', host, 'You cannot see where this link really goes until you click it.'));
  return out;
}

function authorityHost(s: string, hasScheme: boolean): string {
  let a = hasScheme ? s.slice(s.indexOf('://') + 3) : s;
  let end = a.length;
  for (const ch of ['/', '?', '#']) {
    const i = a.indexOf(ch);
    if (i >= 0 && i < end) end = i;
  }
  a = a.slice(0, end);
  a = a.slice(a.lastIndexOf('@') + 1);
  const colon = a.lastIndexOf(':');
  return (colon > 0 && !a.startsWith('[') ? a.slice(0, colon) : a).toLowerCase();
}

export function analyzeUrl(raw: string): Flag[] {
  const s = raw.trim().slice(0, MAX_URL);
  const lower = s.toLowerCase();
  const bad = BAD_SCHEMES.find((p) => lower.startsWith(p));
  if (bad) return [flag('Suspicious Link', 'high', `Unsafe link type (${bad})`, s, 'This is not a normal website address. It can run code or open a local file instead of showing a page.')];
  const sep = s.indexOf('://');
  const hasScheme = sep > 0 && sep < 10;
  let u: URL;
  try {
    u = new URL(hasScheme ? s : `http://${s}`);
  } catch {
    return [flag('Suspicious Link', 'low', 'Malformed link', s, 'This does not parse as a valid web address, which can be a sign of tampering.')];
  }
  const out: Flag[] = [];
  const orig = authorityHost(s, hasScheme);
  if (isIPv4(u.hostname) && orig !== u.hostname) {
    out.push(flag('Credential Phishing URL', 'high', 'Disguised IP address', `${orig} is really ${u.hostname}`, 'The address is written as a number in an unusual format, a trick to hide a raw server address.'));
  }
  out.push(...hostFlags(u.hostname));

  if (u.username || u.password) {
    out.push(flag('Credential Phishing URL', u.username.includes('.') ? 'high' : 'medium', 'Fake "owner" before the @ sign', `${u.username}@${u.hostname}`, `Everything before the @ is ignored. You would really land on "${u.hostname}".`));
  }
  const path = (u.pathname + u.search).toLowerCase();
  const cred = CRED_PATHS.find((p) => path.includes(p));
  const hostRisky = out.length > 0;
  if (cred) out.push(flag('Credential Phishing URL', hostRisky ? 'medium' : 'low', 'Asks you to sign in or verify', `${u.pathname}`, 'Pages that ask you to log in or verify an account are the main way passwords get stolen.'));
  if (cred && hasScheme && u.protocol === 'http:') out.push(flag('Credential Phishing URL', 'medium', 'Login page without encryption', u.origin, 'A real sign-in page is always protected (https). This one is not.'));

  const host = u.hostname.replace(/^www\./, '');
  if (FREE_HOSTS.has(host) || FREE_HOST_SUFFIX.some((s) => host.endsWith(s)) || u.pathname.toLowerCase().startsWith('/ipfs/')) {
    const kw = LOGIN_WORDS.some((w) => path.includes(w));
    if (kw || path.includes('.htm')) out.push(flag('Credential Phishing URL', 'medium', 'Login page hosted on a file-sharing or free hosting service', host + u.pathname, 'Real companies sign you in on their own site. A login or form page on a free hosting or file-sharing service is a common phishing set-up.', kw ? 35 : undefined));
  }
  let n = 0;
  for (const [k, v] of u.searchParams) {
    if (++n > 30) break;
    if (!REDIRECT_PARAMS.has(k.toLowerCase())) continue;
    const t = v.trim().toLowerCase();
    if (!(t.startsWith('http://') || t.startsWith('https://') || t.startsWith('//'))) continue;
    try {
      const target = new URL(t.startsWith('//') ? `http:${t}` : t).hostname;
      if (registrable(target).reg !== registrable(host).reg) {
        out.push(flag('Suspicious Link', 'medium', 'Link forwards you to another site', `${k}=${v}`, 'This address quietly sends you to a different website after you click.'));
        break;
      }
    } catch {
      /* unparsable redirect target: ignore */
    }
  }
  let pct = 0;
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) === 37) pct++;
  if (raw.trim().length > 300 || pct >= 15) out.push(flag('Suspicious Link', 'low', 'Very long or heavily encoded address', clip(s, 80), 'Long, coded-looking addresses are often used to hide where a link really leads.'));
  return out;
}

const TRIM = '<>()[]{}"\',;.!';
/** Bounded scan for links in free text: http(s) anywhere, www., and known shorteners. */
export function extractUrls(text: string, max = 10): string[] {
  const out: string[] = [];
  const toks = text.split(/\s+/, 3000);
  for (const t of toks) {
    if (out.length >= max) break;
    const lt = t.toLowerCase();
    let start = lt.indexOf('http://');
    const s2 = lt.indexOf('https://');
    if (s2 >= 0 && (start < 0 || s2 < start)) start = s2;
    let cand = '';
    if (start >= 0) cand = t.slice(start);
    else if (lt.startsWith('www.') || SHORTENERS.has(lt.split('/', 1)[0].replace(/^[<([]+/, ''))) cand = t;
    if (!cand) continue;
    let e = 0;
    while (e < cand.length && e < MAX_URL && !'<>"\'`'.includes(cand[e]) && cand[e] !== ')') e++;
    cand = cand.slice(0, e);
    let a = 0;
    let b = cand.length;
    while (a < b && TRIM.includes(cand[a])) a++;
    while (b > a && TRIM.includes(cand[b - 1])) b--;
    cand = cand.slice(a, b);
    if (cand.length > 3 && !out.includes(cand)) out.push(cand);
  }
  return out;
}
