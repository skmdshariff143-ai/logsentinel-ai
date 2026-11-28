import type { AnomalyResult, ParsedLog } from './types';

export function shannonEntropy(s: string): number {
  if (!s) return 0;
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  const n = [...s].length;
  for (const f of freq.values()) {
    const p = f / n;
    h -= p * Math.log2(p);
  }
  return h;
}

interface IpStats {
  total: number;
  errors: number;
  endpoints: Set<string>;
  perMinute: Map<number, number>;
}

const FIXED = '<X>';
const BENIGN_PARAMS = new Set(['code', 'state', 'token', 'access_token', 'id_token', 'refresh_token', 'nonce', 'session_state', 'sid', 'v']);
const ASSET_EXTS = new Set(['js', 'css', 'woff2', 'woff', 'map', 'png', 'svg', 'jpg', 'webp']);
const MAX_PARAMS = 100;
const KIND_ORDER = ['JWT', 'UUID', 'OAuth/session param', 'static asset hash'];

// All token detection below is single-pass charCode scanning: no regex backtracking, so cost is O(n) on adversarial input.
const isDigit = (c: number) => c >= 48 && c <= 57;
const isHex = (c: number) => isDigit(c) || (c >= 97 && c <= 102) || (c >= 65 && c <= 70);
const isWord = (c: number) => isDigit(c) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
const isB64u = (c: number) => isWord(c) || c === 45;

function uuidAt(s: string, i: number): boolean {
  if (i + 36 > s.length) return false;
  for (let k = 0; k < 36; k++) {
    const c = s.charCodeAt(i + k);
    if (k === 8 || k === 13 || k === 18 || k === 23 ? c !== 45 : !isHex(c)) return false;
  }
  return true;
}

/** Replaces word-bounded UUIDs; returns null when there are none. */
function replaceUuids(s: string): string | null {
  let out = '';
  let last = 0;
  for (let i = 0; i + 36 <= s.length; ) {
    if ((i === 0 || !isWord(s.charCodeAt(i - 1))) && uuidAt(s, i) && (i + 36 === s.length || !isWord(s.charCodeAt(i + 36)))) {
      out += s.slice(last, i) + FIXED;
      i += 36;
      last = i;
    } else i++;
  }
  return last ? out + s.slice(last) : null;
}

/** Three base64url segments, the first starting 'eyJ' (a JSON header). */
function isJwt(s: string): boolean {
  if (s.length < 30 || s.length > 2600 || !s.startsWith('eyJ')) return false;
  let seg = 0;
  let len = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 46) {
      if (len < (seg ? 8 : 11) || len > (seg ? 1024 : 512) || ++seg > 2) return false;
      len = 0;
    } else if (isB64u(c)) len++;
    else return false;
  }
  return seg === 2 && len >= 8 && len <= 1024;
}

/** `name[-.]<6-64 word chars>.<ext>` -> `name[-.]<X>.<ext>`, scanning backwards from the last dot. */
function stripAssetHash(seg: string): string | null {
  const dot = seg.lastIndexOf('.');
  if (dot <= 0 || !ASSET_EXTS.has(seg.slice(dot + 1))) return null;
  let i = dot - 1;
  while (i >= 0 && dot - 1 - i < 65 && isWord(seg.charCodeAt(i))) i--;
  const run = dot - 1 - i;
  const sep = i >= 0 ? seg.charCodeAt(i) : 0;
  return run >= 6 && run <= 64 && (sep === 45 || sep === 46) ? seg.slice(0, i + 1) + FIXED + seg.slice(dot) : null;
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s).toLowerCase();
  } catch {
    return s.toLowerCase();
  }
}

/** Replaces known benign high-entropy tokens with a fixed placeholder so entropy reflects the remaining structure. Anomaly scoring only: rules still see the original path. */
export function discountBenignTokens(path: string): { text: string; kinds: string[] } {
  const kinds = new Set<string>();
  const q = path.indexOf('?');
  let p = q < 0 ? path : path.slice(0, q);
  let tail = '';
  const ns = p.indexOf('/_next/static/');
  if (ns >= 0) {
    kinds.add('static asset hash');
    tail = `/_next/static/${FIXED}`;
    p = p.slice(0, ns);
  }
  const segs = p.split('/');
  for (let i = 0; i < segs.length; i++) {
    if (isJwt(segs[i])) {
      segs[i] = FIXED;
      kinds.add('JWT');
      continue;
    }
    const u = replaceUuids(segs[i]);
    if (u !== null) {
      segs[i] = u;
      kinds.add('UUID');
    }
    if (i === segs.length - 1 && !tail) {
      const a = stripAssetHash(segs[i]);
      if (a !== null) {
        segs[i] = a;
        kinds.add('static asset hash');
      }
    }
  }
  let text = segs.join('/') + tail;
  if (q >= 0) {
    // shortcut: pairs past the first 100 are left untouched; raise MAX_PARAMS if tokens appear later in huge query strings
    const pairs = path.slice(q + 1).split('&');
    for (let i = 0; i < Math.min(pairs.length, MAX_PARAMS); i++) {
      const eq = pairs[i].indexOf('=');
      if (eq < 0) continue;
      let v = pairs[i].slice(eq + 1);
      if (isJwt(v)) {
        v = FIXED;
        kinds.add('JWT');
      } else {
        const u = replaceUuids(v);
        if (u !== null) {
          v = u;
          kinds.add('UUID');
        }
      }
      if (v !== '' && v !== FIXED && BENIGN_PARAMS.has(safeDecode(pairs[i].slice(0, eq)))) {
        v = FIXED;
        kinds.add('OAuth/session param');
      }
      pairs[i] = `${pairs[i].slice(0, eq + 1)}${v}`;
    }
    text += `?${pairs.join('&')}`;
  }
  return { text, kinds: KIND_ORDER.filter((k) => kinds.has(k)) };
}

const isWeb = (l: ParsedLog) => l.format === 'apache' || l.format === 'json';
const payloadOf = (l: ParsedLog) => (isWeb(l) ? (l.path ?? '') : (l.username ?? ''));
const isError = (l: ParsedLog) => (isWeb(l) ? (l.status ?? 0) >= 400 : l.sshEvent === 'failed_password' || l.sshEvent === 'invalid_user');
const clamp01 = (x: number) => Math.max(0, Math.min(1, x));

/** One AnomalyResult per input log (same order). */
export function analyzeAnomalies(logs: ParsedLog[]): AnomalyResult[] {
  const stats = new Map<string, IpStats>();
  const discounted = logs.map((l) => discountBenignTokens(payloadOf(l)));
  let sum = 0;
  let sumSq = 0;
  for (const [i, l] of logs.entries()) {
    const len = discounted[i].text.length;
    sum += len;
    sumSq += len * len;
    if (!l.ip) continue;
    let s = stats.get(l.ip);
    if (!s) stats.set(l.ip, (s = { total: 0, errors: 0, endpoints: new Set(), perMinute: new Map() }));
    s.total++;
    if (isError(l)) s.errors++;
    s.endpoints.add(isWeb(l) ? payloadOf(l).split('?')[0] : (l.username ?? ''));
    const minute = Math.floor((l.timestamp ? Date.parse(l.timestamp) : l.lineNo * 1000) / 60000);
    s.perMinute.set(minute, (s.perMinute.get(minute) ?? 0) + 1);
  }
  const n = Math.max(logs.length, 1);
  const mean = sum / n;
  const std = Math.sqrt(Math.max(sumSq / n - mean * mean, 0));

  return logs.map((l, i) => {
    const { text, kinds } = discounted[i];
    const entropy = shannonEntropy(text);
    const lengthZScore = std > 0 ? (text.length - mean) / std : 0;
    const s = l.ip ? stats.get(l.ip) : undefined;
    const burstRate = s ? Math.max(...s.perMinute.values()) : 0;
    const errorRatio = s && s.total ? s.errors / s.total : 0;
    const uniqueEndpointRatio = s && s.total ? s.endpoints.size / s.total : 0;

    const triggers: string[] = [];
    const drivers: NonNullable<AnomalyResult['drivers']> = [];
    let score = 0;
    if (text.length >= 24 && entropy > 4.3) {
      score += clamp01(entropy - 4.3) * 20;
      triggers.push(`High URL entropy: ${entropy.toFixed(2)} bits`);
      drivers.push('entropy');
    }
    if (burstRate >= 30) {
      score += clamp01((burstRate - 30) / 120) * 25;
      triggers.push(`Request burst: ${burstRate} req/min from one IP`);
      drivers.push('burst');
    }
    if (s && s.total >= 10 && errorRatio >= 0.4) {
      score += clamp01((errorRatio - 0.4) / 0.5) * 30;
      triggers.push(`IP error rate: ${Math.round(errorRatio * 100)}%`);
      drivers.push('errorRate');
    }
    if (s && s.total >= 15 && uniqueEndpointRatio > 0.7) {
      score += clamp01((uniqueEndpointRatio - 0.7) / 0.3) * 15;
      triggers.push(`Unique endpoint ratio: ${Math.round(uniqueEndpointRatio * 100)}% (enumeration pattern)`);
      drivers.push('enumeration');
    }
    if (lengthZScore > 2) {
      score += clamp01((lengthZScore - 2) / 4) * 15;
      triggers.push(`Unusual payload length: z=${lengthZScore.toFixed(1)}`);
      drivers.push('length');
    }
    if (kinds.length) triggers.push(`Benign high-entropy token discounted (${kinds.join(', ')})`);
    return { score: Math.round(Math.min(100, score)), triggers, drivers, features: { entropy, burstRate, errorRatio, uniqueEndpointRatio, lengthZScore } };
  });
}
