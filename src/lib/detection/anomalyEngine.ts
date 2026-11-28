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

const payloadOf = (l: ParsedLog) => (l.format === 'apache' ? (l.path ?? '') : (l.username ?? ''));
const isError = (l: ParsedLog) => (l.format === 'apache' ? (l.status ?? 0) >= 400 : l.sshEvent === 'failed_password' || l.sshEvent === 'invalid_user');
const clamp01 = (x: number) => Math.max(0, Math.min(1, x));

/** One AnomalyResult per input log (same order). */
export function analyzeAnomalies(logs: ParsedLog[]): AnomalyResult[] {
  const stats = new Map<string, IpStats>();
  let sum = 0;
  let sumSq = 0;
  for (const l of logs) {
    const len = payloadOf(l).length;
    sum += len;
    sumSq += len * len;
    if (!l.ip) continue;
    let s = stats.get(l.ip);
    if (!s) stats.set(l.ip, (s = { total: 0, errors: 0, endpoints: new Set(), perMinute: new Map() }));
    s.total++;
    if (isError(l)) s.errors++;
    s.endpoints.add(l.format === 'apache' ? payloadOf(l).split('?')[0] : (l.username ?? ''));
    const minute = Math.floor((l.timestamp ? Date.parse(l.timestamp) : l.lineNo * 1000) / 60000);
    s.perMinute.set(minute, (s.perMinute.get(minute) ?? 0) + 1);
  }
  const n = Math.max(logs.length, 1);
  const mean = sum / n;
  const std = Math.sqrt(Math.max(sumSq / n - mean * mean, 0));

  return logs.map((l) => {
    const text = payloadOf(l);
    const entropy = shannonEntropy(text);
    const lengthZScore = std > 0 ? (text.length - mean) / std : 0;
    const s = l.ip ? stats.get(l.ip) : undefined;
    const burstRate = s ? Math.max(...s.perMinute.values()) : 0;
    const errorRatio = s && s.total ? s.errors / s.total : 0;
    const uniqueEndpointRatio = s && s.total ? s.endpoints.size / s.total : 0;

    const triggers: string[] = [];
    let score = 0;
    if (text.length >= 24 && entropy > 4.3) {
      score += clamp01(entropy - 4.3) * 20;
      triggers.push(`High URL entropy: ${entropy.toFixed(2)} bits`);
    }
    if (burstRate >= 30) {
      score += clamp01((burstRate - 30) / 120) * 25;
      triggers.push(`Request burst: ${burstRate} req/min from one IP`);
    }
    if (s && s.total >= 10 && errorRatio >= 0.4) {
      score += clamp01((errorRatio - 0.4) / 0.5) * 30;
      triggers.push(`IP error rate: ${Math.round(errorRatio * 100)}%`);
    }
    if (s && s.total >= 15 && uniqueEndpointRatio > 0.7) {
      score += clamp01((uniqueEndpointRatio - 0.7) / 0.3) * 15;
      triggers.push(`Unique endpoint ratio: ${Math.round(uniqueEndpointRatio * 100)}% (enumeration pattern)`);
    }
    if (lengthZScore > 2) {
      score += clamp01((lengthZScore - 2) / 4) * 15;
      triggers.push(`Unusual payload length: z=${lengthZScore.toFixed(1)}`);
    }
    return { score: Math.round(Math.min(100, score)), triggers, features: { entropy, burstRate, errorRatio, uniqueEndpointRatio, lengthZScore } };
  });
}
