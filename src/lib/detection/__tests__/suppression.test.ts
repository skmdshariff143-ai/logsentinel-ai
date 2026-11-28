import { describe, it, expect } from 'vitest';
import { analyzeLogs } from '../index';
import { apache } from './helpers';

const JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
const one = (path: string, ip = '198.51.100.7') => analyzeLogs(apache(ip, path)).events[0];

describe('benign high-entropy tokens are discounted', () => {
  it.each([
    ['oauth callback', '/auth/callback?code=4/0AY0e-g7Xk9Qp2LmZr8TvB3nWc1HdUfYs6JaEoKxPiNtRbGhVuSqM5wDyC7zA&state=af0ifjsldkjQ7x9Zp3LmVb2NcTr8WyHgUe5KdSa1JoPiFtXqRz'],
    ['next static chunk', '/_next/static/chunks/main-a8f9c2e1.js'],
    ['hashed css', '/assets/app.3f9a8c2b1e.css'],
    ['hashed font', '/fonts/inter-var.9b1c4e2f.woff2'],
    ['uuid path', '/api/orders/550e8400-e29b-41d4-a716-446655440000'],
    ['jwt token param', `/api/session?token=${JWT}`],
    ['jwt in other param', `/api/session?auth=${JWT}`],
    ['cache-busting v param', '/app.js?v=9f8e7d6c5b4a3210'],
  ])('%s is Benign', (_n, path) => {
    const e = one(path);
    expect(e.severity).toBe('Benign');
    expect(e.isThreat).toBe(false);
  });

  it('explains the discount in triggers', () => {
    expect(one(`/api/session?token=${JWT}`).anomaly.triggers.join('|')).toContain('Benign high-entropy token discounted (JWT)');
  });
});

describe('attacks hidden in token parameters still detected', () => {
  it.each([
    ['sqli in state', '/auth/callback?code=abc&state=%27%20UNION%20SELECT%20password%20FROM%20users--'],
    ['xss in token', '/api/x?token=%3Cscript%3Ealert(document.cookie)%3C%2Fscript%3E'],
    ['double-encoded traversal', '/download?f=%252e%252e%252f%252e%252e%252fetc%252fpasswd'],
  ])('%s is High or Critical', (_n, path) => {
    const e = one(path);
    expect(['High', 'Critical']).toContain(e.severity);
    expect(e.isThreat).toBe(true);
  });
});

describe('corroboration', () => {
  it('random high-entropy URLs with a 404 burst from one IP reach Medium', () => {
    const rand = (i: number) => Array.from({ length: 40 }, (_, k) => 'aZ3kP9xQ2mW7vB5nL8cR4tY6uH1jD0fGsEoIiXqMlNbVcTzApK'[(i * 7 + k * 13 + ((k * k) % 11)) % 50]).join('');
    const text = Array.from({ length: 16 }, (_, i) => apache('203.0.113.9', `/${rand(i)}`, { status: 404, ts: `10/Oct/2023:13:55:${String(10 + i).padStart(2, '0')} +0000` })).join('\n');
    const ev = analyzeLogs(text).events;
    expect(ev.some((e) => e.severity === 'Medium')).toBe(true);
    expect(ev.every((e) => e.riskScore <= 64)).toBe(true);
  });

  it('entropy alone (no burst or error trigger) is capped Benign', () => {
    const e = one('/Zk9PqL2mVb7NcTr8WyHgUe5KdSa1JoPiFtXqRzA3');
    expect(e.riskScore).toBeLessThanOrEqual(19);
    expect(e.severity).toBe('Benign');
  });
});
