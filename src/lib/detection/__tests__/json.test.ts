import { describe, it, expect } from 'vitest';
import { analyzeLogs, parseLogs } from '../index';
import { apache, ssh } from './helpers';

const j = (o: unknown) => JSON.stringify(o);
const b64u = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (header: unknown, sig = 'c2lnbmF0dXJlLXZhbHVl') => `${b64u(header)}.${b64u({ sub: '42', iat: 1700000000 })}.${sig}`;
const run = (...lines: string[]) => analyzeLogs(lines.join('\n'));
const one = (o: unknown) => run(j(o)).events[0];
const T0 = 1_700_000_000_000;

describe('JSON parsing', () => {
  it('Vercel-style flat event', () => {
    const [l] = parseLogs(j({ timestamp: T0, method: 'GET', path: '/api/items?id=1', statusCode: 200, clientIp: '203.0.113.9', userAgent: 'Mozilla/5.0', bytes: 12 }));
    expect(l).toMatchObject({ format: 'json', ip: '203.0.113.9', method: 'GET', path: '/api/items?id=1', status: 200, userAgent: 'Mozilla/5.0', bytes: 12, timestamp: '2023-11-14T22:13:20.000Z' });
  });
  it('Pino with nested req/res, numeric level and epoch ms', () => {
    const [l] = parseLogs(j({ level: 30, time: T0, req: { method: 'POST', url: '/orders', headers: { 'user-agent': 'curl/8' }, remoteAddress: '198.51.100.4' }, res: { statusCode: 201 }, msg: 'request completed' }));
    expect(l).toMatchObject({ format: 'json', ip: '198.51.100.4', method: 'POST', path: '/orders', status: 201, userAgent: 'curl/8', message: 'request completed', level: 'info', timestamp: '2023-11-14T22:13:20.000Z' });
  });
  it('Winston message and level', () => {
    const [l] = parseLogs(j({ level: 'error', message: 'db timeout', timestamp: '2024-03-05T08:00:00.000Z' }));
    expect(l).toMatchObject({ format: 'json', message: 'db timeout', level: 'error', timestamp: '2024-03-05T08:00:00.000Z', ip: null });
  });
  it('CloudWatch with a nested JSON @message', () => {
    const inner = j({ ip: '203.0.113.7', path: '/x', status: 500, msg: 'boom' });
    const [l] = parseLogs(j({ '@timestamp': '2024-03-05T08:00:00.000Z', '@message': inner, '@logStream': 's' }));
    expect(l).toMatchObject({ format: 'json', ip: '203.0.113.7', path: '/x', status: 500, message: 'boom', timestamp: '2024-03-05T08:00:00.000Z' });
  });
  it('CloudWatch with a plain-text @message', () => {
    const [l] = parseLogs(j({ '@timestamp': '2024-03-05T08:00:00.000Z', '@message': 'START RequestId: abc' }));
    expect(l).toMatchObject({ format: 'json', message: 'START RequestId: abc' });
  });
  it('Docker wrapper around an Apache line yields an apache event', () => {
    const inner = apache('203.0.113.5', "/p?id=1' UNION SELECT 1,2--");
    const e = one({ log: inner + '\n', stream: 'stdout', time: '2023-10-10T13:55:36.000Z' });
    expect(e.log.format).toBe('apache');
    expect(e.log.ip).toBe('203.0.113.5');
    expect(e.category).toBe('SQL Injection');
  });
  it('Docker wrapper around plain text keeps it as the message', () => {
    const [l] = parseLogs(j({ log: 'Server listening on 3000\n', stream: 'stdout', time: '2023-10-10T13:55:36.000Z' }));
    expect(l).toMatchObject({ format: 'json', message: 'Server listening on 3000', timestamp: '2023-10-10T13:55:36.000Z' });
  });
  it('epoch seconds and milliseconds give the same timestamp', () => {
    const [s, ms] = parseLogs([j({ time: 1_700_000_000, path: '/' }), j({ time: T0, path: '/' })].join('\n'));
    expect(s.timestamp).toBe(ms.timestamp);
  });
  it('takes the rightmost valid x-forwarded-for address (header and flat key)', () => {
    const [a, b] = parseLogs([j({ headers: { 'x-forwarded-for': '198.51.100.4, 10.0.0.1' }, path: '/' }), j({ 'x-forwarded-for': '198.51.100.5, 10.0.0.1', path: '/' })].join('\n'));
    expect(a.ip).toBe('10.0.0.1');
    expect(b.ip).toBe('10.0.0.1');
  });
  it('skips invalid trailing x-forwarded-for entries and prefers a top-level ip', () => {
    const [a, b] = parseLogs([j({ 'x-forwarded-for': '198.51.100.4, unknown', path: '/' }), j({ ip: '203.0.113.7', headers: { 'x-forwarded-for': '8.8.8.8' }, path: '/' })].join('\n'));
    expect(a.ip).toBe('198.51.100.4');
    expect(b.ip).toBe('203.0.113.7');
  });
  it('does not read fields through a __proto__ header key', () => {
    const line = '{"req":{"headers":{"__proto__":{"x-forwarded-for":"8.8.8.8"}}},"path":"/x"}';
    expect(parseLogs(line)[0].ip).toBeNull();
  });
  it('strips scheme and host from an absolute URL', () => {
    expect(parseLogs(j({ url: 'https://api.example.com/v1/users?id=1', ip: '1.2.3.4' }))[0].path).toBe('/v1/users?id=1');
    expect(parseLogs(j({ url: 'https://api.example.com', ip: '1.2.3.4' }))[0].path).toBe('/');
  });
  it('rejects a non-IP address string', () => {
    expect(parseLogs(j({ ip: '1.2.3.4; rm -rf /', path: '/' }))[0].ip).toBeNull();
  });
  it.each(['{"a":', '{', '[1,2,3]', '{"path": "/x"} trailing'])('malformed or non-object line %j becomes unknown without throwing', (line) => {
    const r = run(line);
    expect(r.events[0].log.format).toBe('unknown');
  });
  it('mixed file: formats are kept per line and the majority wins', () => {
    const r = run(j({ path: '/a', ip: '1.1.1.1', status: 200 }), j({ path: '/b', ip: '1.1.1.2', status: 200 }), apache('1.1.1.3', '/c'), ssh('Oct 10 13:55:36', 'Accepted password for bob from 10.0.0.2 port 22 ssh2'), 'garbage');
    expect(r.events.map((e) => e.log.format)).toEqual(['json', 'json', 'apache', 'ssh', 'unknown']);
    expect(r.summary.format).toBe('json');
  });
});

describe('JSON rules', () => {
  it('web signatures apply to the JSON path', () => {
    const e = one({ method: 'GET', path: "/p?id=1' UNION SELECT password FROM users--", status: 200, ip: '203.0.113.9' });
    expect(e.category).toBe('SQL Injection');
    expect(e.isThreat).toBe(true);
  });
  it('scanner signature applies to the JSON user agent', () => {
    expect(one({ path: '/', status: 200, ip: '203.0.113.9', userAgent: 'sqlmap/1.7' }).category).toBe('Vulnerability Scanner');
  });
  it('message-only injection is flagged with lower confidence than the same payload in the path', () => {
    const payload = "x' UNION SELECT password FROM users--";
    const m = one({ level: 'warn', message: `bad input ${payload}`, ip: '203.0.113.9' });
    const p = one({ path: `/p?q=${payload}`, ip: '203.0.113.9' });
    expect(m.category).toBe('SQL Injection');
    expect(m.rule.confidence).toBeLessThan(p.rule.confidence);
  });
  it.each(['user selected an item', 'SELECT query took 12ms', 'order by date applied', 'Server started'])('benign message %j is not flagged', (message) => {
    expect(one({ level: 'info', message, ip: '203.0.113.9' }).isThreat).toBe(false);
  });
});

describe('SSRF', () => {
  it.each([
    ['cloud metadata IP', '/fetch?url=http://169.254.169.254/latest/meta-data/iam/security-credentials/'],
    ['GCP metadata host', '/fetch?url=http%3A%2F%2Fmetadata.google.internal%2FcomputeMetadata%2Fv1%2F'],
    ['localhost', '/proxy?target=http://localhost:8080/admin'],
    ['private range', '/img?image=http://192.168.1.10/secret.png'],
    ['decimal loopback', '/proxy?target=http://2130706433/admin'],
    ['hex loopback', '/proxy?dest=http://0x7f000001/'],
    ['gopher', '/fetch?url=gopher://127.0.0.1:6379/_INFO'],
    ['dict', '/fetch?uri=dict://127.0.0.1:11211/stats'],
    ['file scheme in a URL param', '/fetch?url=file:///app/secrets.json'],
    ['ipv6 loopback', '/fetch?callback=http://[::1]/admin'],
  ])('flags %s', (_n, path) => {
    const e = one({ method: 'GET', path, status: 200, ip: '203.0.113.50' });
    expect(e.category).toBe('SSRF');
    expect(e.isThreat).toBe(true);
  });
  it('flags SSRF in Apache logs too', () => {
    const e = run(apache('203.0.113.50', '/fetch?url=http://169.254.169.254/latest/meta-data/')).events[0];
    expect(e.category).toBe('SSRF');
  });
  it.each(['/login?redirect=/dashboard', '/img?url=https://example.com/a', '/go?next=https://cdn.example.com/x.png', '/search?q=localhost+setup', '/docs/http://example.com'])('does not flag %s', (path) => {
    const e = one({ method: 'GET', path, status: 200, ip: '203.0.113.50' });
    expect(e.isThreat).toBe(false);
  });
});

describe('JWT abuse', () => {
  it.each(['none', 'None', 'NONE', 'nOnE'])('flags alg %s in a query token', (alg) => {
    const e = one({ method: 'GET', path: `/api/me?token=${jwt({ alg, typ: 'JWT' }, '')}`, status: 200, ip: '203.0.113.60' });
    expect(e.category).toBe('JWT Abuse');
    expect(e.isThreat).toBe(true);
  });
  it('flags alg none in a Bearer token inside the message', () => {
    expect(one({ message: `auth header Bearer ${jwt({ alg: 'none' }, '')}`, ip: '203.0.113.60' }).category).toBe('JWT Abuse');
  });
  it.each(['../../../dev/null', "x' UNION SELECT 'k'--"])('flags HS256 with hostile kid %j', (kid) => {
    const e = one({ path: `/api/me?token=${jwt({ alg: 'HS256', kid })}`, status: 200, ip: '203.0.113.60' });
    expect(e.category).toBe('JWT Abuse');
  });
  it('does not flag a normal HS256/RS256 JWT', () => {
    for (const header of [{ alg: 'HS256', typ: 'JWT' }, { alg: 'RS256', kid: 'key-2024-01' }]) {
      const e = one({ method: 'GET', path: `/api/me?token=${jwt(header)}`, status: 200, ip: '203.0.113.60' });
      expect(e.isThreat).toBe(false);
    }
  });
  const fail = (i: number, ip = '203.0.113.61', msg = 'jwt malformed') => j({ time: T0 + i * 5000, level: 'warn', message: msg, ip, status: 401, path: '/api/me' });
  it('flags 5 token failures from one IP within 60 s', () => {
    const r = run(...[0, 1, 2, 3, 4].map((i) => fail(i, '203.0.113.61', ['jwt malformed', 'invalid signature', 'jwt expired'][i % 3])));
    expect(r.events.every((e) => e.category === 'JWT Abuse')).toBe(true);
  });
  it('does not flag 4 failures, or 5 spread over more than 60 s', () => {
    expect(run(...[0, 1, 2, 3].map((i) => fail(i))).events.some((e) => e.isThreat)).toBe(false);
    expect(run(...[0, 1, 2, 3, 4].map((i) => fail(i * 20))).events.some((e) => e.category === 'JWT Abuse')).toBe(false);
  });
});

describe('JSON authentication attacks', () => {
  const login = (i: number, user: string, ip = '203.0.113.70', status = 401, extra: object = {}) =>
    j({ time: T0 + i * 2000, method: 'POST', path: '/api/auth/login', status, ip, user, ...extra });
  it('credential stuffing: 4+ distinct usernames failing from one IP', () => {
    const r = run(...['ann', 'bob', 'cy', 'dee', 'eve'].map((u, i) => login(i, u)));
    expect(r.events.every((e) => e.category === 'Credential Stuffing')).toBe(true);
  });
  it('brute force: 5 failures for one user within 60 s', () => {
    const r = run(...[0, 1, 2, 3, 4].map((i) => j({ time: T0 + i * 3000, path: '/session', ip: '203.0.113.71', message: 'invalid password', status: 200, user: 'root' })));
    expect(r.events.every((e) => e.category === 'Brute Force')).toBe(true);
  });
  it('a single user failing three times is not an attack', () => {
    expect(run(...[0, 1, 2].map((i) => login(i, 'ann'))).events.some((e) => e.isThreat)).toBe(false);
  });
  it('a shared IP with many successes is not flagged', () => {
    const ok = Array.from({ length: 60 }, (_, i) => j({ time: T0 + i * 500, method: 'GET', path: '/api/items', status: 200, ip: '203.0.113.72' }));
    const bad = [0, 1, 2, 3, 4].map((i) => login(i, 'ann', '203.0.113.72'));
    expect(run(...ok, ...bad).events.some((e) => e.isThreat)).toBe(false);
  });
});

describe('live stream line shape', () => {
  const line = (authorization: string, extra: object = {}) =>
    j({ time: '2024-03-05T08:00:00.000Z', level: 'info', msg: 'request completed', ip: '203.0.113.80', method: 'GET', path: '/api/profile', status: 200, bytes: 512, userAgent: 'Mozilla/5.0', authorization, ...extra });
  it('parses the flat fields', () => {
    const [l] = parseLogs(line(`Bearer ${jwt({ alg: 'HS256', typ: 'JWT' })}`));
    expect(l).toMatchObject({ format: 'json', timestamp: '2024-03-05T08:00:00.000Z', level: 'info', message: 'request completed', ip: '203.0.113.80', method: 'GET', path: '/api/profile', status: 200, bytes: 512, userAgent: 'Mozilla/5.0' });
  });
  it('benign Bearer token is not a threat', () => {
    expect(run(line(`Bearer ${jwt({ alg: 'HS256', typ: 'JWT' })}`)).events[0].isThreat).toBe(false);
  });
  it('alg none in the authorization field is JWT Abuse', () => {
    expect(run(line(`Bearer ${jwt({ alg: 'none', typ: 'JWT' }, '')}`)).events[0].category).toBe('JWT Abuse');
  });
  it('alg none in headers.authorization is JWT Abuse', () => {
    const e = run(j({ ip: '203.0.113.80', path: '/api/profile', status: 200, headers: { authorization: `Bearer ${jwt({ alg: 'none' }, '')}` } })).events[0];
    expect(e.category).toBe('JWT Abuse');
  });
  it('metadata SSRF attempt in the same shape', () => {
    expect(run(line('', { path: '/api/fetch?url=http://169.254.169.254/latest/meta-data/' })).events[0].category).toBe('SSRF');
  });
});
