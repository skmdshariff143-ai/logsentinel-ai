import { describe, it, expect } from 'vitest';
import { parseLogs } from '../parser';
import { apache, ssh } from './helpers';

describe('parser', () => {
  it('parses apache combined', () => {
    const [l] = parseLogs(apache('1.2.3.4', '/index.html?a=1', { status: 404 }));
    expect(l).toMatchObject({ format: 'apache', ip: '1.2.3.4', method: 'GET', path: '/index.html?a=1', protocol: 'HTTP/1.1', status: 404, bytes: 512, referrer: '-' });
    expect(l.timestamp).toBe('2023-10-10T13:55:36.000Z');
    expect(l.userAgent).toContain('Chrome');
  });
  it('handles request lines containing spaces', () => {
    const [l] = parseLogs(apache('1.2.3.4', "/?q=1' union select 1,2--"));
    expect(l.path).toBe("/?q=1' union select 1,2--");
    expect(l.protocol).toBe('HTTP/1.1');
  });
  it('applies timezone offset', () => {
    const [l] = parseLogs(apache('1.2.3.4', '/', { ts: '10/Oct/2023:13:55:36 +0200' }));
    expect(l.timestamp).toBe('2023-10-10T11:55:36.000Z');
  });
  it('parses ssh events with reference year', () => {
    const t = [
      ssh('Mar  5 10:11:12', 'Failed password for root from 10.0.0.1 port 4022 ssh2'),
      ssh('Mar  5 10:11:13', 'Failed password for invalid user bob from 10.0.0.1 port 4023 ssh2'),
      ssh('Mar  5 10:11:14', 'Invalid user alice from 10.0.0.2 port 5000'),
      ssh('Mar  5 10:11:15', 'Accepted publickey for dev from 10.0.0.3 port 22 ssh2: RSA SHA256:x'),
      ssh('Mar  5 10:11:16', 'Disconnected from user dev 10.0.0.3 port 22'),
      ssh('Mar  5 10:11:17', 'pam_unix(sshd:session): session opened'),
    ].join('\n');
    const r = parseLogs(t, 2024);
    expect(r.map((x) => x.sshEvent)).toEqual(['failed_password', 'failed_password', 'invalid_user', 'accepted', 'disconnect', 'other']);
    expect(r[0]).toMatchObject({ format: 'ssh', ip: '10.0.0.1', username: 'root', port: 4022, timestamp: '2024-03-05T10:11:12.000Z' });
    expect(r[1].username).toBe('bob');
    expect(r[3]).toMatchObject({ username: 'dev', ip: '10.0.0.3' });
  });
  it('keeps malformed lines as unknown, skips blanks, never throws', () => {
    const r = parseLogs('garbage line\n\n   \n\u0000\u0001 weird "" ]]\n');
    expect(r).toHaveLength(2);
    expect(r[0]).toMatchObject({ format: 'unknown', raw: 'garbage line', ip: null, timestamp: null, lineNo: 1 });
    expect(r[1].lineNo).toBe(4);
  });
  it('handles CRLF', () => {
    const r = parseLogs(apache('1.1.1.1', '/a') + '\r\n' + apache('1.1.1.2', '/b') + '\r\n');
    expect(r).toHaveLength(2);
    expect(r[0].raw.endsWith('\r')).toBe(false);
    expect(r[0].userAgent).toContain('Chrome');
  });
});
