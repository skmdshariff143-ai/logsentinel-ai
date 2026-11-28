import { describe, it, expect } from 'vitest';
import { blockableIps, firewallScript, isValidIp, nginxDenyList, sigmaRule, stableUuid, yq } from './defense';
import type { AttackCategory, DetectionEvent, Severity } from '@/lib/detection/types';

const NOW = new Date('2026-03-04T10:00:00Z');

function ev(ip: string | null, severity: Severity, category: AttackCategory, path?: string, format: 'apache' | 'ssh' = 'apache'): DetectionEvent {
  return {
    id: 1,
    log: { id: 1, lineNo: 1, raw: path ?? 'raw', format, timestamp: null, ip, path },
    rule: { matches: [], category, confidence: 90 },
    anomaly: { score: 0, triggers: [], features: { entropy: 0, burstRate: 0, errorRatio: 0, uniqueEndpointRatio: 0, lengthZScore: 0 } },
    riskScore: 90,
    severity,
    category,
    isThreat: severity !== 'Benign',
  };
}

const HOSTILE = ['1.2.3.4; rm -rf /', '999.1.1.1', '$(id)', '1.2.3', '01.2.3.4', '::::', '1::2::3', 'fe80::g', '1.2.3.4\n5.6.7.8'];

describe('isValidIp', () => {
  it('accepts IPv4 and IPv6', () => {
    for (const ip of ['1.2.3.4', '255.255.255.255', '::1', '2001:db8::1', '2001:0db8:0000:0000:0000:0000:0000:0001']) expect(isValidIp(ip)).toBe(true);
  });
  it('rejects hostile and malformed values', () => {
    for (const ip of HOSTILE) expect(isValidIp(ip)).toBe(false);
  });
});

describe('nginxDenyList', () => {
  const events = [
    ev('203.0.113.2', 'High', 'SQL Injection'),
    ev('203.0.113.2', 'Critical', 'SQL Injection'),
    ev('203.0.113.1', 'Critical', 'SQL Injection'),
    ev('2001:db8::1', 'High', 'Brute Force'),
    ev('10.9.9.9', 'Medium', 'Brute Force'),
    ...HOSTILE.map((h) => ev(h, 'Critical', 'SQL Injection')),
  ];
  const out = nginxDenyList(events, NOW);
  it('lists unique sorted High/Critical IPs only', () => {
    expect(out.split('\n').filter((l) => l.startsWith('deny '))).toEqual(['deny 2001:db8::1;', 'deny 203.0.113.1;', 'deny 203.0.113.2;']);
    expect(out).not.toContain('10.9.9.9');
  });
  it('never emits invalid IPs', () => {
    for (const h of ['rm -rf', '999.1.1.1', '$(id)']) expect(out).not.toContain(h);
  });
  it('has header and include hint', () => {
    expect(out).toContain('generated 2026-03-04T10:00:00.000Z');
    expect(out).toContain('include /etc/nginx/conf.d/logsentinel-deny.conf;');
  });
});

describe('firewallScript', () => {
  const out = firewallScript([ev('203.0.113.1', 'Critical', 'SQL Injection'), ...HOSTILE.map((h) => ev(h, 'High', 'SQL Injection'))], NOW);
  it('has the required shell structure', () => {
    expect(out.startsWith('#!/usr/bin/env bash\n')).toBe(true);
    for (const s of ['set -euo pipefail', '--dry-run', 'id -u', 'ufw deny from "$ip" to any', '-C INPUT -s "$ip" -j DROP 2>/dev/null', '-I INPUT -s "$ip" -j DROP']) expect(out).toContain(s);
    expect(out).toContain('IPS=(\n  "203.0.113.1"\n)');
  });
  it('embeds only validated IPs', () => {
    for (const h of ['rm -rf', '999.1.1.1', '$(id)', '01.2.3.4']) expect(out).not.toContain(h);
  });
});

describe('sigmaRule', () => {
  const events = [
    ev('1.1.1.1', 'Critical', 'SQL Injection', "/p?id=1%27%20UNION%20SELECT%20a,b--"),
    ev('1.1.1.2', 'High', 'SQL Injection', "/p?q=' or 1=1"),
    ev('1.1.1.3', 'High', 'Cross-Site Scripting', '/s?q=<script>'),
  ];
  const out = sigmaRule(events, NOW);

  it('returns empty when there are no threats', () => {
    expect(sigmaRule([], NOW)).toBe('');
    expect(sigmaRule([ev('1.1.1.1', 'Benign', 'Benign')], NOW)).toBe('');
  });
  it('has the required keys and the top category', () => {
    expect(out).not.toContain('\t');
    for (const k of ['title:', 'id:', 'status: experimental', 'description:', 'references:', 'author: \'LogSentinel AI\'', 'date: 2026/03/04', 'tags:', 'logsource:', '  category: webserver', 'detection:', '  condition: selection', 'falsepositives:', 'level: critical']) expect(out).toContain(k);
    expect(out).toContain('SQL Injection');
    expect(out).toContain('attack.t1190');
    expect(out).toContain('https://attack.mitre.org/techniques/T1190/');
    expect(out).toContain("'union select'");
    expect(out).toContain("- ''' or '");
  });
  it('quotes every list value with doubled single quotes', () => {
    const items = out.split('\n').filter((l) => /^\s+- /.test(l)).filter((l) => !/^\s+- (attack\.|cs-uri)/.test(l));
    expect(items.length).toBeGreaterThan(0);
    for (const l of items) expect(/^\s+- '(?:[^']|'')*'$/.test(l)).toBe(true);
  });
  it('is deterministic with a v4-format id', () => {
    expect(sigmaRule(events, NOW)).toBe(out);
    expect(out).toMatch(/\nid: [0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\n/);
    expect(stableUuid('a')).not.toBe(stableUuid('b'));
  });
  it('caps and dedupes keywords at 20', () => {
    const many = Array.from({ length: 40 }, (_, i) => ev('1.1.1.1', 'High', 'Vulnerability Scanner', `/probe${i}.php`));
    const r = sigmaRule([...many, ...many], NOW);
    const vals = r.split('\n').filter((l) => /^\s{8}- '/.test(l));
    expect(vals.length).toBe(20);
    expect(new Set(vals).size).toBe(20);
  });
  it('uses sshd logsource for brute force with tags', () => {
    const r = sigmaRule([ev('1.1.1.1', 'High', 'Brute Force', undefined, 'ssh')], NOW);
    expect(r).toContain('  service: sshd');
    expect(r).toContain('attack.t1110.001');
    expect(r).toContain('level: high');
  });
  it('maps SSRF and JWT Abuse', () => {
    expect(sigmaRule([ev('1.1.1.1', 'High', 'SSRF', '/fetch?url=http://169.254.169.254/')], NOW)).toContain("'169.254.169.254'");
    expect(sigmaRule([ev('1.1.1.1', 'High', 'JWT Abuse', '/api')], NOW)).toContain('attack.t1550.001');
  });
  it('escapes quotes and control characters in yq', () => {
    expect(yq("it's\nbad")).toBe("'it''s bad'");
  });
});

describe('blockableIps', () => {
  it('normalizes case and dedupes', () => {
    expect(blockableIps([ev('2001:DB8::1', 'High', 'SSRF'), ev('2001:db8::1', 'High', 'SSRF'), ev(null, 'High', 'SSRF')])).toEqual(['2001:db8::1']);
  });
});

describe('internal addresses', () => {
  const internal = ['10.0.0.1', '127.0.0.1', '::', '::1', '169.254.169.254', '192.168.1.5', '172.16.0.1', '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255', 'fc00::1', 'fe80::1', 'ff02::1'];
  const events = [...internal, '203.0.113.9', '172.32.0.1', '100.128.0.1'].map((ip) => ev(ip, 'High', 'SSRF'));
  it('keeps only public addresses', () => {
    expect(blockableIps(events)).toEqual(['100.128.0.1', '172.32.0.1', '203.0.113.9']);
  });
  it('states the skipped count in both exports', () => {
    expect(nginxDenyList(events, NOW)).toContain(`# ${internal.length} internal addresses skipped`);
    expect(firewallScript(events, NOW)).toContain(`# ${internal.length} internal addresses skipped`);
  });
});
