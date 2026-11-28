import { describe, it, expect } from 'vitest';
import { offlinePlaybook, safeIp, PLACEHOLDER_IP } from '../offline';
import type { AttackCategory } from '../../detection/types';
import type { PlaybookInput } from '../types';

const CATS: AttackCategory[] = ['SQL Injection', 'Cross-Site Scripting', 'Path Traversal', 'Command Injection', 'Brute Force', 'Credential Stuffing', 'SSRF', 'JWT Abuse', 'Vulnerability Scanner', 'Anomalous Behavior', 'Benign'];
const input = (category: AttackCategory, ip: string | null): PlaybookInput => ({ category, ip, severity: 'High', riskScore: 88 });

describe('safeIp', () => {
  it.each(['1.2.3.4', '255.255.255.255', '2001:db8::1', '::1', 'fe80::1'])('accepts %s', (ip) => expect(safeIp(ip)).toBe(ip));
  it.each(['999.1.1.1', '1.2.3', '1.2.3.4; rm -rf /', '1.2.3.4 && curl x', '$(id)', '`id`', '', '1.2.3.4\n', 'fe80::1%eth0', 'abc', '1.2.3.4/24'])('rejects %j', (ip) => expect(safeIp(ip)).toBe(PLACEHOLDER_IP));
  it('null -> placeholder', () => expect(safeIp(null)).toBe('<ATTACKER_IP>'));
});

describe('offline playbook', () => {
  it.each(CATS)('%s has a complete playbook', (cat) => {
    const p = offlinePlaybook(input(cat, '203.0.113.7'));
    expect(p.attack_category).toBe(cat);
    if (cat === 'Benign') expect(p.mitre_technique_id).toBe('N/A');
    else expect(p.mitre_technique_id).toMatch(/^T\d{4}(\.\d{3})?$/);
    expect(p.mitre_tactic.length).toBeGreaterThan(3);
    expect(p.plain_english_explanation.length).toBeGreaterThan(40);
    expect(p.containment_commands.length).toBeGreaterThan(0);
    expect(p.long_term_hardening.length).toBeGreaterThanOrEqual(5);
    expect(p.long_term_hardening.length).toBeLessThanOrEqual(7);
    expect(p.confidence_score).toBeGreaterThanOrEqual(0);
    expect(p.confidence_score).toBeLessThanOrEqual(100);
  });
  it.each(CATS.filter((c) => c !== 'Benign'))('%s inserts the real IP into commands', (cat) => {
    const p = offlinePlaybook(input(cat, '203.0.113.7'));
    expect(p.containment_commands.some((c) => c.includes('203.0.113.7'))).toBe(true);
    expect(p.containment_commands.some((c) => /ufw|iptables|fail2ban-client|nginx/.test(c))).toBe(true);
  });
  it.each(CATS)('%s uses placeholder for an invalid ip and never echoes it', (cat) => {
    const p = offlinePlaybook(input(cat, '1.1.1.1; rm -rf /'));
    const all = p.containment_commands.join('\n');
    expect(all).not.toContain('rm -rf');
    if (cat !== 'Benign') expect(all).toContain('<ATTACKER_IP>');
  });
  it('MITRE mappings', () => {
    const id = (c: AttackCategory) => offlinePlaybook(input(c, '1.2.3.4')).mitre_technique_id;
    expect(id('SQL Injection')).toBe('T1190');
    expect(id('Cross-Site Scripting')).toBe('T1190');
    expect(id('Path Traversal')).toBe('T1190');
    expect(id('Command Injection')).toBe('T1190');
    expect(id('Brute Force')).toBe('T1110.001');
    expect(id('Credential Stuffing')).toBe('T1110.004');
    expect(id('Vulnerability Scanner')).toBe('T1595.002');
    expect(id('SSRF')).toBe('T1190');
    expect(id('JWT Abuse')).toBe('T1550.001');
    expect(offlinePlaybook(input('SSRF', '1.2.3.4')).mitre_tactic).toBe('Initial Access');
    expect(offlinePlaybook(input('SSRF', '1.2.3.4')).plain_english_explanation).toContain('T1552.005');
    expect(offlinePlaybook(input('JWT Abuse', '1.2.3.4')).mitre_tactic).toBe('Defense Evasion');
    expect(offlinePlaybook(input('Brute Force', '1.2.3.4')).mitre_tactic).toBe('Credential Access');
    expect(offlinePlaybook(input('Vulnerability Scanner', '1.2.3.4')).mitre_tactic).toBe('Reconnaissance');
    expect(offlinePlaybook(input('SQL Injection', '1.2.3.4')).mitre_tactic).toBe('Initial Access');
  });
});
