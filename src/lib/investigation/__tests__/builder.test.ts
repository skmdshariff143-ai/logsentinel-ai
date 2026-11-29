import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations, formatEventId } from '../builder';

const sampleLog = readFileSync(join(process.cwd(), 'public', 'samples', 'sample-investigation.log'), 'utf8');

describe('buildInvestigations', () => {
  it('ranks the compromised SSH brute-force sequence first and extracts benign comparison windows', () => {
    const analysis = analyzeLogs(sampleLog, { referenceYear: 2026 });
    const { incidents, benignWindows } = buildInvestigations(analysis, {
      datasetSource: 'Sample Investigation (Synthetic SSH)',
      isSynthetic: true,
    });

    expect(incidents.length).toBe(3);
    expect(benignWindows.length).toBeGreaterThanOrEqual(1);

    // Top-ranked incident must be the compromised root brute-force from 198.51.100.44
    const top = incidents[0];
    expect(top.id).toBe('INC-01');
    expect(top.priority).toBe('Critical');
    expect(top.sourceIp).toBe('198.51.100.44');
    expect(top.counts.failures).toBe(14);
    expect(top.counts.successAfterFailure).toBe(1);
    expect(top.counts.distinctAccounts).toBe(1);
    expect(top.affectedAccounts).toEqual(['root']);
    expect(top.rules.map((r) => r.ruleId)).toEqual(expect.arrayContaining(['SSH-001', 'SSH-003']));
    expect(top.baseline.available).toBe(false);
    expect(top.baseline.note).toMatch(/no historical baseline/i);

    // Second incident must be multi-account credential stuffing from 203.0.113.88
    const stuffing = incidents.find((i) => i.sourceIp === '203.0.113.88');
    expect(stuffing).toBeDefined();
    expect(stuffing!.counts.distinctAccounts).toBe(9);
    expect(stuffing!.counts.successes).toBe(0);
    expect(stuffing!.rules.map((r) => r.ruleId)).toContain('SSH-002');

    // Benign office NAT window (10.10.4.25) never enters the incident queue, appears in benignWindows
    expect(incidents.some((i) => i.sourceIp === '10.10.4.25')).toBe(false);
    const nat = benignWindows[0];
    expect(nat.id).toBe('BEN-01');
    expect(nat.sourceIp).toBe('10.10.4.25');
    expect(nat.priority).toBe('Benign');
    expect(nat.rules).toHaveLength(0);
    expect(nat.counts.failures).toBe(3);
    expect(nat.counts.successes).toBe(10);
    expect(nat.counts.distinctAccounts).toBe(3);
  });

  it('produces identical deterministic caseKey and EVT-xxxx IDs when importing the same file twice', () => {
    const first = buildInvestigations(analyzeLogs(sampleLog, { referenceYear: 2026 }), {
      datasetSource: 'sample-investigation.log',
      isSynthetic: true,
    });
    const second = buildInvestigations(analyzeLogs(sampleLog, { referenceYear: 2026 }), {
      datasetSource: 'sample-investigation-reupload.log',
      isSynthetic: true,
    });

    expect(second.incidents.map((c) => c.caseKey)).toEqual(first.incidents.map((c) => c.caseKey));
    expect(second.benignWindows.map((c) => c.caseKey)).toEqual(first.benignWindows.map((c) => c.caseKey));
    expect(second.incidents[0].eventIds).toEqual(first.incidents[0].eventIds);
    expect(first.incidents[0].events.every((e) => e.eventId === formatEventId(e.lineNo))).toBe(true);
  });
});
