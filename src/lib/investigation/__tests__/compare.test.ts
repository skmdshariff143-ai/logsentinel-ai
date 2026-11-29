import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '../builder';
import { compareInvestigations } from '../compare';

const sampleLog = readFileSync(join(process.cwd(), 'public', 'samples', 'sample-investigation.log'), 'utf8');

describe('compareInvestigations', () => {
  const analysis = analyzeLogs(sampleLog, { referenceYear: 2026 });
  const { incidents, benignWindows } = buildInvestigations(analysis, {
    datasetSource: 'Sample Investigation (Synthetic SSH)',
    isSynthetic: true,
  });

  const compromise = incidents[0]; // 198.51.100.44 (1 account: root, 14 failures + 1 post-failure success)
  const stuffing = incidents.find((i) => i.sourceIp === '203.0.113.88')!; // 9 distinct accounts, 0 successes
  const benignNat = benignWindows[0]; // 10.10.4.25 (3 accounts, 3 failures, 9 successes, 0 rules)

  it('compares suspicious compromise against benign NAT across all six required dimensions and handles missing history explicitly', () => {
    const cmp = compareInvestigations(compromise, benignNat);

    expect(cmp.dimensions.map((d) => d.key)).toEqual([
      'window_attempts',
      'accounts_sources',
      'failures_successes',
      'rules_thresholds',
      'baseline_anomaly',
      'supporting_events',
    ]);

    const rulesDim = cmp.dimensions.find((d) => d.key === 'rules_thresholds')!;
    expect(rulesDim.leftSummary).toContain('SSH-001');
    expect(rulesDim.leftSummary).toContain('SSH-003');
    expect(rulesDim.leftDetail).toContain('>= 5 failed SSH logins');
    expect(rulesDim.rightSummary).toBe('0 rules triggered');

    const baseDim = cmp.dimensions.find((d) => d.key === 'baseline_anomaly')!;
    expect(baseDim.leftDetail).toMatch(/baseline missing/i);
    expect(baseDim.rightDetail).toMatch(/baseline missing/i);

    const eventsDim = cmp.dimensions.find((d) => d.key === 'supporting_events')!;
    expect(eventsDim.leftEventIds).toEqual(compromise.eventIds);
    expect(eventsDim.rightEventIds).toEqual(benignNat.eventIds);

    expect(cmp.differences.some((d) => /compromise/i.test(d))).toBe(true);
    expect(cmp.differences.some((d) => /historical baseline is unavailable/i.test(d))).toBe(true);
  });

  it('updates Why These Cases Differ dynamically when switching from benign NAT to multi-account credential stuffing', () => {
    const cmpBenign = compareInvestigations(compromise, benignNat);
    const cmpStuffing = compareInvestigations(compromise, stuffing);

    expect(cmpStuffing.differences).not.toEqual(cmpBenign.differences);
    expect(
      cmpStuffing.differences.some((d) => /1 account \(root\)/i.test(d) && /9 distinct accounts/i.test(d)),
    ).toBe(true);
  });
});
