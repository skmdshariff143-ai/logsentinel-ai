import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '../builder';
import { compareIncidentsById, compareInvestigations, extractOverlappingMetadata } from '../comparisonEngine';

const sampleLog = readFileSync(join(process.cwd(), 'public', 'samples', 'sample-investigation.log'), 'utf8');

describe('comparisonEngine', () => {
  const analysis = analyzeLogs(sampleLog, { referenceYear: 2026 });
  const { incidents, benignWindows, allCases } = buildInvestigations(analysis, {
    datasetSource: 'Sample Investigation (Synthetic SSH)',
    isSynthetic: true,
  });

  const compromise = incidents[0]; // INC-01: 198.51.100.44 (1 account: root, 14 failures + 1 post-failure success)
  const stuffing = incidents.find((i) => i.sourceIp === '203.0.113.88')!; // INC-02: 9 distinct accounts, 0 successes
  const deployBrute = incidents.find((i) => i.sourceIp === '192.0.2.71')!; // INC-03: 1 account (deploy)
  const benignNat = benignWindows[0]; // BEN-01: 10.10.4.25 (3 accounts, 3 failures, 10 successes, 0 rules)

  it('accepts two incident IDs, resolves cases, and rejects missing or identical IDs cleanly', () => {
    const ok = compareIncidentsById('INC-01', 'BEN-01', allCases);
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.comparison.left.id).toBe('INC-01');
      expect(ok.comparison.right.id).toBe('BEN-01');
    }

    const missing = compareIncidentsById('INC-99', 'BEN-01', allCases);
    expect(missing.ok).toBe(false);

    const same = compareIncidentsById('INC-01', 'INC-01', allCases);
    expect(same.ok).toBe(false);
  });

  it('extracts overlapping time windows, shared accounts, and exact failure/success rates', () => {
    // INC-01 (09:03:00..09:06:05) occurs inside BEN-01 (09:00:10..09:14:50) -> overlapping time windows
    const overlapNat = extractOverlappingMetadata(compromise, benignNat);
    expect(overlapNat.timeWindow.overlaps).toBe(true);
    expect(overlapNat.timeWindow.overlapSeconds).toBe(185);
    expect(overlapNat.sharedAccounts).toEqual([]);
    expect(overlapNat.leftRates.failures).toBe(14);
    expect(overlapNat.leftRates.successes).toBe(1);
    expect(overlapNat.leftRates.failureRateLabel).toBe('93.3%');
    expect(overlapNat.leftRates.successRateLabel).toBe('6.7%');
    expect(overlapNat.rightRates.failures).toBe(3);
    expect(overlapNat.rightRates.successes).toBe(10);
    expect(overlapNat.rightRates.failureRateLabel).toBe('23.1%');
    expect(overlapNat.rightRates.successRateLabel).toBe('76.9%');

    // INC-02 (stuffing including "deploy") vs INC-03 (brute force on "deploy") -> shared account "deploy" & non-overlapping windows
    const overlapIncidents = extractOverlappingMetadata(stuffing, deployBrute);
    expect(overlapIncidents.sharedAccounts).toEqual(['deploy']);
    expect(overlapIncidents.timeWindow.overlaps).toBe(false);
    expect(overlapIncidents.timeWindow.gapSeconds).toBeGreaterThan(0);
    expect(overlapIncidents.leftRates.failureRateLabel).toBe('100.0%');
    expect(overlapIncidents.rightRates.failureRateLabel).toBe('100.0%');
  });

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

    expect(cmp.differences.some((d) => d.includes(compromise.loginLinks[0].observed))).toBe(true);
    expect(cmp.differences.join(' ')).not.toMatch(/compromise/i);
    expect(cmp.dimensions.find((d) => d.key === 'failures_successes')!.leftDetail).toContain(compromise.loginLinks[0].observed);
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
