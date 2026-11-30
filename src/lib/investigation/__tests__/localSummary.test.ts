import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '../builder';
import { generateLocalInvestigationSummary } from '../localSummary';

const sampleSshLog = readFileSync(
  join(process.cwd(), 'public', 'samples', 'sample-investigation.log'),
  'utf8',
);
const sampleWebLog = readFileSync(
  join(process.cwd(), 'public', 'samples', 'web-attack-apache.log'),
  'utf8',
);

describe('local investigation summary generator (offline / no API key)', () => {
  const sshAnalysis = analyzeLogs(sampleSshLog, { referenceYear: 2026 });
  const { incidents, benignWindows } = buildInvestigations(sshAnalysis, {
    datasetSource: 'Sample Investigation (Synthetic SSH)',
    isSynthetic: true,
  });

  it('produces all four structured fields with verified citations for SSH brute-force compromise', () => {
    const top = incidents[0];
    const summary = generateLocalInvestigationSummary(
      top,
      'No API key configured; generated local summary.',
    );

    expect(summary.mode).toBe('local');
    expect(summary.label).toBe('Local evidence summary');
    expect(summary.fallbackReason).toMatch(/No API key configured/i);
    expect(summary.observedFacts.length).toBeGreaterThanOrEqual(3);
    expect(summary.possibleInterpretation.length).toBeGreaterThanOrEqual(1);
    expect(summary.missingEvidence.length).toBeGreaterThanOrEqual(2);
    expect(summary.nextManualCheck.length).toBeGreaterThanOrEqual(2);
    expect(summary.citationCheck.valid).toBe(true);
    expect(summary.citationCheck.rejectedEventIds).toEqual([]);
    expect(summary.citationCheck.verifiedEventIds.length).toBeGreaterThan(0);
    expect(summary.observedFacts.map((f) => f.statement)).toContain(top.loginLinks[0].observed);
    expect(summary.linkBasis).toBe('account-window');
    // Every observed fact carries at least one citation
    for (const fact of summary.observedFacts) {
      expect(fact.citations.length).toBeGreaterThan(0);
    }
  });

  it('tailors interpretation and checks for credential stuffing vs benign comparison windows', () => {
    const stuffing = incidents.find((i) => i.rules.some((r) => r.ruleId === 'SSH-002'));
    const benign = benignWindows[0];
    expect(stuffing).toBeDefined();
    expect(benign).toBeDefined();

    const stuffingSummary = generateLocalInvestigationSummary(stuffing!);
    expect(stuffingSummary.possibleInterpretation[0].statement).toMatch(/credential stuffing|enumeration/i);
    expect(stuffingSummary.citationCheck.valid).toBe(true);

    const benignSummary = generateLocalInvestigationSummary(benign);
    expect(benignSummary.possibleInterpretation[0].statement).toMatch(/below all rule and anomaly thresholds/i);
    expect(benignSummary.nextManualCheck.join(' ')).toMatch(/Expected activity/i);
    expect(benignSummary.citationCheck.valid).toBe(true);
  });

  it('generates web-specific missing evidence and manual checks for HTTP attacks', () => {
    const webAnalysis = analyzeLogs(sampleWebLog, { referenceYear: 2026 });
    const webBuilt = buildInvestigations(webAnalysis, {
      datasetSource: 'Web Attack (Apache)',
      isSynthetic: true,
    });
    expect(webBuilt.incidents.length).toBeGreaterThan(0);

    const summary = generateLocalInvestigationSummary(webBuilt.incidents[0]);
    expect(summary.mode).toBe('local');
    expect(summary.observedFacts[0].statement).toMatch(/HTTP requests/i);
    expect(summary.missingEvidence.join(' ')).toMatch(/WAF\/proxy|database query/i);
    expect(summary.nextManualCheck.join(' ')).toMatch(/web server error logs|HTTP 200/i);
    expect(summary.citationCheck.valid).toBe(true);
  });
});
