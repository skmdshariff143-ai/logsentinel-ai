import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '@/lib/investigation/builder';
import { buildLocalEvidenceSummary, buildRedactedEvidence } from '@/lib/investigation/brief';
import { compareInvestigations } from '@/lib/investigation/compare';
import type { AnalystRecord } from '@/lib/investigation/types';
import { investigationToMarkdown } from '../markdown';

const sampleLog = readFileSync(join(process.cwd(), 'public', 'samples', 'sample-investigation.log'), 'utf8');

describe('investigationToMarkdown', () => {
  it('agrees with timeline, comparison, brief, and analyst record and labels synthetic data clearly', () => {
    const analysis = analyzeLogs(sampleLog, { referenceYear: 2026 });
    const { incidents, benignWindows } = buildInvestigations(analysis, {
      datasetSource: 'Sample Investigation (Synthetic SSH)',
      isSynthetic: true,
    });

    const top = incidents[0];
    const cmp = compareInvestigations(top, benignWindows[0]);
    const brief = buildLocalEvidenceSummary(buildRedactedEvidence(top));
    const record: AnalystRecord = {
      caseKey: top.caseKey,
      status: 'Investigating',
      disposition: 'Needs further review',
      note: 'Escalated to Linux host owner to confirm root session.',
      updatedAt: '2026-11-28T19:00:00.000Z',
      brief,
    };

    const md = investigationToMarkdown(top, record);

    expect(md).toContain('Synthetic Data Notice');
    expect(md).toContain(top.id);
    expect(md).toContain(top.timeWindow.label);
    expect(md).toContain('SSH-001');
    expect(md).toContain('SSH-003');
    expect(md).toContain('### Why these events are linked');
    expect(md).toContain(top.loginLinks[0].observed);
    expect(md).toContain('Local evidence summary');
    expect(md).toContain('Investigating');
    expect(md).toContain('Needs further review');
    expect(md).toContain('Escalated to Linux host owner to confirm root session.');
    expect(md).toContain('Sample Investigation (Synthetic SSH)');

    // Every EVT-xxxx ID referenced in timeline, comparison, and brief must appear in the exported Markdown
    for (const id of top.eventIds) {
      expect(md).toContain(id);
      expect(cmp.dimensions.find((d) => d.key === 'supporting_events')!.leftEventIds).toContain(id);
    }
    for (const id of brief.citationCheck.verifiedEventIds) {
      expect(md).toContain(id);
    }
  });
});
