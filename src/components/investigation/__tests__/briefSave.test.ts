import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';


import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '@/lib/investigation/builder';
import type { AnalystRecord, InvestigationBrief } from '@/lib/investigation/types';
import { compareExport } from '../CompareView';
import { briefSaveRecord } from '../InvestigationDetail';

const log = readFileSync(join(process.cwd(), 'public', 'samples', 'sample-investigation.log'), 'utf8');
const top = buildInvestigations(analyzeLogs(log, { referenceYear: 2026 }), { datasetSource: 'Sample', isSynthetic: true }).incidents[0];
const noteB: AnalystRecord = { caseKey: top.caseKey, status: 'Investigating', disposition: 'Expected activity', note: 'note B', updatedAt: '2026-11-28T19:00:00.000Z' };
const brief = { label: 'b' } as InvestigationBrief;

describe('saving a brief that resolved late', () => {
  it('goes on top of the record as it is at resolve time', () => {
    expect(briefSaveRecord(top.caseKey, noteB, 'saved', brief)).toEqual({ ...noteB, brief });
    expect(briefSaveRecord(top.caseKey, null, 'idle', brief)).toMatchObject({ status: 'New', note: '', brief });
  });

  it.each(['failed', 'conflict'] as const)('is not auto-saved while the last save is %s', (state) => {
    expect(briefSaveRecord(top.caseKey, noteB, state, brief)).toBeNull();
  });
});

describe('Compare export', () => {
  it.each(['failed', 'conflict'] as const)('does not present a %s save as saved', (state) => {
    expect(compareExport(top, noteB, state)).toMatch(/\*\*Last updated:\*\* Unsaved changes — not yet saved\n/);
  });

  it('keeps the saved time otherwise', () => {
    expect(compareExport(top, noteB, 'saved')).not.toContain('Unsaved changes');
  });
});
