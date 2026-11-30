import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '@/lib/investigation/builder';
import type { AnalystRecord } from '@/lib/investigation/types';
import InvestigationDetail, { trapTabIndex } from '../InvestigationDetail';

const log = readFileSync(join(process.cwd(), 'public', 'samples', 'sample-investigation.log'), 'utf8');
const top = buildInvestigations(analyzeLogs(log, { referenceYear: 2026 }), { datasetSource: 'Sample', isSynthetic: true }).incidents[0];
const saved: AnalystRecord = { caseKey: top.caseKey, status: 'Closed', disposition: 'Expected activity', note: 'kept', updatedAt: '2026-11-28T19:00:00.000Z' };
const render = (saveState: 'saved' | 'failed' | 'conflict') =>
  renderToStaticMarkup(createElement(InvestigationDetail, { incident: top, record: saved, saveState, onSaveRecord: async () => undefined, onClose: () => undefined }));

describe('InvestigationDetail', () => {
  it('shows one truthful save state', () => {
    expect(render('saved')).toContain('All analyst changes saved');
    for (const state of ['failed', 'conflict'] as const) {
      expect(render(state)).toContain('Not saved');
      expect(render(state)).not.toContain('All analyst changes saved');
      expect(render(state)).not.toContain('Last saved:');
    }
  });

  it('wraps Tab and Shift+Tab inside the dialog', () => {
    expect(trapTabIndex(5, 0, true)).toBe(4);
    expect(trapTabIndex(5, 4, false)).toBe(0);
    expect(trapTabIndex(5, -1, true)).toBe(4);
    expect(trapTabIndex(5, 2, false)).toBeNull();
  });
});
