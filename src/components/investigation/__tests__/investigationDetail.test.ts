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
const render = (saveState: 'saved' | 'failed' | 'conflict' | 'unconfirmed' | 'unrecorded' | 'server-memory' | 'server-copy') =>
  renderToStaticMarkup(createElement(InvestigationDetail, { incident: top, record: saved, saveState, onSaveRecord: async () => undefined, onClose: () => undefined }));

describe('InvestigationDetail', () => {
  it('shows one truthful save state', () => {
    expect(render('saved')).toContain('All analyst changes saved');
    for (const state of ['failed', 'conflict'] as const) {
      expect(render(state)).toContain(state === 'failed' ? 'No save confirmed.' : 'Not saved: a newer version');
      expect(render(state)).not.toContain('All analyst changes saved');
      expect(render(state)).not.toContain('Last saved:');
    }
  });

  it('does not claim saved changes for a case that has no saved record', () => {
    const html = renderToStaticMarkup(createElement(InvestigationDetail, { incident: top, record: null, onSaveRecord: async () => undefined, onClose: () => undefined }));
    expect(html).toContain('No saved record for this case');
    expect(html).not.toContain('All analyst changes saved');
  });

  it('shows the same preserved outcome in the indicator, the Last saved line and the footer', () => {
    const unconfirmed = render('unconfirmed');
    expect(unconfirmed).toContain('Saved in this browser; server save unconfirmed.');
    expect(unconfirmed).toMatch(/Last saved: [^<]*in this browser; server save unconfirmed/);
    expect(unconfirmed).toContain('All analyst changes saved in this browser');
    expect(render('unrecorded')).toMatch(/Last saved: [^<]*server status not recorded/);
    expect(render('server-memory')).toMatch(/Last saved: [^<]*server could not save to disk/);
    expect(render('saved')).toMatch(/Last saved: [^<]*on server/);
  });

  it('makes no blanket durability promise in any save state', () => {
    for (const state of ['saved', 'failed', 'unconfirmed', 'server-memory', 'server-copy'] as const) {
      expect(render(state)).not.toContain('Preserved across refresh');
    }
  });

  it('claims neither a browser copy nor a durable save for a record only the server returned', () => {
    const html = render('server-copy');
    expect(html).toContain('Loaded from the server; this browser has no copy of this version.');
    expect(html).toMatch(/Record time: [^<]*loaded from the server; no browser copy of this version/);
    expect(html).toContain('No unsaved changes');
    expect(html).not.toContain('All analyst changes saved');
    expect(html).not.toContain('Last saved:');
    expect(html).not.toMatch(/in this browser/i);
  });

  it('wraps Tab and Shift+Tab inside the dialog', () => {
    expect(trapTabIndex(5, 0, true)).toBe(4);
    expect(trapTabIndex(5, 4, false)).toBe(0);
    expect(trapTabIndex(5, -1, true)).toBe(4);
    expect(trapTabIndex(5, 2, false)).toBeNull();
  });
});
