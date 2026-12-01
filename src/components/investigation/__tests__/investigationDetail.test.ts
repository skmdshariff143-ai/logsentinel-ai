import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '@/lib/investigation/builder';
import type { AnalystRecord } from '@/lib/investigation/types';
import InvestigationDetail, { currentBrief, keepGenerated, reconcileDraft, trapTabIndex } from '../InvestigationDetail';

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

describe('reconcileDraft', () => {
  const fields = (r: AnalystRecord) => ({ status: r.status, disposition: r.disposition, note: r.note });
  const R1: AnalystRecord = { ...saved, note: 'first', updatedAt: '2026-11-28T19:00:00.000Z' };
  const R2: AnalystRecord = { ...saved, status: 'Investigating', note: 'from another tab', updatedAt: '2026-11-28T19:05:00.000Z' };
  const R3: AnalystRecord = { ...saved, note: 'typed here', updatedAt: '2026-11-28T19:10:00.000Z' };

  it('resyncs an unedited draft to a newer record from another tab', () => {
    expect(reconcileDraft(fields(R1), R1, R2)).toEqual({ base: R2, draft: fields(R2), stale: false });
  });

  it('keeps an edited draft and flags it stale when a newer record arrives', () => {
    const edited = { ...fields(R1), note: 'my edit' };
    expect(reconcileDraft(edited, R1, R2)).toEqual({ base: R1, draft: edited, stale: true });
  });

  it('adopts the record this tab just saved without flagging it', () => {
    expect(reconcileDraft(fields(R3), R1, R3)).toEqual({ base: R3, draft: fields(R3), stale: false });
  });

  const brief = { summary: 'brief' } as unknown as NonNullable<AnalystRecord['brief']>;

  it('does not flag a newer record with the same fields, such as this tab\'s own brief save', () => {
    const edited = { ...fields(R1), note: 'my edit' };
    const withBrief: AnalystRecord = { ...R1, brief, updatedAt: '2026-11-28T19:07:00.000Z' };
    expect(reconcileDraft(edited, R1, withBrief)).toEqual({ base: withBrief, draft: edited, stale: false });
  });

  it('does not flag a brief-only record when there was no record before', () => {
    const edited = { status: 'New' as const, disposition: 'Unreviewed', note: 'my edit' };
    const briefOnly: AnalystRecord = { caseKey: R1.caseKey, status: 'New', disposition: 'Unreviewed', note: '', updatedAt: '2026-11-28T19:07:00.000Z', brief };
    expect(reconcileDraft(edited, null, briefOnly)).toEqual({ base: briefOnly, draft: edited, stale: false });
  });

  it('compares times as instants, not strings', () => {
    const early: AnalystRecord = { ...R1, updatedAt: '2026-11-28T19:00:00Z' };
    const later: AnalystRecord = { ...R2, updatedAt: '2026-11-28T19:00:00.500Z' };
    const edited = { ...fields(early), note: 'my edit' };
    expect(reconcileDraft(edited, early, later).stale).toBe(true);
  });
});

describe('keepGenerated', () => {
  const mine = { summary: 'mine', generatedAt: '2026-11-28T19:30:00.000Z' } as unknown as NonNullable<AnalystRecord['brief']>;
  const older = { summary: 'older', generatedAt: '2026-11-28T18:00:00.000Z' } as unknown as NonNullable<AnalystRecord['brief']>;

  it('keeps a generated brief the record does not carry', () => {
    expect(keepGenerated(mine, saved)).toBe(mine);
    expect(keepGenerated(mine, { ...saved, brief: older })).toBe(mine);
    expect(keepGenerated(mine, null)).toBe(mine);
  });

  it('drops it once the record carries the same brief', () => {
    expect(keepGenerated(mine, { ...saved, brief: { ...mine } })).toBeNull();
  });

  it('returns null when nothing was generated', () => {
    expect(keepGenerated(null, { ...saved, brief: older })).toBeNull();
    expect(keepGenerated(null, null)).toBeNull();
  });
});

describe('currentBrief', () => {
  const generated = { summary: 'mine' } as unknown as NonNullable<AnalystRecord['brief']>;
  const theirs = { summary: 'theirs' } as unknown as NonNullable<AnalystRecord['brief']>;

  it('follows the record unless this tab just generated one', () => {
    expect(currentBrief(null, { ...saved, brief: theirs })).toBe(theirs);
    expect(currentBrief(generated, { ...saved, brief: theirs })).toBe(generated);
    expect(currentBrief(null, null)).toBeNull();
  });
});
