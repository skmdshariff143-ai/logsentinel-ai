import { describe, expect, it } from 'vitest';
import type { AnalystRecord } from '@/lib/investigation/types';
import { keepUnsavedEdits, mergeAnalystRecords, retryTarget, type HeldRecord } from '../investigations';

const rec = (note: string, second: number, caseKey = 'case-1'): AnalystRecord => ({
  caseKey, status: 'New', disposition: 'Unreviewed', note, updatedAt: `2026-11-28T10:00:0${second}.000Z`,
});
const mine = rec('A-old', 1);
const theirs = rec('B-new', 2);

describe('retryTarget', () => {
  it('never re-sends a held record over a newer browser copy shown on screen', () => {
    expect(retryTarget({ record: mine, state: 'unconfirmed' }, theirs, theirs)).toBe(theirs);
    // another tab replaced the screen after a failure here
    expect(retryTarget({ record: mine, state: 'failed' }, theirs, theirs)).toBe(theirs);
  });

  it('re-sends the held record when the browser copy is missing or not newer', () => {
    const held = { record: theirs, state: 'unconfirmed' as const };
    expect(retryTarget(held, undefined, theirs)).toBe(theirs);
    expect(retryTarget(held, mine, theirs)).toBe(theirs);
    expect(retryTarget(held, { ...theirs, note: 'copy' }, theirs)).toBe(theirs);
    expect(retryTarget(undefined, mine, mine)).toBe(mine);
  });

  it('re-sends a conflicting edit still on screen although the reload put the newer server copy in the browser', () => {
    expect(retryTarget({ record: mine, state: 'conflict' }, theirs, mine)).toBe(mine);
  });
});

describe('keepUnsavedEdits', () => {
  type Records = Record<string, AnalystRecord>;
  const other = rec('other', 1, 'case-2');
  const held = (record: AnalystRecord, state: HeldRecord['state']) => ({ 'case-1': { record, state } });
  // The two callers: a load merges into the screen, another tab's storage write replaces it
  const load = (screen: Records, loaded: Records, h: Record<string, HeldRecord>, browser: Records = loaded) =>
    keepUnsavedEdits(screen, mergeAnalystRecords(screen, loaded), h, browser);
  const storage = (screen: Records, incoming: Records, h: Record<string, HeldRecord>) => keepUnsavedEdits(screen, incoming, h, incoming);

  it.each(['failed', 'conflict', 'saving'] as const)('keeps a %s edit a write from another tab does not contain, also after it cleared storage', (state) => {
    for (const incoming of [{ 'case-2': other }, {}] as Records[]) {
      expect(storage({ 'case-1': mine }, incoming, held(mine, state))).toEqual({ records: { ...incoming, 'case-1': mine }, conflicts: {} });
    }
  });

  it.each(['failed', 'conflict', 'saving'] as const)('turns a %s edit into a conflict when a strictly newer version arrives, by storage or load', (state) => {
    for (const apply of [storage, load]) {
      expect(apply({ 'case-1': mine }, { 'case-1': theirs }, held(mine, state))).toEqual({
        records: { 'case-1': mine },
        conflicts: { 'case-1': { record: mine, state: 'conflict', conflictAt: theirs.updatedAt } },
      });
    }
  });

  it.each(['failed', 'conflict'] as const)('keeps a %s edit and its state when the incoming version is the same or older', (state) => {
    for (const incoming of [{ ...theirs, note: 'copy' }, mine]) {
      for (const apply of [storage, load]) {
        expect(apply({ 'case-1': theirs }, { 'case-1': incoming }, held(theirs, state))).toEqual({ records: { 'case-1': theirs }, conflicts: {} });
      }
    }
  });

  it('never moves the conflict time back to an older version', () => {
    const h = { 'case-1': { record: mine, state: 'conflict' as const, conflictAt: rec('latest', 5).updatedAt } };
    expect(storage({ 'case-1': mine }, { 'case-1': theirs }, h).conflicts).toEqual({});
  });

  it('takes the incoming data for a saving edit the browser holds', () => {
    expect(load({ 'case-1': mine }, { 'case-1': mine }, held(mine, 'saving')).conflicts).toEqual({});
    expect(keepUnsavedEdits({ 'case-1': mine }, {}, held(mine, 'saving'), { 'case-1': mine }).records).toEqual({});
  });

  it('does not overlay pending edits the browser already has', () => {
    expect(storage({ 'case-1': mine }, { 'case-1': theirs }, held(mine, 'unconfirmed')).records).toEqual({ 'case-1': theirs });
    expect(storage({ 'case-1': mine }, {}, held(mine, 'refused-503'))).toEqual({ records: {}, conflicts: {} });
  });

  it('replaces or removes cases with no held edit as the other tab did, while the held one stays', () => {
    const screen = { 'case-1': mine, 'case-2': other };
    expect(storage(screen, {}, held(mine, 'failed')).records).toEqual({ 'case-1': mine });
    expect(load(screen, {}, {}).records).toEqual(screen);
    expect(load({ 'case-1': theirs }, { 'case-1': mine }, {}).records['case-1']).toBe(theirs);
  });

  it('does not bring a failed edit back after the screen moved on', () => {
    expect(storage({ 'case-1': theirs }, { 'case-1': theirs }, held(mine, 'failed')).records['case-1']).toBe(theirs);
    expect(storage({}, {}, held(mine, 'failed')).records).toEqual({});
  });

  it('lets Retry send the held edit only once it is shown as a conflict', () => {
    const { records, conflicts } = storage({ 'case-1': mine }, { 'case-1': theirs }, held(mine, 'failed'));
    expect(retryTarget(conflicts['case-1'], theirs, records['case-1'])).toBe(mine);
  });
});
