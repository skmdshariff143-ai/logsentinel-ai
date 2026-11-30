import { describe, expect, it } from 'vitest';
import { createLatestGate } from '../latest-gate';

describe('createLatestGate', () => {
  it('only the most recent ticket per key is latest', () => {
    const gate = createLatestGate();
    const first = gate.begin('case-1');
    const second = gate.begin('case-1');
    const other = gate.begin('case-2');
    expect(gate.isLatest('case-1', first)).toBe(false);
    expect(gate.isLatest('case-1', second)).toBe(true);
    expect(gate.isLatest('case-2', other)).toBe(true);
  });
});
