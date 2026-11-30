import { describe, it, expect } from 'vitest';
import { investigate } from '../index';
import { suggestedCheck } from '../suggest';
import { fail, ok, MIN } from './helpers';

describe('suggestedCheck', () => {
  it('spray with a linked success points at the successful login and says possible', () => {
    const ev = [...['a', 'b', 'c', 'd', 'e', 'f'].map((u, i) => fail(i * MIN, u, '198.51.100.9')), ok(8 * MIN, 'a', '198.51.100.9')];
    const inc = investigate(ev).incidents[0];
    const s = suggestedCheck(inc);
    expect(s).toContain('Check the successful login for a from 198.51.100.9');
    expect(s).toContain('possible');
    expect(s).not.toMatch(/compromised\b(?! account)/i);
  });
  it('failures only suggests checking the network or lockout', () => {
    const ev = [0, 1, 2, 3, 4, 5, 6].map((i) => fail(i * MIN, 'zed', '198.51.100.9'));
    const inc = investigate(ev).incidents[0];
    expect(inc.successLinks).toHaveLength(0);
    expect(suggestedCheck(inc)).toContain('known network');
  });
});
