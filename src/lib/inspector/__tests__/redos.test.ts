import { describe, it, expect } from 'vitest';
import { inspect } from '..';
import type { InspectMode } from '../types';

const N = 10_000;
const b64 = 'QUJD'.repeat(2500);
const cases: [InspectMode, string, string][] = [
  ['url', 'xn-- x4', 'xn--'.repeat(N / 4)],
  ['url', '@ x N', '@'.repeat(N)],
  ['url', 'http://@ mix', `http://${'a@'.repeat(N / 2)}`],
  ['url', '. x N', '.'.repeat(N)],
  ['url', 'a x N + .top', `${'a'.repeat(N)}.top`],
  ['url', 'http:// x N', 'http://'.repeat(N / 7)],
  ['url', 'homoglyphs', 'раураl'.repeat(N / 6) + '.com'],
  ['url', 'many labels', 'a.'.repeat(N / 2) + 'com'],
  ['url', 'pct + params', `https://e.com/?${'url=http://x.example&'.repeat(N / 20)}`],
  ['message', 'xn-- x4', 'xn--'.repeat(N / 4)],
  ['message', '@ x N', '@'.repeat(N)],
  ['message', 'http:// x N', 'http://'.repeat(N / 7)],
  ['message', 'urgency words', 'urgent immediately suspended act now '.repeat(N / 36)],
  ['message', 'phone digits', '1 '.repeat(N / 2)],
  ['message', 'from lines', 'From: a@b.c\n'.repeat(N / 12)],
  ['message', 'homoglyphs', 'раураl '.repeat(N / 6)],
  ['command', '| x N', '|'.repeat(N)],
  ['command', 'curl x N', 'curl '.repeat(N / 5)],
  ['command', 'curl | sh x N', 'curl x | sh '.repeat(N / 12)],
  ['command', 'b64 -enc', `powershell -enc ${b64}`],
  ['command', 'b64 -enc many', `powershell ${'-enc QUJDQUJDQUJD '.repeat(N / 18)}`],
  ['command', 'rm x N', 'rm -rf '.repeat(N / 7)],
  ['command', 'urgency words', 'urgent immediately suspended '.repeat(N / 29)],
  ['command', 'homoglyphs', 'раураl '.repeat(N / 6)],
];

const time = (mode: InspectMode, s: string) => {
  const t = performance.now();
  inspect(s, mode);
  return performance.now() - t;
};

describe('linear-time guarantees', () => {
  it.each(cases)('%s: %s under 20 ms', (mode, _name, raw) => {
    const input = raw.slice(0, N);
    time(mode, input);
    time(mode, input);
    const best = Math.min(time(mode, input), time(mode, input), time(mode, input));
    expect(best).toBeLessThan(20);
  });
  it('auto mode on adversarial input is also fast', () => {
    for (const [, , s] of cases) {
      inspect(s);
      expect(Math.min(time('auto', s), time('auto', s), time('auto', s))).toBeLessThan(20);
    }
  });
});
