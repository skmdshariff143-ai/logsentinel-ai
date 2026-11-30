import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const root = join(process.cwd());
const copies: [string, string][] = [
  ['C1.log', 'same-account.log'],
  ['C2.log', 'shared-ip.log'],
];

function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((d) =>
    d.isDirectory() ? walk(join(dir, d.name)) : [join(dir, d.name)],
  );
}

describe('public Shared Wi-Fi demo files', () => {
  it.each(copies)('%s is byte-identical to its public copy %s', (source, publicName) => {
    const a = readFileSync(join(root, 'data', 'eval-incidents', source));
    const b = readFileSync(join(root, 'public', 'samples', 'shared-wifi', publicName));
    expect(b.equals(a)).toBe(true);
  });

  it('ships no ground truth or label file under public/', () => {
    const files = walk(join(root, 'public')).map((f) => f.toLowerCase());
    expect(files.filter((f) => /ground-?truth|label/.test(f))).toEqual([]);
    expect(existsSync(join(root, 'public', 'samples', 'shared-wifi', 'ground-truth.json'))).toBe(false);
  });
});
