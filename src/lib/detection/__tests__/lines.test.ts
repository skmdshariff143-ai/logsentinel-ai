import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { POST } from '@/app/api/analyze/route';
import { checkUpload, countLines, splitLines } from '../lines';

const line = (path: string) => `203.0.113.9 - - [14/Mar/2026:10:00:00 +0000] "GET ${path} HTTP/1.1" 200 12 "-" "Mozilla/5.0"`;
const attack = [line('/'), line('/p?id=1%20UNION%20SELECT%20password%20FROM%20users'), line('/s?q=<script>alert(1)</script>')];

describe('line splitting', () => {
  it.each([
    ['LF', '\n'],
    ['CRLF', '\r\n'],
    ['CR only', '\r'],
  ])('%s: every record is parsed with its physical line number', (_name, eol) => {
    const r = analyzeLogs(attack.join(eol) + eol, { referenceYear: 2026 });
    expect(r.importReport).toMatchObject({ inputLines: 3, parsed: { apache: 3, ssh: 0 }, skipped: 0 });
    expect(r.events.map((e) => e.log.lineNo)).toEqual([1, 2, 3]);
    expect(r.events.map((e) => e.log.raw)).toEqual(attack);
    expect(r.summary.threats).toBe(2);
  });

  it('handles mixed terminators, blank lines, the BOM and the trailing terminator', () => {
    expect(splitLines('﻿a\rb\r\nc\nd\r\r\ne\r')).toEqual(['a', 'b', 'c', 'd', '', 'e']);
    expect(splitLines('a\n\r')).toEqual(['a', '']);
    expect(countLines('')).toBe(0);
  });

  it('rejects 20,001 CR-only lines in the upload check and the route', async () => {
    const text = 'x\r'.repeat(20_001);
    const message = /Input is 20,001 lines/;
    expect(checkUpload(text)).toMatch(message);
    const res = await POST(new Request('http://localhost/api/analyze', { method: 'POST', body: JSON.stringify({ text }) }));
    expect(res.status).toBe(413);
    expect((await res.json()).error).toMatch(message);
  });
});
