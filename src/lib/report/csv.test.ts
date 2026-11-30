import { describe, it, expect } from 'vitest';
import { csvCell, flaggedToCsv } from './csv';
import type { StoredScan } from '@/lib/storage/history';

describe('csvCell', () => {
  it('passes plain values and nullish', () => {
    expect(csvCell('abc')).toBe('abc');
    expect(csvCell(null)).toBe('');
    expect(csvCell(5)).toBe('5');
  });
  it('quotes commas, quotes and newlines', () => {
    expect(csvCell('a,b')).toBe('"a,b"');
    expect(csvCell('say "hi"')).toBe('"say ""hi"""');
    expect(csvCell('a\nb')).toBe('"a\nb"');
  });
  it('neutralises formula triggers', () => {
    expect(csvCell('=cmd')).toBe("'=cmd");
    expect(csvCell('+1')).toBe("'+1");
    expect(csvCell('-1')).toBe("'-1");
    expect(csvCell('@x')).toBe("'@x");
    expect(csvCell('\t=x')).toBe("'\t=x");
    expect(csvCell('\n=x')).toBe('"\'\n=x"');
  });
});

describe('flaggedToCsv', () => {
  it('writes header and escaped rows', () => {
    const scan = {
      source: 'a.log',
      createdAt: '2026-11-28T10:00:00.000Z',
      summary: { threats: 1 },
      flagged: [
        {
          log: { lineNo: 3, timestamp: null, ip: '1.2.3.4', path: '=evil,x', username: undefined, raw: 'a "b"' },
          severity: 'High',
          category: 'SQL Injection',
          riskScore: 80,
          rule: { matches: [{ ruleId: 'A' }, { ruleId: 'B' }] },
          anomaly: { triggers: ['t1'] },
        },
      ],
    } as unknown as StoredScan;
    const lines = flaggedToCsv(scan).split('\r\n');
    expect(lines[0].startsWith('line,timestamp,ip')).toBe(true);
    expect(lines[1]).toBe('3,,1.2.3.4,High,SQL Injection,80,A;B,t1,"\'=evil,x",,"a ""b""",EVT-0003,a.log,2026-11-28T10:00:00.000Z,1 of 1 flagged events stored in history');
  });
});
