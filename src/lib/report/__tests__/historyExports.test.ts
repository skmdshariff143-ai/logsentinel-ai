import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { formatEventId } from '@/lib/investigation/eventId';
import { topFlagged, type StoredScan } from '@/lib/storage/history';
import { csvCell, flaggedToCsv } from '../csv';
import { buildPdf } from '../pdf';

const result = analyzeLogs(
  Array.from(
    { length: 700 },
    (_, i) => `Mar 14 10:${String(Math.floor(i / 60)).padStart(2, '0')}:${String(i % 60).padStart(2, '0')} host sshd[1]: Failed password for root from 203.0.113.9 port 4000 ssh2`,
  ).join('\n'),
  { referenceYear: 2026 },
);
const scan: StoredScan = {
  id: '1',
  createdAt: '2026-11-28T10:00:00.000Z',
  source: 'Synthetic SSH sample',
  summary: { ...result.summary, latencyMs: 12.3456 },
  flagged: topFlagged(result),
};
const scope = `300 of ${scan.summary.threats} flagged events stored in history`;
const firstId = formatEventId(scan.flagged[0].log.lineNo);
const cells = (line: string) => [...line.matchAll(/(?:^|,)("(?:[^"]|"")*"|[^,]*)/g)].map((m) => m[1].replace(/^"|"$/g, '').replace(/""/g, '"'));

describe('history exports', () => {
  it('CSV carries event IDs, dataset, UTC scan time and honest truncation', () => {
    const [head, first] = flaggedToCsv(scan).split('\r\n').map(cells);
    expect(first).toHaveLength(head.length);
    const row = Object.fromEntries(head.map((h, i) => [h, first[i]]));
    expect(row).toMatchObject({ event_id: firstId, dataset: scan.source, scan_timestamp_utc: scan.createdAt, export_scope: scope });
  });

  it('CSV neutralises formulas behind leading whitespace', () => {
    expect(csvCell('  =1+1')).toBe("'  =1+1");
    expect(csvCell(' @x')).toBe("' @x");
    expect(csvCell(' plain')).toBe(' plain');
  });

  it('PDF states identity, UTC time, synthetic notice, truncation and where notes live', () => {
    const out = buildPdf(scan).output();
    expect(out.startsWith('%PDF')).toBe(true);
    for (const text of [
      'Dataset: Synthetic SSH sample',
      '2026-11-28T10:00:00.000Z UTC',
      'Synthetic data notice',
      scope,
      'top 100 of the 300 stored',
      'only in the per-investigation Markdown report',
      'Batch analysis time',
      '12.3 ms',
      'Event ID',
      firstId,
    ]) {
      expect(out).toContain(text);
    }
    expect(buildPdf({ ...scan, source: 'prod-auth.log' }).output()).not.toContain('Synthetic data notice');
  });
});
