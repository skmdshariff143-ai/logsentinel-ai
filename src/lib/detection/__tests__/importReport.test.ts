import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { POST } from '@/app/api/analyze/route';
import ImportSummary, { importStatus } from '@/components/dashboard/ImportSummary';
import { buildInvestigations } from '@/lib/investigation/builder';
import { formatEventId, isEventId } from '@/lib/investigation/eventId';
import { toPlaybookInput } from '@/lib/client/api';
import { buildRedactedEvidence } from '@/lib/investigation/localSummary';
import { saveScan } from '@/lib/storage/history';
import { loadActiveSession, saveActiveSession } from '@/lib/storage/investigations';
import { generateEvalDataset } from '../../../../scripts/eval-data';
import { analyzeLogs } from '../index';
import { checkUpload, countLines, MAX_CHARS } from '../lines';
import { importLogs, parseLogs } from '../parser';
import { apache, ssh } from './helpers';

const fixture = readFileSync(join(process.cwd(), 'public', 'samples', 'mixed-upload.log'), 'utf8').replace(/\r\n/g, '\n');

describe('line accounting', () => {
  it('counts physical lines; a final newline adds none', () => {
    expect(['', 'a', 'a\n', 'a\r\n', 'a\n\n', '\n', '\uFEFF', 'a\nb'].map(countLines)).toEqual([0, 1, 1, 1, 2, 1, 0, 2]);
  });
  it('strips a leading BOM so the first line still parses', () => {
    expect(importLogs('\uFEFF' + apache('1.1.1.1', '/a'), 2026).report.parsed.apache).toBe(1);
  });
  it('reports empty and whitespace-only input', () => {
    expect(importLogs('', 2026).report).toMatchObject({ inputLines: 0, blankLines: 0, skipped: 0 });
    expect(importLogs(' \n\t\n', 2026).report).toMatchObject({ inputLines: 2, blankLines: 2, skipped: 0 });
  });
  it('rejects empty, blank and oversize uploads with clear messages', () => {
    expect(checkUpload('')).toMatch(/empty/);
    expect(checkUpload(' \n ')).toMatch(/blank/);
    expect(checkUpload('a'.repeat(MAX_CHARS + 1))).toMatch(/limit is 2,000,000/);
    expect(checkUpload('x\n'.repeat(20_001))).toMatch(/20,001 lines; the limit is 20,000/);
    expect(checkUpload('x\n'.repeat(20_000))).toBeNull();
  });
  it('route accepts exactly 20,000 lines with or without a final newline', async () => {
    const post = (text: string) => POST(new Request('http://t/api/analyze', { method: 'POST', body: JSON.stringify({ text }) }));
    const lines = Array.from({ length: 20_000 }, () => 'x').join('\n');
    for (const text of [lines, `${lines}\n`, `${lines}\r\n`]) expect((await post(text)).status).toBe(200);
    expect((await post(`${lines}\nx`)).status).toBe(413);
  });
  it('keeps event IDs valid up to EVT-20000', () => {
    const [l] = parseLogs('\n'.repeat(19_999) + ssh('Mar  5 10:00:00', 'Accepted password for a from 1.1.1.1 port 22 ssh2') + '\n', 2026);
    expect(formatEventId(l.lineNo)).toBe('EVT-20000');
    expect(isEventId('EVT-20000')).toBe(true);
  });
});

describe('malformed timestamps', () => {
  it.each(['Feb 31 10:00:00', 'Mar  5 25:00:00', 'Mar  0 10:00:00', 'Mar  5 10:61:00', 'Mar  5 10:00:61'])('ssh %s is unreadable', (ts) => {
    const { logs, report } = importLogs(ssh(ts, 'Failed password for a from 1.1.1.1 port 22 ssh2'), 2026);
    expect(logs[0]).toMatchObject({ format: 'ssh', timestamp: null });
    expect(report.unreadableTimestamp).toBe(1);
  });
  it.each(['31/Feb/2026:10:00:00 +0000', '14/Mar/2026:25:00:00 +0000', '00/Mar/2026:10:00:00 +0000', '14/Mar/2026:10:61:00 +0000', '14/Mar/2026:10:00:00 +0099'])(
    'apache %s is unreadable',
    (ts) => {
      expect(parseLogs(apache('1.1.1.1', '/', { ts }))[0]).toMatchObject({ format: 'apache', timestamp: null });
    },
  );
});

describe('skipped lines', () => {
  it('are not events, get an honest reason and keep their physical line number', () => {
    const text = [
      'Mar  5 10:00:00 web01 CRON[1]: session opened',
      '1.1.1.1 - - [14/Mar/2026:10:00:00 +0000] "GET / HTTP/1.1" oops',
      '{"message":"hi"}',
      'junk \u202E\u0000 end',
    ].join('\n');
    const { logs, report } = importLogs(text, 2026);
    expect(logs).toEqual([]);
    expect(report.skippedPreview.map((p) => [p.lineNo, p.reason])).toEqual([
      [1, 'Looks like a syslog line from a program other than sshd'],
      [2, 'Looks like a web access log line but does not match the Apache combined/common format'],
      [3, 'JSON lines are not supported'],
      [4, 'Not a recognised Apache or sshd line'],
    ]);
    expect(report.skippedPreview[3].text).toBe('junk \\u202E\\u0000 end');
    expect(Object.values(report.skippedByReason)).toEqual([1, 1, 1, 1]);
  });
  it('caps the preview at 20 lines of 200 characters and counts truncated lines', () => {
    const { report } = importLogs(Array.from({ length: 25 }, () => '\u0001'.repeat(9000)).join('\n'), 2026);
    expect(report).toMatchObject({ skipped: 25, truncatedLines: 25 });
    expect(report.skippedPreview).toHaveLength(20);
    expect(report.skippedPreview[0].text.length).toBeLessThanOrEqual(200);
  });
  it('counts repeats but keeps each as a distinct event', () => {
    const line = apache('1.1.1.1', '/a');
    const { logs, report } = importLogs(`${line}\n${line}\n${line}\n`, 2026);
    expect(logs.map((l) => l.id)).toEqual([0, 1, 2]);
    expect(report.repeatedLines).toBe(2);
  });
  it('do not occur in the generated evaluation dataset', () => {
    expect(importLogs(generateEvalDataset().text, 2026).report.skipped).toBe(0);
  });
});

describe('mixed-upload.log fixture', () => {
  const r = analyzeLogs(fixture, { referenceYear: 2026 });
  const report = r.importReport!;
  it('matches the hand counts', () => {
    expect(report).toMatchObject({ inputLines: 13, blankLines: 1, parsed: { apache: 4, ssh: 7 }, skipped: 1, unreadableTimestamp: 1, truncatedLines: 0, repeatedLines: 1 });
    expect(r.summary.total).toBe(11);
    expect(report.skippedPreview).toEqual([{ lineNo: 13, text: '<script>alert(1)</script> this line is not a log record', reason: 'Not a recognised Apache or sshd line' }]);
  });
  it('maps EVT-0012 to physical line 12, after the blank line', () => {
    const e = r.events.find((x) => formatEventId(x.log.lineNo) === 'EVT-0012')!;
    expect(e.log.raw).toBe(fixture.split('\n')[11]);
    expect(e.log.path).toBe('/contact.html');
  });
  it('produces a flagged linked investigation', () => {
    const { incidents } = buildInvestigations(r, { datasetSource: 'mixed-upload.log', isSynthetic: true });
    expect(incidents[0].eventIds).toContain('EVT-0007');
    expect(r.summary.threats).toBeGreaterThan(0);
  });
});

describe('ImportSummary', () => {
  const html = (text: string) => renderToStaticMarkup(createElement(ImportSummary, { source: 'f.log', report: importLogs(text, 2026).report, flagged: 0 }));
  it('distinguishes the statuses', () => {
    const status = (text: string, flagged: number) => importStatus(importLogs(text, 2026).report, flagged);
    const ok = apache('1.1.1.1', '/');
    expect(status('junk', 0)).toBe('No supported records found');
    expect(status(`${ok}\njunk`, 1)).toBe('Some lines could not be parsed');
    expect(status(`${ok}\njunk`, 0)).toBe('Some lines could not be parsed. No activity flagged in the parsed records');
    expect(status(ok, 0)).toBe('All records analysed — no activity flagged');
    expect(status(ok, 1)).toBe('Records analysed');
  });
  it('shows reconciling counts and escapes skipped text', () => {
    const out = html(fixture);
    expect(out).toContain('13 input lines = 4 Apache + 7 SSH + 1 skipped + 1 blank');
    expect(out).toContain('Show skipped lines');
    expect(out).toContain('&lt;script&gt;');
    expect(out).not.toContain('<script>');
  });
  it('says when more than 20 skipped lines are not shown', () => {
    expect(html('junk\n'.repeat(23))).toContain('3 more skipped lines are not shown');
  });
});

describe('skipped text stays in memory', () => {
  afterEach(() => vi.unstubAllGlobals());
  it('is stripped from the active session and never reaches scan history; counts persist', async () => {
    const store = new Map<string, string>();
    const localStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => void store.set(k, v),
      removeItem: (k: string) => void store.delete(k),
    };
    vi.stubGlobal('window', { localStorage });
    vi.stubGlobal('localStorage', localStorage);
    const result = analyzeLogs(fixture, { referenceYear: 2026 });
    saveActiveSession({ source: 'm', isSynthetic: true, loadedAt: '2026-03-14T00:00:00Z', result });
    await saveScan('m', result);
    expect(store.size).toBe(2);
    expect([...store.values()].join()).not.toContain('not a log record');
    const restored = loadActiveSession()!.result.importReport!;
    expect(restored).toMatchObject({ skipped: 1, skippedPreview: [] });
    expect(result.importReport!.skippedPreview).toHaveLength(1);
    expect(renderToStaticMarkup(createElement(ImportSummary, { source: 'm', report: restored, flagged: 1 }))).toContain('previews are not kept');
  });
});

describe('skipped text and outbound requests', () => {
  it('is in no brief or playbook request payload', () => {
    const result = analyzeLogs(fixture, { referenceYear: 2026 });
    const { allCases } = buildInvestigations(result, { datasetSource: 'm', isSynthetic: true });
    const payloads = JSON.stringify([allCases.map(buildRedactedEvidence), result.events.map(toPlaybookInput)]);
    expect(allCases.length).toBeGreaterThan(0);
    expect(payloads).not.toContain('not a log record');
  });
});

describe('truncated lines', () => {
  it('never claim that all records were fully analysed', () => {
    const long = apache('1.1.1.1', `/${'a'.repeat(9000)}`);
    const { report } = importLogs(`${apache('1.1.1.1', '/')}\n${long}`, 2026);
    const cut = { ...report, skipped: 0, parsed: { apache: 2, ssh: 0 }, truncatedLines: 1 };
    expect(importStatus(cut, 0)).toBe('Some long lines were only partly analysed. No activity flagged in the analysed text');
    expect(importStatus(cut, 1)).toBe('Some long lines were only partly analysed');
    expect(importStatus({ ...cut, skipped: 1 }, 0)).toContain('Some long lines were only partly analysed');
  });
});
