import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import EvalTab from '@/components/eval/EvalTab';
import fixtureLines from '@/data/eval-incident-lines.json';
import metrics from '@/data/eval-metrics.json';
import misses from '@/data/eval-misses.json';
import { analyzeLogs } from '@/lib/detection';
import { generateEvalDataset } from '../../../../scripts/eval-data';
import incident from '../../../../docs/evidence/incident-eval-result.json';
import { firstMissPerCategory } from '../misses';
import { ablationVerdict, differingCases, incidentCounts, lineRates } from '../view';

const root = process.cwd();
const sources = (dir: string): string[] =>
  readdirSync(join(root, dir), { recursive: true, encoding: 'utf8' })
    .filter((f) => /\.(ts|tsx)$/.test(f) && !f.includes('__tests__'))
    .map((f) => join(root, dir, f));

describe('line-level view', () => {
  it('gives each rate its numerator and denominator', () => {
    const rates = lineRates({ tp: 975, fp: 0, tn: 2158, fn: 105 });
    expect(rates.map((r) => [r.label, r.num, r.den])).toEqual([
      ['Precision', 975, 975],
      ['Recall', 975, 1080],
      ['F1', 1950, 2055],
      ['False positive rate', 0, 2158],
    ]);
    expect(rates[1].sentence).toBe('recall 90.3% = 975 of 1,080 attack lines flagged');
  });

  it('shows no percentage when a denominator is zero', () => {
    expect(lineRates({ tp: 0, fp: 0, tn: 0, fn: 0 })[0].sentence).toContain('not defined');
  });

  it('derives the hybrid-versus-rules statement from the numbers', () => {
    const row = (mode: string, recall: number) => ({ mode, precision: 1, recall, f1: 0.9, falsePositiveRate: 0 });
    expect(ablationVerdict([row('hybrid', 0.9), row('rules', 0.9)])).toMatch(/zero lift over rules/);
    const differs = ablationVerdict([row('hybrid', 0.92), row('rules', 0.9)]);
    expect(differs).not.toMatch(/zero lift/);
    expect(differs).toContain('recall +2.00 points');
  });
});

describe('missed detections', () => {
  const ds = generateEvalDataset();
  const { events } = analyzeLogs(ds.text, { mode: 'hybrid', referenceYear: ds.referenceYear });

  it('keeps the first missed attack line of each category, in line order', () => {
    const found = firstMissPerCategory(events, ds.labels);
    expect(new Set(found.map((m) => m.expectedCategory)).size).toBe(found.length);
    for (const m of found) {
      const first = events.find((e) => !e.isThreat && ds.labels[e.log.lineNo - 1].isAttack && ds.labels[e.log.lineNo - 1].category === m.expectedCategory)!;
      expect(m).toMatchObject({ lineNo: first.log.lineNo, line: first.log.raw, observedSeverity: first.severity });
    }
  });

  it('committed eval-misses.json matches the current pipeline', () => {
    expect(misses.generator).toBe('scripts/eval-data.ts');
    expect(misses.misses.length).toBeGreaterThan(0);
    expect(misses.misses).toEqual(firstMissPerCategory(events, ds.labels));
  });
});

describe('incident-level view', () => {
  it('counts new and old outcomes with denominators', () => {
    const rows = Object.fromEntries(incidentCounts(incident).map((r) => [r.label, [r.next, r.old]]));
    expect(rows['Correct links']).toEqual(['4 of 4 expected links', '3 of 4 expected links']);
    expect(rows['Missed links']).toEqual(['0 of 4 expected links', '1 of 4 expected links']);
    expect(rows['False links']).toEqual(['0 (6 relationships should not be linked)', '3 (6 relationships should not be linked)']);
    expect(rows['Review-worthy incident raised (C6)']).toEqual(['1 of 1 checks', 'not scored']);
  });

  it('offers exactly the scenarios where old and new differ', () => {
    expect(differingCases(incident.cases).map((c) => c.id).sort()).toEqual(['C10', 'C2', 'C3', 'C4', 'C5a', 'C5b']);
  });

  // To regenerate src/data/eval-incident-lines.json: map each case ID to its .log file split into lines.
  it('displayed fixture lines equal the .log files', () => {
    const dir = join(root, 'data', 'eval-incidents');
    const fromDisk = Object.fromEntries(
      readdirSync(dir)
        .filter((f) => f.endsWith('.log'))
        .map((f) => [f.slice(0, -4), readFileSync(join(dir, f), 'utf8').trimEnd().split(/\r?\n/)]),
    );
    expect(fixtureLines).toEqual(fromDisk);
  });
});

describe('evaluation data isolation', () => {
  const evalImport = /(?:from\s+|import\s*\(?\s*|require\s*\(\s*)['"][^'"]*(?:eval-incident|incident-eval|ground-truth|eval-metrics|eval-misses|eval-data|lib\/evaluation|components\/eval\/)[^'"]*['"]/;

  it('runtime detection and investigation code never imports evaluation results or ground truth', () => {
    const files = [...sources('src/lib/detection'), ...sources('src/lib/investigation')];
    expect(files.length).toBeGreaterThan(5);
    expect(files.filter((f) => evalImport.test(readFileSync(f, 'utf8')))).toEqual([]);
  });

  it('only the eval components import the evaluation data', () => {
    const dataImport = /['"][^'"]*(?:incident-eval-result|eval-incident-lines|eval-metrics|eval-misses|ground-truth)\.json['"]/;
    const users = sources('src')
      .filter((f) => dataImport.test(readFileSync(f, 'utf8')))
      .map((f) => relative(root, f).replaceAll('\\', '/'));
    expect(users.length).toBeGreaterThan(0);
    expect(users.filter((f) => !f.startsWith('src/components/eval/'))).toEqual([]);
  });
});

describe('EvalTab', () => {
  const html = renderToStaticMarkup(createElement(EvalTab));
  const text = html.replace(/<!-- -->/g, '').replace(/<[^>]+>/g, ' ').replace(/&quot;/g, '"');

  it('exposes the two questions and e2e hooks', () => {
    for (const id of ['eval-line', 'eval-incident', 'eval-scenario-select', 'eval-miss']) expect(html).toContain(`data-testid="${id}"`);
    expect(text).toContain('Which individual log lines were flagged?');
    expect(text).toContain('Were the right failed logins linked to the right later success?');
    expect(text).toContain('No AI or LLM is involved in either evaluation, and no AI improvement is claimed.');
  });

  it('shows line figures, ablation verdict, timing scope and a synthetic miss', () => {
    expect(text).toContain(lineRates(metrics.confusion)[1].sentence);
    expect(text).toContain('zero lift over rules');
    expect(text).toContain('full parse and detect pipeline over the whole dataset');
    expect(text).toContain('Synthetic generated line');
    expect(text).toContain('scripts/eval-data.ts');
    expect(text).not.toContain('target under 50 ms');
  });

  it('puts the synthetic scenario count next to every incident count', () => {
    for (const r of incidentCounts(incident)) {
      expect(text).toContain(`${r.next}, on 11 synthetic scenarios`);
      expect(text).toContain(r.old === 'not scored' ? r.old : `${r.old}, on 11 synthetic scenarios`);
    }
  });

  it('shows the first differing scenario with numbered source lines', () => {
    expect(html).toContain('<label');
    expect(text).toContain('data/eval-incidents/C2.log');
    expect(text).toContain(fixtureLines.C2[0]);
    expect(text).toContain('EVT-0006');
  });
});
