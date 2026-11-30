import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '@/lib/investigation/builder';
import KpiRow from '../KpiRow';

const sample = readFileSync(join(process.cwd(), 'public', 'samples', 'sample-investigation.log'), 'utf8');

function tile(html: string, label: string): string {
  const start = html.indexOf(`data-kpi="${label}"`);
  expect(start, `tile ${label}`).toBeGreaterThan(-1);
  const next = html.indexOf('data-kpi="', start + 10);
  return html.slice(start, next === -1 ? undefined : next).replace(/<[^>]+>/g, ' ');
}

describe('KpiRow on the bundled sample', () => {
  const analysis = analyzeLogs(sample, { referenceYear: 2026 });
  const { incidents, benignWindows } = buildInvestigations(analysis, { datasetSource: 'Sample Investigation (Synthetic SSH)' });
  const html = renderToStaticMarkup(
    createElement(KpiRow, {
      summary: analysis.summary,
      investigations: { incidents: incidents.length, benign: benignWindows.length },
    }),
  );

  it('separates parsed events, flagged events and ranked investigations', () => {
    expect(tile(html, 'Parsed events')).toMatch(/\b55\b/);
    expect(tile(html, 'Flagged events')).toMatch(/\b35\b/);
    expect(tile(html, 'Ranked investigations')).toMatch(/\b3\b/);
    expect(tile(html, 'Ranked investigations')).toContain('2 benign windows');
  });

  it('labels Critical / High as event severity counts that match the analysis', () => {
    const t = tile(html, 'Critical / High events');
    expect(t).toContain(`${analysis.summary.critical} / ${analysis.summary.high}`);
    expect(t).toContain('Event severity, not investigation priority');
  });

  it('labels the timing as one batch measurement over the parsed events, not an average', () => {
    const t = tile(html, 'Batch analysis time');
    expect(t).toContain(`${analysis.summary.latencyMs.toFixed(1)} ms`);
    expect(t).toContain('One parse + detect run over 55 events');
    expect(html).not.toMatch(/Avg|Average/);
  });
});

describe('KpiRow input line accounting', () => {
  it('says how many input lines the parsed events came from', () => {
    const { summary } = analyzeLogs(sample, { referenceYear: 2026 });
    const html = renderToStaticMarkup(createElement(KpiRow, { summary, inputLines: 57, investigations: null }));
    expect(tile(html, 'Parsed events')).toContain('From 57 input lines');
  });
});
