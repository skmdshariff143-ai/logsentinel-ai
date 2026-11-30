import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '@/lib/investigation/builder';
import { formatEventId } from '@/lib/investigation/eventId';
import { DEFAULT_QUEUE_VIEW, DEFAULT_RAW_VIEW, defaultComparePair, filterCases, filterEvents, type QueueView, type RawView } from '@/lib/investigation/filters';
import TriageTab from '@/components/triage/TriageTab';
import DetailDrawer from '@/components/triage/DetailDrawer';
import InvestigationQueue from '@/components/investigation/InvestigationQueue';
import OverviewCharts from '@/components/charts/OverviewCharts';
import Dashboard from '@/components/dashboard/Dashboard';

const sample = (file: string) => analyzeLogs(readFileSync(join(process.cwd(), 'public', 'samples', file), 'utf8'), { referenceYear: 2026 });
const main = sample('sample-investigation.log');
const built = buildInvestigations(main, { datasetSource: 'sample', isSynthetic: true });
const clean = buildInvestigations(sample('clean-apache.log'), { datasetSource: 'clean', isSynthetic: true });
const noop = () => undefined;
const text = (html: string) => html.replace(/<!-- -->/g, '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');
const raw = (view: Partial<RawView>, events = main.events) =>
  renderToStaticMarkup(createElement(TriageTab, { events, view: { ...DEFAULT_RAW_VIEW, ...view }, onViewChange: noop, onOpen: noop }));
const queue = (view: Partial<QueueView>, data = built) =>
  renderToStaticMarkup(
    createElement(InvestigationQueue, {
      incidents: data.incidents, benignWindows: data.benignWindows, records: {}, compareIds: [], hasResult: true,
      view: { ...DEFAULT_QUEUE_VIEW, ...view }, onViewChange: noop, onToggleCompare: noop, onClearCompare: noop,
      onCompareNow: noop, onComparePair: noop, onOpenCase: noop, onLoadSample: noop,
    }),
  );

describe('filterEvents', () => {
  const all = (q: string) => filterEvents(main.events, { ...DEFAULT_RAW_VIEW, q });
  it('lists every parsed event by default and only flagged ones on request', () => {
    expect(all('')).toHaveLength(main.summary.total);
    expect(filterEvents(main.events, { ...DEFAULT_RAW_VIEW, flaggedOnly: true })).toHaveLength(main.summary.threats);
  });
  it('searches IP, username, path, raw text, rule ID and event ID', () => {
    const e = main.events.find((x) => x.rule.matches.length && x.log.ip)!;
    for (const q of [e.log.ip!, e.rule.matches[0].ruleId.toLowerCase(), formatEventId(e.log.lineNo), e.log.raw.slice(-20)]) {
      expect(all(q)).toContain(e);
    }
    const u = main.events.find((x) => x.log.username)!;
    expect(all(u.log.username!)).toContain(u);
    const wide = { ...e, log: { ...e.log, lineNo: 10007, path: '/only-here', raw: 'x' } };
    for (const q of ['EVT-10007', '/only-here']) expect(filterEvents([wide], { ...DEFAULT_RAW_VIEW, q })).toEqual([wide]);
  });
  it('filters by severity', () => {
    expect(filterEvents(main.events, { ...DEFAULT_RAW_VIEW, sev: 'Benign' })).toHaveLength(main.summary.benign);
  });
});

describe('filterCases and compare defaults', () => {
  it('matches account, source IP, rule ID, event ID and case ID without renumbering', () => {
    const cases = built.allCases;
    const c = cases.find((x) => x.rules.length && x.affectedAccounts.length)!;
    for (const q of [c.affectedAccounts[0], c.sourceIp, c.rules[0].ruleId, c.eventIds[0], c.id.toLowerCase()]) {
      expect(filterCases(cases, q)).toContain(c);
    }
    expect(filterCases(cases, 'INC-02').map((x) => x.id)).toEqual(['INC-02']);
    expect(filterCases(cases, '  ')).toBe(cases);
    expect(filterCases(cases, 'no-such-thing')).toEqual([]);
  });
  it('never preselects the same case on both sides', () => {
    expect(clean.incidents).toHaveLength(0);
    const [l, r] = defaultComparePair(clean);
    expect(l).not.toBe('');
    expect(r).not.toBe(l);
    const one = clean.benignWindows.slice(0, 1);
    expect(defaultComparePair({ incidents: [], benignWindows: one, allCases: one })).toEqual(['', '']);
    expect(defaultComparePair(built)).toEqual([built.incidents[0].caseKey, built.benignWindows[0].caseKey]);
  });
});

describe('Raw Events tab', () => {
  it('shows all events with an event ID column and a count', () => {
    const t = text(raw({}));
    expect(t).toContain(`Showing ${main.summary.total} of ${main.summary.total} parsed events`);
    expect(t).not.toContain('(filtered)');
    expect(t).toContain('Event ID');
    expect(t).toContain('Flagged only');
  });
  it('shows active filters, a reset, and the filtered count', () => {
    const h = raw({ q: 'root', flaggedOnly: true, sev: 'High' });
    expect(text(h)).toContain('(filtered)');
    for (const chip of ['Search: “root”', 'Severity: High', 'Flagged events only']) expect(text(h)).toContain(chip);
    for (const id of ['raw-search', 'raw-flagged-toggle', 'raw-reset', 'raw-count']) expect(h).toContain(`data-testid="${id}"`);
  });
  it('has distinct empty messages', () => {
    expect(text(raw({}, []))).toContain('No events are loaded.');
    expect(text(raw({ q: 'zzz-none' }))).toContain('No events match these filters.');
    expect(text(raw({ flaggedOnly: true }, main.events.filter((e) => !e.isThreat)))).toContain('Nothing was flagged in this dataset.');
  });
  it('does not call an unflagged event flagged or offer it a playbook', () => {
    const drawer = (isThreat: boolean) =>
      text(renderToStaticMarkup(createElement(DetailDrawer, { event: main.events.find((e) => e.isThreat === isThreat)!, provider: 'auto', cache: new Map(), onClose: noop })));
    expect(drawer(false)).toContain('Detection details (not flagged)');
    expect(drawer(false)).not.toContain('playbook');
    expect(drawer(true)).toContain('Why it was flagged');
    expect(drawer(true)).toContain('MITRE ATT&amp;CK playbook');
  });
});

describe('Incident queue search', () => {
  it('counts, keeps ids, hides the top banner while filtering and offers reset', () => {
    const t = text(queue({ q: 'INC-02' }));
    expect(t).toContain(`Showing 1 of ${built.incidents.length} investigations`);
    expect(t).not.toContain('Top-ranked incident');
    expect(t).toContain('INC-02');
    expect(queue({ q: 'INC-02' })).toContain('data-testid="queue-reset"');
    expect(text(queue({}))).toContain('Top-ranked incident');
  });
  it('explains an empty result', () => {
    expect(text(queue({ q: 'zzz-none' }))).toContain('No investigations match “zzz-none”.');
  });
  it('states the benign display cap and can show all', () => {
    const n = clean.benignWindows.length;
    expect(n).toBeGreaterThan(8);
    expect(text(queue({}, clean))).toContain(`showing 8 of ${n}`);
    expect(text(queue({}, clean))).toContain(`Show all ${n}`);
    expect(text(queue({ allBenign: true }, clean))).toContain(`showing ${n} of ${n}`);
  });
});

describe('Overview chart captions', () => {
  const charts = (r: ReturnType<typeof analyzeLogs>) => text(renderToStaticMarkup(createElement(OverviewCharts, { summary: r.summary, events: r.events })));
  const plotted = (r: ReturnType<typeof analyzeLogs>) => r.summary.timeline.reduce((n, b) => n + b.attacks + b.benign, 0);
  it('states units and denominators that match the analysis', () => {
    const s = main.summary;
    expect(s.critical + s.high + s.medium + s.low + s.benign).toBe(s.total);
    expect(Object.entries(s.byCategory).filter(([k]) => k !== 'Benign').reduce((n, [, v]) => n + v, 0)).toBe(s.threats);
    expect(plotted(main)).toBe(s.total);
    const t = charts(main);
    expect(t).toContain(`Severity of all ${s.total} parsed events`);
    expect(t).toContain(`${s.threats} flagged of ${s.total} parsed events, by category`);
    expect(t).toContain(`${s.total} of ${s.total} parsed events plotted; 0 have no timestamp`);
    expect(t).toContain(`${s.topIps.reduce((n, i) => n + i.count, 0)} of ${s.threats} flagged events, top 10 source IPs only`);
    expect(t.match(/Selected dataset, unfiltered/g)).toHaveLength(4);
  });
  it('counts events with an unreadable timestamp as not plotted', () => {
    const r = analyzeLogs(
      '10.0.0.1 - - [10/Oct/2026:13:55:36 +0000] "GET / HTTP/1.1" 200 12\n10.0.0.1 - - [not a date] "GET /a HTTP/1.1" 200 12',
    );
    expect(r.summary.total).toBe(2);
    expect(plotted(r)).toBe(1);
    expect(charts(r)).toContain('1 of 2 parsed events plotted; 1 has no timestamp and is not plotted');
  });
});

describe('Dashboard tabs', () => {
  it('only the active tab points at a panel, and that panel exists', () => {
    const h = renderToStaticMarkup(createElement(Dashboard));
    expect(h.match(/aria-controls="panel-[a-z]+"/g)).toEqual(['aria-controls="panel-investigations"']);
    expect(h).toContain('id="panel-investigations"');
  });
});
