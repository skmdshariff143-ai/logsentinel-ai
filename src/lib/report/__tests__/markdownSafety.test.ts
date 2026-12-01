import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '@/lib/investigation/builder';
import { buildLocalEvidenceSummary, buildRedactedEvidence } from '@/lib/investigation/brief';
import { loginLinkSentences } from '@/lib/investigation/loginLinks';
import type { AnalystRecord, InvestigationBrief, InvestigationCase } from '@/lib/investigation/types';
import { investigationToMarkdown } from '../markdown';

const log = readFileSync(join(process.cwd(), 'public', 'samples', 'sample-investigation.log'), 'utf8');
const top = buildInvestigations(analyzeLogs(log, { referenceYear: 2026 }), { datasetSource: 'Sample', isSynthetic: true }).incidents[0];
const local = buildLocalEvidenceSummary(buildRedactedEvidence(top));
const record: AnalystRecord = { caseKey: top.caseKey, status: 'New', disposition: 'Unreviewed', note: '', updatedAt: '2026-11-28T19:00:00.000Z' };
/** Drops fenced blocks and code spans: what is left is rendered as Markdown. */
const rendered = (md: string) => md.replace(/^(`{3,})[^\n]*\n[\s\S]*?\n\1$/gm, '').replace(/(?<!\\)(`+)(?:(?!\1)[^\n])+?\1(?!`)/g, '');

describe('Markdown export safety and honesty', () => {
  it('neutralises untrusted text in prose, tables, code spans and the note', () => {
    const evil = 'a|b`c <script>x</script> [l](http://evil.test) **b**\n# Heading';
    const hostile: InvestigationCase = {
      ...top,
      title: evil,
      reason: evil,
      datasetSource: evil,
      affectedAccounts: [evil],
      anomaly: { ...top.anomaly, triggers: [evil] },
      events: [{ ...top.events[0], username: evil, raw: 'x ``` y | <img src=q>' }],
    };
    const brief = { ...local, fallbackReason: evil, observedFacts: [{ statement: evil, citations: [] }] };
    const note = 'line one\n# not a heading\n``` fence <b>';
    const md = investigationToMarkdown(hostile, { ...record, note, disposition: evil }, brief);
    const out = rendered(md);
    expect(out).not.toMatch(/<script|<img|<b>/);
    expect(out).not.toMatch(/(?<!\\)\[l\]/);
    expect(out).not.toContain('http://evil');
    expect(out).not.toMatch(/^(- )?#+ (Heading|not a heading)/m);
    expect(out).not.toContain('a|b');
    expect(md).toContain('````text\n' + note + '\n````');
    expect(md).toContain('````x ``` y \\| <img src=q>````');
  });

  it('keeps linked sentences identical and exports every login relationship', () => {
    const links = Array.from({ length: 14 }, (_, i) => ({ ...top.loginLinks[0], successEventId: `EVT-${9000 + i}`, observed: `${top.loginLinks[0].observed} (${i})` }));
    const md = investigationToMarkdown({ ...top, loginLinks: links }, record);
    for (const sentence of loginLinkSentences(links, links.length)) expect(md).toContain(`- ${sentence}`);
  });

  it('states unsaved work instead of inventing a save time', () => {
    expect(investigationToMarkdown(top, { ...record, updatedAt: '' }, null, { unsaved: true })).toContain('**Last updated:** Unsaved changes — not yet saved\n');
    expect(investigationToMarkdown(top, record, null, { unsaved: true })).toMatch(/Unsaved changes — not yet saved \(last saved .*2026/);
    const serverCopy = investigationToMarkdown(top, record, null, { unsaved: true, savedLabel: 'record time' });
    expect(serverCopy).toMatch(/Unsaved changes — not yet saved \(record time .*2026/);
    expect(serverCopy).not.toContain('last saved');
    expect(investigationToMarkdown(top, { ...record, updatedAt: '' })).toContain('**Last updated:** Not saved yet');
  });

  it('describes what the citation check did and labels each interpretation', () => {
    const gemini: InvestigationBrief = {
      ...local,
      mode: 'gemini',
      factsSource: 'code',
      fallbackReason: 'One citation dropped.',
      citationCheck: { ...local.citationCheck, valid: false, rejectedEventIds: [], strippedStatements: 2 },
    };
    const md = investigationToMarkdown(top, record, gemini);
    expect(md).toContain('AI interpretation — not verified fact');
    expect(md).toContain('Observed Facts (computed from log events)');
    expect(md).toContain('2 rejected statements');
    expect(md).toContain('event IDs are checked against this case and some pattern filters remove counts, other accounts and outcome claims; remaining AI text can still be wrong');
    expect(md).not.toMatch(/Passed|Fallback/);
    const fell = investigationToMarkdown(top, record, { ...local, fallbackReason: 'Gemini unavailable' });
    expect(fell).toContain('**Fallback:** Gemini unavailable');
    expect(fell).toContain('Rule-based interpretation');
    expect(local.factsSource).toBe('code');
    expect(investigationToMarkdown(top, record, { ...gemini, factsSource: undefined })).toContain('written by an earlier version, not verified');
  });
});

describe('citation-check wording matches who wrote the brief', () => {
  it('does not mention AI text for a brief written by code', () => {
    const md = investigationToMarkdown(top, null, local);
    const line = md.split(String.fromCharCode(10)).find((l) => l.includes('**Citation check:**'))!;
    expect(local.mode).toBe('local');
    expect(line).toContain('written by code from the log events with no AI text');
    expect(line).not.toContain('remaining AI text');
  });

  it('keeps the AI warning for a model brief', () => {
    const md = investigationToMarkdown(top, null, { ...local, mode: 'gemini', factsSource: 'code' });
    expect(md).toContain('remaining AI text can still be wrong');
  });
});
