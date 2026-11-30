import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { investigationToMarkdown } from '@/lib/report/markdown';
import { buildInvestigations } from '../builder';
import { buildBriefPrompt } from '../brief';
import { buildRedactedEvidence, generateLocalInvestigationSummary } from '../localSummary';
import type { InvestigationCase } from '../types';

const read = (...p: string[]): string => readFileSync(join(process.cwd(), ...p), 'utf8');
const casesFor = (text: string): InvestigationCase[] => {
  const { incidents, benignWindows } = buildInvestigations(analyzeLogs(text, { referenceYear: 2026 }), {
    datasetSource: 'test',
    isSynthetic: true,
  });
  return [...incidents, ...benignWindows];
};
const uncertainCase = (file: string): InvestigationCase => {
  const c = casesFor(read('data', 'eval-incidents', file)).find((i) => i.loginLinks.some((l) => l.status === 'uncertain'));
  expect(c).toBeDefined();
  return c!;
};

describe('uncertain links name exactly what prevents a reliable link', () => {
  it('C5a: failures without a parseable timestamp', () => {
    const c = uncertainCase('C5a.log');
    const brief = generateLocalInvestigationSummary(c);
    expect(brief.missingEvidence[0]).toMatch(/^No reliable link for EVT-0004: EVT-0001, EVT-0002, EVT-0003 have no parseable timestamp/);
    expect(brief.missingEvidence[0]).toMatch(/cannot be placed before login EVT-0004/);
    expect(investigationToMarkdown(c, null, brief)).toContain(`- ${brief.missingEvidence[0]}`);
  });

  it('C5b: failures without a username', () => {
    const c = uncertainCase('C5b.log');
    const brief = generateLocalInvestigationSummary(c);
    expect(brief.missingEvidence[0]).toMatch(/^No reliable link for EVT-0004: 3 failed attempts from 198\.51\.100\.51 have no username/);
    expect(brief.missingEvidence[0]).toMatch(/cannot be tied to frank/);
    expect(investigationToMarkdown(c, null, brief)).toContain(`- ${brief.missingEvidence[0]}`);
  });

  it('Markdown lists the gap even when the brief is a model brief without it', () => {
    const c = uncertainCase('C5a.log');
    const brief = { ...generateLocalInvestigationSummary(c), missingEvidence: ['Baseline unavailable.'] };
    const md = investigationToMarkdown(c, null, brief);
    expect(md).toMatch(/- No reliable link for EVT-0004: .*no parseable timestamp/);
    expect(md).toContain('- Baseline unavailable.');
  });
});

describe('Markdown missing evidence stays short but inspectable', () => {
  const logins = ['frank', 'gina', 'hank', 'ivan', 'judy', 'karl', 'liam', 'mona'];
  const log = [
    'Mar 14 10:00:00 srv sshd[1]: Invalid user  from 198.51.100.51 port 40001',
    'Mar 14 10:00:02 srv sshd[2]: Invalid user  from 198.51.100.51 port 40002',
    ...logins.map((u, i) => `Mar 14 10:00:${String(10 + i * 2).padStart(2, '0')} srv sshd[${10 + i}]: Accepted password for ${u} from 198.51.100.51 port 4100${i} ssh2`),
  ].join('\n');

  it('caps the reasons, dedupes them and names the event IDs left out', () => {
    const c = casesFor(log).find((i) => i.loginLinks.filter((l) => l.status === 'uncertain').length === logins.length)!;
    expect(c).toBeDefined();
    const brief = { ...generateLocalInvestigationSummary(c), missingEvidence: ['Baseline  unavailable.', 'Baseline unavailable.'] };
    const md = investigationToMarkdown(c, null, brief);
    const section = md.split('### Missing Evidence\n')[1].split('\n### ')[0].trim().split('\n');
    const bullets = section.filter((l) => l.startsWith('- '));
    // 5 capped login gaps, then the brief's own reason (deduplicated, never dropped), then the omitted count.
    expect(bullets).toHaveLength(7);
    expect(bullets[5]).toBe('- Baseline unavailable.');
    const more = bullets[6];
    expect(more).toMatch(/^- \+3 more logins with missing evidence not shown; inspect EVT-\d{4}(, EVT-\d{4})* in the timeline$/);
    const omitted = c.loginLinks.filter((l) => l.status === 'uncertain').map((l) => l.successEventId);
    expect(omitted.filter((id) => !bullets.slice(0, 5).join('\n').includes(id)).every((id) => more.includes(id))).toBe(true);
  });
});

describe('local brief, Gemini evidence packet and export share one evidence object', () => {
  const sources: [string, string][] = [
    ['bundled sample', read('public', 'samples', 'sample-investigation.log')],
    ['C2.log', read('data', 'eval-incidents', 'C2.log')],
  ];
  for (const [name, text] of sources) {
    it(`${name}: every cited ID is in the packet and link sentences match everywhere`, () => {
      const cases = casesFor(text);
      expect(cases.length).toBeGreaterThan(0);
      for (const c of cases) {
        const packet = buildRedactedEvidence(c);
        const prompt = JSON.parse(buildBriefPrompt(packet).split('\n').slice(-2)[0]) as { validEventIds: string[]; loginLinks: { observed: string }[] };
        const brief = generateLocalInvestigationSummary(c);
        const inPrompt = new Set(prompt.validEventIds);
        const cited = [...brief.observedFacts, ...brief.possibleInterpretation].flatMap((f) => f.citations).filter((x) => x.startsWith('EVT-'));
        for (const id of cited) expect(inPrompt.has(id)).toBe(true);
        expect(brief.citationCheck.rejectedEventIds).toEqual([]);

        const md = investigationToMarkdown(c, null, brief);
        const facts = brief.observedFacts.map((f) => f.statement);
        for (const l of prompt.loginLinks) {
          expect(facts).toContain(l.observed);
          expect(md).toContain(l.observed);
        }
        expect(prompt.loginLinks.map((l) => l.observed)).toEqual(packet.loginLinks.map((l) => l.observed));
      }
    });
  }
});

describe('analyst-facing wording', () => {
  it('engine text for the sample never asserts compromise, attackers or confirmed malice', () => {
    const banned = /compromis|breach|attacker|malicious|confirmed|hacked|stolen/i;
    for (const c of casesFor(read('public', 'samples', 'sample-investigation.log'))) {
      const brief = generateLocalInvestigationSummary(c);
      const text = [c.title, c.reason, ...c.loginLinks.map((l) => l.observed), ...brief.observedFacts.map((f) => f.statement), ...brief.possibleInterpretation.map((f) => f.statement), ...brief.missingEvidence, ...brief.nextManualCheck].join('\n');
      expect(text).not.toMatch(banned);
    }
  });
});
