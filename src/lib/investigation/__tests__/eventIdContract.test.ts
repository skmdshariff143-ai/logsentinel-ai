import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { investigationToMarkdown } from '@/lib/report/markdown';
import { buildInvestigations } from '../builder';
import { buildLocalEvidenceSummary, buildRedactedEvidence, validateBriefCitations } from '../brief';
import { MAX_LINES } from '../eventId';

const ATTACKER = '198.51.100.7';
const failLine = (sec: number, user = 'alice') =>
  `Mar 14 10:00:${String(sec).padStart(2, '0')} web01 sshd[1]: Failed password for ${user} from ${ATTACKER} port 22 ssh2`;
const okLine = (sec: number, user = 'alice') =>
  `Mar 14 10:00:${String(sec).padStart(2, '0')} web01 sshd[1]: Accepted password for ${user} from ${ATTACKER} port 22 ssh2`;
const noise = (i: number) =>
  `Mar 14 09:00:00 web01 sshd[1]: Accepted publickey for u${i} from 10.1.${Math.floor(i / 250)}.${i % 250} port 22 ssh2`;

function bigLog(): string {
  const lines = Array.from({ length: MAX_LINES }, (_, i) => noise(i));
  for (let i = 0; i < 10; i++) lines[9990 + i] = failLine(i); // lines 9991..10000
  lines[MAX_LINES - 1] = okLine(30);
  return lines.join('\n');
}

const meta = { datasetSource: 'contract', isSynthetic: false };

describe('event id round trip at the 4/5 digit boundary', () => {
  const analysis = analyzeLogs(bigLog(), { referenceYear: 2026 });
  const incident = buildInvestigations(analysis, meta).incidents.find((c) => c.sourceIp === ATTACKER)!;

  it('builds 5-digit IDs and links across them', () => {
    expect(incident.eventIds).toContain('EVT-9999');
    expect(incident.eventIds).toContain('EVT-10000');
    expect(incident.eventIds).toContain('EVT-20000');
    expect(incident.successAfterFailureEventIds).toEqual(['EVT-20000']);
  });

  it('brief validation accepts them from the evidence packet and rejects malformed or foreign IDs', () => {
    const evidence = buildRedactedEvidence(incident);
    expect(evidence.validEventIds).toEqual(expect.arrayContaining(['EVT-9999', 'EVT-10000', 'EVT-20000']));
    const out = validateBriefCitations(
      {
        observedFacts: [
          { statement: 'Success at EVT-20000 after EVT-9999 and EVT-10000.', citations: ['EVT-20000'] },
          { statement: 'Beyond the limit EVT-20001.', citations: ['EVT-20001'] },
          { statement: 'Padded EVT-00001.', citations: ['EVT-00001'] },
          { statement: 'Well-formed but not in this case.', citations: ['EVT-0500'] },
        ],
        possibleInterpretation: [],
        missingEvidence: [],
        nextManualCheck: [],
      },
      evidence,
    );
    expect(out.observedFacts).toHaveLength(1);
    expect(out.citationCheck.verifiedEventIds).toEqual(expect.arrayContaining(['EVT-9999', 'EVT-10000', 'EVT-20000']));
    expect(out.citationCheck.rejectedEventIds).toEqual(expect.arrayContaining(['EVT-20001', 'EVT-00001', 'EVT-0500']));
  });

  it('local summary and markdown carry the 5-digit IDs', () => {
    const brief = buildLocalEvidenceSummary(buildRedactedEvidence(incident));
    expect(brief.citationCheck.valid).toBe(true);
    expect(brief.citationCheck.verifiedEventIds).toContain('EVT-20000');
    const md = investigationToMarkdown(incident, null, brief);
    expect(md).toContain('EVT-20000');
    expect(md).toContain('EVT-10000');
    expect(md).toContain('EVT-9999');
  });
});

describe('evidence packet bound', () => {
  it('always includes linked failure and success events and every offered citation has its event', () => {
    const lines = [
      ...Array.from({ length: 60 }, (_, i) => `Mar 14 09:00:${String(i).padStart(2, '0')} web01 sshd[1]: Accepted publickey for carol from ${ATTACKER} port 22 ssh2`),
      ...Array.from({ length: 12 }, (_, i) => failLine(i)),
      okLine(30),
    ];
    const incident = buildInvestigations(analyzeLogs(lines.join('\n'), { referenceYear: 2026 }), meta).incidents.find((c) => c.sourceIp === ATTACKER)!;
    expect(incident.events.length).toBe(73);
    const link = incident.loginLinks.find((l) => l.status === 'linked')!;
    expect(link.failureEventIds.length).toBeGreaterThan(0);
    const evidence = buildRedactedEvidence(incident);
    const packetIds = new Set(evidence.events.map((e) => e.eventId));
    expect(evidence.events.length).toBeLessThanOrEqual(40);
    expect(packetIds.has(link.successEventId)).toBe(true);
    for (const id of link.failureEventIds.slice(0, 5)) expect(packetIds.has(id)).toBe(true);
    for (const id of evidence.validEventIds) expect(packetIds.has(id)).toBe(true);
    for (const id of [...evidence.failureEventIds, ...evidence.successAfterFailureEventIds]) expect(evidence.validEventIds).toContain(id);
  });
});
