import { beforeEach, describe, expect, it, vi } from 'vitest';
import { briefRateLimiter } from '@/lib/ai/rateLimit';
import { analyzeLogs } from '@/lib/detection';
import { buildRedactedEvidence } from '@/lib/investigation/brief';
import { buildInvestigations } from '@/lib/investigation/builder';
import { POST as briefPost } from '../brief/route';

const generateContentMock = vi.fn();
vi.mock('@google/genai', () => ({
  Type: { OBJECT: 'OBJECT', STRING: 'STRING', ARRAY: 'ARRAY', NUMBER: 'NUMBER' },
  GoogleGenAI: class {
    models = { generateContent: generateContentMock };
  },
}));

const ip = '198.51.100.7';
const text = [
  ...Array.from({ length: 6 }, (_, i) => `Mar 14 10:00:0${i} web01 sshd[1]: Failed password for alice from ${ip} port 22 ssh2`),
  `Mar 14 10:00:30 web01 sshd[1]: Accepted password for alice from ${ip} port 22 ssh2`,
].join('\n');
const incident = buildInvestigations(analyzeLogs(text, { referenceYear: 2026 }), { datasetSource: 't', isSynthetic: false }).incidents[0];

const post = (evidence: unknown) =>
  briefPost(new Request('http://localhost/api/brief', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ evidence }) }));

describe('POST /api/brief event ID contract', () => {
  beforeEach(() => {
    briefRateLimiter.reset();
    generateContentMock.mockReset();
    vi.stubEnv('GEMINI_API_KEY', 'server-side-test-key');
  });

  it('drops malformed and out-of-range IDs and offered IDs that have no event in the packet', async () => {
    const evidence = buildRedactedEvidence(incident);
    const tampered = {
      ...evidence,
      validEventIds: [...evidence.validEventIds, 'EVT-20001', 'EVT-00001', 'EVT-0999', 'EVT-10000'],
    };
    generateContentMock.mockResolvedValue({
      text: JSON.stringify({
        possibleInterpretation: [
          { statement: 'This may be guessing.', citations: ['EVT-0001'] },
          { statement: 'Ghost A.', citations: ['EVT-0999'] },
          { statement: 'Ghost B.', citations: ['EVT-10000'] },
          { statement: 'Ghost C.', citations: ['EVT-20001'] },
        ],
        missingEvidence: [],
        nextManualCheck: [],
      }),
    });
    const res = await post(tampered);
    expect(res.status).toBe(200);
    const brief = await res.json();
    expect(brief.mode).toBe('gemini');
    expect(brief.possibleInterpretation).toEqual([{ statement: 'This may be guessing.', citations: ['EVT-0001'] }]);
    expect(brief.citationCheck.verifiedEventIds).not.toContain('EVT-0999');
    expect(brief.citationCheck.rejectedEventIds).toEqual(expect.arrayContaining(['EVT-0999', 'EVT-10000']));
    const prompt = generateContentMock.mock.calls[0][0].contents as string;
    expect(prompt).not.toContain('EVT-20001');
    expect(prompt).not.toContain('EVT-00001');
  });

  it('accepts 5-digit IDs up to EVT-20000', async () => {
    const evidence = buildRedactedEvidence(incident);
    const shifted = {
      ...evidence,
      validEventIds: ['EVT-10000', 'EVT-20000'],
      events: [
        { eventId: 'EVT-10000', timestamp: null, action: 'failed_password', account: 'alice', target: null, ruleIds: [], riskScore: 0 },
        { eventId: 'EVT-20000', timestamp: null, action: 'accepted', account: 'alice', target: null, ruleIds: [], riskScore: 0 },
      ],
    };
    generateContentMock.mockResolvedValue({
      text: JSON.stringify({
        possibleInterpretation: [{ statement: 'This may be routine.', citations: ['EVT-20000'] }],
        missingEvidence: [],
        nextManualCheck: [],
      }),
    });
    const brief = await (await post(shifted)).json();
    expect(brief.possibleInterpretation[0].citations).toEqual(['EVT-20000']);
  });
});
