import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const generateContentMock = vi.fn();
vi.mock('@google/genai', () => ({
  Type: { OBJECT: 'OBJECT', STRING: 'STRING', ARRAY: 'ARRAY', NUMBER: 'NUMBER' },
  GoogleGenAI: class {
    models = { generateContent: generateContentMock };
  },
}));

import { DEFAULT_GEMINI_MODEL } from '@/lib/ai/config';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '../builder';
import {
  buildLocalEvidenceSummary,
  buildRedactedEvidence,
  generateInvestigationBrief,
  redactSensitiveText,
  validateBriefCitations,
} from '../brief';

const sampleLog = readFileSync(join(process.cwd(), 'public', 'samples', 'sample-investigation.log'), 'utf8');

describe('investigation brief redaction, citation validation, and fallback', () => {
  const analysis = analyzeLogs(sampleLog, { referenceYear: 2026 });
  const { incidents } = buildInvestigations(analysis, {
    datasetSource: 'Sample Investigation (Synthetic SSH)',
    isSynthetic: true,
  });
  const top = incidents[0];
  const evidence = buildRedactedEvidence(top);

  beforeEach(() => {
    generateContentMock.mockReset();
    vi.stubEnv('GEMINI_API_KEY', '');
    vi.stubEnv('GEMINI_MODEL', '');
  });
  afterEach(() => vi.unstubAllEnvs());

  it('redacts credentials, tokens, emails, and prompt delimiters from untrusted log fields', () => {
    const clean = redactSensitiveText(
      'GET /login?password=SuperSecret123&token=abc999 Authorization: Bearer eyJhbGciOi user@corp.example <<<INJECT>>>',
    );
    expect(clean).not.toContain('SuperSecret123');
    expect(clean).not.toContain('abc999');
    expect(clean).not.toContain('eyJhbGciOi');
    expect(clean).not.toContain('user@corp.example');
    expect(clean).not.toContain('<<<');
    expect(clean).not.toContain('>>>');
    expect(clean).toContain('[REDACTED]');
  });

  it('falls back to clearly labeled Local evidence summary when GEMINI_API_KEY is missing', async () => {
    const brief = await generateInvestigationBrief(evidence);
    expect(brief.mode).toBe('local');
    expect(brief.label).toBe('Local evidence summary');
    expect(brief.fallbackReason).toMatch(/GEMINI_API_KEY/i);
    expect(generateContentMock).not.toHaveBeenCalled();
    expect(brief.observedFacts.length).toBeGreaterThan(0);
    expect(brief.possibleInterpretation.length).toBeGreaterThan(0);
    expect(brief.missingEvidence.length).toBeGreaterThan(0);
    expect(brief.nextManualCheck.length).toBeGreaterThan(0);
    expect(brief.citationCheck.valid).toBe(true);
    expect(brief.citationCheck.rejectedEventIds).toEqual([]);
  });

  it('rejects fabricated event IDs that do not belong to the selected incident', () => {
    const validId = evidence.validEventIds[0];
    const checked = validateBriefCitations(
      {
        observedFacts: [
          { statement: `Verified failure observed on ${validId}.`, citations: [validId] },
          { statement: 'Hallucinated event EVT-9999 accessed admin console.', citations: ['EVT-9999'] },
          { statement: 'Uncited assertion with no proof.', citations: [] },
        ],
        possibleInterpretation: [{ statement: 'Possible credential compromise.', citations: [validId, 'EVT-8888'] }],
        missingEvidence: ['Endpoint process tree unavailable.'],
        nextManualCheck: ['Confirm login with account owner.'],
      },
      evidence,
    );

    expect(checked.observedFacts).toHaveLength(1);
    expect(checked.observedFacts[0].citations).toContain(validId);
    expect(checked.citationCheck.rejectedEventIds).toEqual(expect.arrayContaining(['EVT-9999', 'EVT-8888']));
    expect(checked.citationCheck.strippedStatements).toBe(2);
    expect(checked.citationCheck.valid).toBe(false);
  });

  it('returns Gemini brief when server key is configured and citations validate, without altering incident priority', async () => {
    vi.stubEnv('GEMINI_API_KEY', 'server-side-test-key');
    const firstId = evidence.validEventIds[0];
    const compromiseId = evidence.successAfterFailureEventIds[0];
    generateContentMock.mockResolvedValue({
      text: JSON.stringify({
        observedFacts: [
          { statement: `Rapid failed logins began at ${firstId}.`, citations: [firstId, `metric:failures=${evidence.counts.failures}`] },
          { statement: `A successful root login followed at ${compromiseId}.`, citations: [compromiseId] },
        ],
        possibleInterpretation: [
          { statement: 'Pattern matches brute-force password guessing resulting in login access.', citations: [compromiseId] },
        ],
        missingEvidence: ['Host shell history is not present in sshd auth logs.'],
        nextManualCheck: ['Verify whether root login from 198.51.100.44 was authorized.'],
      }),
    });

    const originalPriority = top.priority;
    const brief = await generateInvestigationBrief(evidence);

    expect(brief.mode).toBe('gemini');
    expect(brief.model).toBe(DEFAULT_GEMINI_MODEL);
    expect(brief.citationCheck.valid).toBe(true);
    expect(brief.citationCheck.verifiedEventIds).toEqual(expect.arrayContaining([firstId, compromiseId]));
    expect(top.priority).toBe(originalPriority);
  });

  it('falls back to Local evidence summary on hallucinated citations, 429/RESOURCE_EXHAUSTED, and 404', async () => {
    vi.stubEnv('GEMINI_API_KEY', 'server-side-test-key');
    generateContentMock.mockResolvedValue({
      text: JSON.stringify({
        observedFacts: [{ statement: 'Fake claim citing EVT-9999.', citations: ['EVT-9999'] }],
        possibleInterpretation: [],
        missingEvidence: [],
        nextManualCheck: [],
      }),
    });

    const brief1 = await generateInvestigationBrief(evidence);
    expect(brief1.mode).toBe('local');
    expect(brief1.label).toBe('Local evidence summary');
    expect(brief1.fallbackReason).toMatch(/citation verification/i);

    generateContentMock.mockRejectedValue(Object.assign(new Error('429 quota exceeded'), { status: 429 }));
    const brief2 = await generateInvestigationBrief(evidence);
    expect(brief2.mode).toBe('local');
    expect(brief2.fallbackReason).toBe('Gemini quota reached, showing local evidence summary');

    generateContentMock.mockRejectedValue(new Error('RESOURCE_EXHAUSTED: free tier limit hit'));
    const brief3 = await generateInvestigationBrief(evidence);
    expect(brief3.mode).toBe('local');
    expect(brief3.fallbackReason).toBe('Gemini quota reached, showing local evidence summary');

    generateContentMock.mockRejectedValue(Object.assign(new Error('404 NOT_FOUND: model retired'), { status: 404 }));
    const brief4 = await generateInvestigationBrief(evidence);
    expect(brief4.mode).toBe('local');
    expect(brief4.fallbackReason).toBe('Gemini model unavailable (404), showing local evidence summary');

    // Local summary still passes validation cleanly
    const directLocal = buildLocalEvidenceSummary(evidence);
    expect(directLocal.citationCheck.valid).toBe(true);
  });
});
