import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const generateContentMock = vi.fn();
vi.mock('@google/genai', () => ({
  Type: { OBJECT: 'OBJECT', STRING: 'STRING', ARRAY: 'ARRAY', NUMBER: 'NUMBER' },
  GoogleGenAI: class {
    models = { generateContent: generateContentMock };
  },
}));

import InvestigationBriefPanel from '@/components/investigation/InvestigationBriefPanel';
import { resetAllRateLimiters } from '@/lib/ai/rateLimit';
import { analyzeLogs } from '@/lib/detection';
import { buildLocalEvidenceSummary, buildRedactedEvidence, generateInvestigationBrief } from '../brief';
import { buildInvestigations } from '../builder';

function caseFor(file: string) {
  const text = readFileSync(join(process.cwd(), 'public', 'samples', 'shared-wifi', file), 'utf8');
  const r = buildInvestigations(analyzeLogs(text, { referenceYear: 2026 }), { datasetSource: file, isSynthetic: true });
  return [...r.incidents, ...r.benignWindows][0];
}
// alice fails x5, alice accepted on EVT-0006, 203.0.113.10
const sameCase = caseFor('same-account.log');
const same = buildRedactedEvidence(sameCase);
// alice fails x5, bob accepted on EVT-0006, 198.51.100.20
const shared = buildRedactedEvidence(caseFor('shared-ip.log'));

const GOOD = { statement: 'The records may indicate password guessing.', citations: ['EVT-0001'] };

function reply(over: Record<string, unknown>) {
  generateContentMock.mockResolvedValue({
    text: JSON.stringify({ possibleInterpretation: [], missingEvidence: [], nextManualCheck: [], ...over }),
  });
}
const interpret = (statement: string, citations: string[]) => reply({ possibleInterpretation: [GOOD, { statement, citations }] });

async function expectRejected(statement: string, citations: string[], packet = shared) {
  interpret(statement, citations);
  const brief = await generateInvestigationBrief(packet);
  expect(brief.mode).toBe('gemini');
  expect(brief.possibleInterpretation.map((p) => p.statement)).toEqual([GOOD.statement]);
  expect(brief.citationCheck.strippedStatements).toBe(1);
}

describe('model statements are checked against the evidence packet', () => {
  beforeEach(() => {
    resetAllRateLimiters();
    generateContentMock.mockReset();
    vi.stubEnv('GEMINI_API_KEY', 'server-side-test-key');
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllEnvs();
  });

  it('never shows model observedFacts; facts are computed from the packet', async () => {
    reply({ observedFacts: [{ statement: 'alice logged in successfully.', citations: ['EVT-0006'] }], possibleInterpretation: [GOOD] });
    const brief = await generateInvestigationBrief(shared);
    expect(brief.observedFacts).toEqual(buildLocalEvidenceSummary(shared).observedFacts);
    expect(brief.citationCheck.valid).toBe(true);
  });

  it.each<[string, string, string[]]>([
    ['valid ID on the wrong account', 'alice logged in successfully.', ['EVT-0006']],
    ['account with no cited event', 'EVT may involve alice.', []],
    ['wrong action: success cited on a failure', 'alice may have logged in successfully.', ['EVT-0001']],
    ['wrong action: failure cited on an accepted login', 'bob may have had a failed login.', ['EVT-0006']],
    ['unknown account in a login claim', 'mallory may have logged in successfully.', ['EVT-0006']],
    ['account claim with no cited event', 'bob may have guessed the password.', []],
    ['unknown listed ID', 'This may be guessing.', ['EVT-0001', 'EVT-9999']],
    ['unknown lower-case inline ID', 'See evt-9999, which may be guessing.', ['EVT-0001']],
    ['wrong failure count', 'There may be 999 failed logins.', ['EVT-0001']],
    ['wrong count after the keyword', 'Failed attempts: 999 may be guessing.', ['EVT-0001']],
    ['foreign IP', 'This may come from 8.8.8.8.', ['EVT-0001']],
    ['invented history', 'Based on history, this may be unusual for the source.', ['EVT-0001']],
  ])('rejects %s', async (_name, statement, citations) => {
    await expectRejected(statement, citations);
  });

  it('keeps a correct single-account claim and rejects a mixed one it cannot attribute', async () => {
    await expectRejected('bob had an accepted login after 5 failed logins, which may indicate guessing.', ['EVT-0001', 'EVT-0006']);
    interpret('Repeated failed logins for alice may indicate guessing.', ['EVT-0001']);
    expect((await generateInvestigationBrief(shared)).possibleInterpretation).toHaveLength(2);
  });

  it('rejects statements about the other comparison dataset although the IDs overlap', async () => {
    expect(same.validEventIds).toEqual(shared.validEventIds);
    await expectRejected('bob may have logged in successfully.', ['EVT-0006'], same);
    await expectRejected('Activity from 198.51.100.20 may be guessing.', ['EVT-0001'], same);
    await expectRejected('alice may have logged in successfully.', ['EVT-0006'], shared);
  });

  it('states missing history and drops invented history from missingEvidence', async () => {
    reply({
      possibleInterpretation: [GOOD],
      missingEvidence: ['History shows alice always signs in at 10:00.', 'No shell history logs are present.'],
    });
    const brief = await generateInvestigationBrief({ ...shared, baseline: { available: false, note: 'none' } });
    expect(brief.missingEvidence.join(' ')).toMatch(/baseline is unavailable/i);
    expect(brief.missingEvidence).toContain('No shell history logs are present.');
    expect(brief.missingEvidence.join(' ')).not.toMatch(/always signs in/);
  });

  it('falls back with a reason and a rejected count when nothing the model wrote survives', async () => {
    reply({ possibleInterpretation: [{ statement: 'There were 999 failed logins for root.', citations: ['EVT-0001'] }] });
    const brief = await generateInvestigationBrief(shared);
    expect(brief.mode).toBe('local');
    expect(brief.fallbackReason).toMatch(/verification/i);
    expect(brief.citationCheck.strippedStatements).toBe(1);
  });

  it('falls back to the local summary on provider timeout', async () => {
    vi.useFakeTimers();
    generateContentMock.mockImplementation(() => new Promise(() => {}));
    const pending = generateInvestigationBrief(shared);
    await vi.advanceTimersByTimeAsync(14_500);
    const brief = await pending;
    expect(brief.mode).toBe('local');
    expect(brief.fallbackReason).toMatch(/timed out/i);
  });

  it('never calls the provider without credentials', async () => {
    vi.stubEnv('GEMINI_API_KEY', '');
    expect((await generateInvestigationBrief(shared)).fallbackReason).toMatch(/GEMINI_API_KEY/);
    expect(generateContentMock).not.toHaveBeenCalled();
  });

  it('panel separates facts, unusualness score, AI interpretation and analyst decision', async () => {
    reply({ possibleInterpretation: [GOOD] });
    const brief = await generateInvestigationBrief(same);
    const html = renderToStaticMarkup(
      createElement(InvestigationBriefPanel, {
        incident: sameCase,
        brief,
        apiKeyAvailable: true,
        onBriefGenerated: async () => {},
        onJumpToEvent: () => {},
      }),
    );
    expect(html).toContain('computed in code');
    expect(html).toContain('unusualness score, not a probability of compromise');
    expect(html).toContain('AI interpretation — not verified fact');
    expect(html).toContain('Analyst decision');
    expect(html).not.toContain('strict citation validation');
    expect(html).toContain('some pattern filters remove counts, other accounts and outcome claims; remaining AI text can still be wrong');
  });
});

describe('model text cannot carry counts, outcome claims or look-alike IPs', () => {
  beforeEach(() => {
    resetAllRateLimiters();
    generateContentMock.mockReset();
    vi.stubEnv('GEMINI_API_KEY', 'server-side-test-key');
  });
  afterEach(() => vi.unstubAllEnvs());

  it.each<[string, string[]]>([
    ['alice failed 500 times.', ['EVT-0001']],
    ['There were 500 bad passwords for alice, each failed.', ['EVT-0001']],
    ['bob had 9 failed logins.', ['EVT-0006']],
    ['alice failed twelve times.', ['EVT-0001']],
    ['There may be dozens of guesses.', ['EVT-0001']],
    ['This may be ５００ guesses.', ['EVT-0001']],
    ['alice and root logged in successfully.', ['EVT-0006']],
    ['bob got into the server and obtained a shell.', ['EVT-0006']],
    ["bob's logon worked and a session was established.", ['EVT-0006']],
    ['bob signs in from this source and authenticates.', ['EVT-0006']],
    ['The attacker compromised bob and has root access.', ['EVT-0006']],
    ['bob may have log‑in success.', ['EVT-0006']],
    ['See EVT‑9999, which may be guessing.', ['EVT-0001']],
  ])('rejects interpretation: %s', async (statement, citations) => {
    await expectRejected(statement, citations);
  });

  it.each([
    'root successfully logged in and exfiltrated data.',
    'The successful login by mallory has no session telemetry.',
    'No attacker shell logs are present.',
    'No shell logs are present, so bob got a shell.',
    'Logs do not show whether bob was online after he obtained a shell.',
    'Verify whether the shell bob obtained is still open.',
    'Check whether this matters, since bob was compromised.',
    'Confirm the breach with the owner.',
  ])('rejects in missing evidence and next checks: %s', async (text) => {
    reply({ possibleInterpretation: [GOOD], missingEvidence: [text], nextManualCheck: [text] });
    const brief = await generateInvestigationBrief(shared);
    expect(brief.missingEvidence).not.toContain(text);
    expect(brief.nextManualCheck).not.toContain(text);
    expect(brief.citationCheck.strippedStatements).toBe(2);
  });

  it.each([
    'Verify whether the account was compromised.',
    'Check whether any login was successful.',
    'No shell history logs are present.',
    'No session telemetry is available in this file.',
    'Logs do not show whether the session was authenticated.',
    'The pattern may indicate password guessing.',
  ])('keeps the narrow allowed form: %s', async (text) => {
    reply({ possibleInterpretation: [GOOD], missingEvidence: [text] });
    expect((await generateInvestigationBrief(shared)).missingEvidence).toContain(text);
  });

  it('does not filter the code-written items', async () => {
    reply({ possibleInterpretation: [GOOD] });
    const brief = await generateInvestigationBrief(shared);
    const local = buildLocalEvidenceSummary(shared);
    expect(brief.observedFacts).toEqual(local.observedFacts);
    expect(brief.missingEvidence).toEqual(local.missingEvidence);
  });

  it('matches IPs on digit boundaries', async () => {
    const packet = { ...shared, events: shared.events.map((e) => ({ ...e, target: '/proxy?to=10.0.0.10' })) };
    await expectRejected('Traffic involving 10.0.0.1 may be guessing.', ['EVT-0001'], packet);
    interpret('Traffic involving 10.0.0.10 may be guessing.', ['EVT-0001']);
    expect((await generateInvestigationBrief(packet)).possibleInterpretation).toHaveLength(2);
  });
});
