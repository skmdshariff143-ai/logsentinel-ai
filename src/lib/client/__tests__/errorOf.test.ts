import { afterEach, describe, expect, it, vi } from 'vitest';
import { analyzeText, fetchInvestigationBrief, fetchPlaybook } from '../api';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '@/lib/investigation/builder';

afterEach(() => {
  vi.unstubAllGlobals();
});

const analysis = analyzeLogs(
  Array.from({ length: 6 }, (_, i) => `Mar 14 10:00:0${i} w sshd[${i}]: Failed password for alice from 198.51.100.77 port 22 ssh2`).join('\n'),
);
const incident = buildInvestigations(analysis, { datasetSource: 't' }).incidents[0];

describe.each([
  ['analyzeText', () => analyzeText('x')],
  ['fetchPlaybook', () => fetchPlaybook(analysis.events[0], 'auto')],
  ['fetchInvestigationBrief', () => fetchInvestigationBrief(incident)],
])('%s with a platform (non-JSON) error', (_name, run) => {
  const reply = (status: number, body: string) => {
    vi.stubGlobal('sessionStorage', { getItem: () => null });
    vi.stubGlobal('fetch', async () => new Response(body, { status }));
  };

  it.each(['<html><body>FUNCTION_PAYLOAD_TOO_LARGE</body></html>', 'Request Entity Too Large'])('explains a 413 (%s)', async (body) => {
    reply(413, body);
    await expect(run()).rejects.toThrow('The request was larger than the hosting platform or server accepts (413).');
  });

  it.each(['<html>Too Many Requests</html>', 'slow down'])('explains a 429 (%s)', async (body) => {
    reply(429, body);
    await expect(run()).rejects.toThrow('Too many requests (429). Try again later.');
  });

  it('keeps the app message and the generic fallback', async () => {
    reply(429, '{"error":"Wait 9 seconds."}');
    await expect(run()).rejects.toThrow('Wait 9 seconds.');
    reply(502, 'bad gateway');
    await expect(run()).rejects.toThrow('Request failed (502)');
  });
});
