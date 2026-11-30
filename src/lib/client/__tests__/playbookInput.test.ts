import { afterEach, describe, expect, it, vi } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { buildPrompt } from '@/lib/playbook/llm';
import { fetchPlaybook, toPlaybookInput } from '../api';

const line =
  '203.0.113.7 - - [14/Mar/2026:10:00:00 +0000] "GET /login?password=Hunter2&u=bob@corp.example&id=1%27%20union%20select%201 HTTP/1.1" 200 12 "-" "sqlmap/1.7"';
const event = analyzeLogs(line, { referenceYear: 2026 }).events[0];

describe('playbook payload minimization', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('sends no raw log line, password value or email from the browser', () => {
    const body = JSON.stringify(toPlaybookInput(event));
    expect(body).not.toContain('"raw"');
    expect(body).not.toContain('Hunter2');
    expect(body).not.toContain('bob@corp.example');
    expect(body).not.toContain('HTTP/1.1');
  });

  it('puts no raw line, password value or email in the provider prompt', () => {
    const hostile = {
      ...toPlaybookInput(event),
      path: '/x?password=Hunter2&client_secret=abc123',
      username: 'bob@corp.example',
      triggers: ['token=zzz999 seen'],
      raw: line,
    };
    const prompt = buildPrompt(hostile);
    for (const secret of ['Hunter2', 'abc123', 'zzz999', 'bob@corp.example', 'raw_log', 'HTTP/1.1']) {
      expect(prompt).not.toContain(secret);
    }
    expect(prompt).toContain('password=[REDACTED]');
  });

  it('surfaces the server error text, such as a rate limit', async () => {
    vi.stubGlobal('fetch', async () => Response.json({ error: 'Rate limit exceeded. Retry in 9s' }, { status: 429 }));
    await expect(fetchPlaybook(event, 'auto')).rejects.toThrow('Retry in 9s');
  });
});
