import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { SaveStatusIndicator } from '../StatusDispositionControls';

const render = (props: Parameters<typeof SaveStatusIndicator>[0]) => renderToStaticMarkup(createElement(SaveStatusIndicator, props));

describe('SaveStatusIndicator', () => {
  it('explains a conflict in text, names the newer save time, and offers Retry inside the live region', () => {
    const conflictAt = '2026-11-28T10:00:02.000Z';
    const html = render({ state: 'conflict', conflictAt, onRetry: () => undefined });
    expect(html).toContain('aria-live="polite"');
    expect(html).toContain('Not saved: a newer version of this note exists');
    expect(html).toContain(new Date(conflictAt).toLocaleTimeString());
    expect(html).toContain('Your text is kept on this page until you reload or close it.');
    expect(html).toContain('Retry save');
  });

  it('offers Use newer version beside Retry for a conflict only when given a handler', () => {
    const conflictAt = '2026-11-28T10:00:02.000Z';
    expect(render({ state: 'conflict', conflictAt, onRetry: () => undefined, onUseNewer: () => undefined })).toContain('Use newer version');
    expect(render({ state: 'conflict', conflictAt, onRetry: () => undefined })).not.toContain('Use newer version');
    expect(render({ state: 'failed', onRetry: () => undefined, onUseNewer: () => undefined })).not.toContain('Use newer version');
  });

  it('offers Retry for an unconfirmed save and not for a memory fallback', () => {
    const html = render({ state: 'unconfirmed', onRetry: () => undefined });
    expect(html).toContain('Saved in this browser; server save unconfirmed.');
    expect(html).toContain('Retry save');
    expect(render({ state: 'server-memory', onRetry: () => undefined })).not.toContain('Retry save');
  });

  it('still offers Retry for a plain failure and none for saved', () => {
    expect(render({ state: 'failed', onRetry: () => undefined })).toContain('Retry save');
    expect(render({ state: 'saved', onRetry: () => undefined })).not.toContain('Retry save');
  });
});
