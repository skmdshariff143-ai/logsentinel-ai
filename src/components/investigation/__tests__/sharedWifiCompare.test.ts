import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { analyzeLogs } from '@/lib/detection';
import { buildInvestigations } from '@/lib/investigation/builder';
import { describeSharedWifiSide, SHARED_WIFI_DEMO_SIDES, type SharedWifiSideView } from '@/lib/investigation/sharedWifiDemo';
import type { RecordSaveState } from '@/lib/storage/save-outcome';
import SharedWifiCompare from '../SharedWifiCompare';

const views = (): SharedWifiSideView[] =>
  SHARED_WIFI_DEMO_SIDES.map((side) => {
    const text = readFileSync(join(process.cwd(), 'public', 'samples', 'shared-wifi', side.file), 'utf8');
    const built = buildInvestigations(analyzeLogs(text, { referenceYear: 2026 }), { datasetSource: side.label, isSynthetic: true });
    return describeSharedWifiSide(side.id, built)!;
  });

const render = (
  saveStates: Record<string, RecordSaveState> = {},
): string =>
  renderToStaticMarkup(
    createElement(SharedWifiCompare, {
      sides: views(),
      loading: false,
      saveStates,
      focusHeading: false,
      onHeadingFocused: () => undefined,
      onLoad: () => undefined,
      onOpenEvent: () => undefined,
    }),
  );
const text = (html: string): string => html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');

describe('SharedWifiCompare', () => {
  it('states both timing references on both sides, naming whose failures the shared-IP side counts', () => {
    const t = text(render());
    expect(t).toContain('Login came 30s after the first failure');
    expect(t).toContain('Login came 22s after the last failure');
    expect(t).toContain('Login came 5m after the first failure');
    expect(t).toContain('Login came 4m 52s after the last failure for alice');
    expect(t).toContain('30 seconds after the first failure and 22 seconds after the last failure');
  });

  it('describes what the demo does and does not touch and that event IDs are per file', () => {
    const t = text(render());
    expect(t).not.toContain('Your own dataset is unchanged');
    expect(t).toContain('does not replace your loaded dataset, KPIs or scan history');
    expect(t).toContain('stored like any other note');
    expect(t).toContain('Event IDs are numbered per log file');
    expect(t).toContain('EVT-0001 exists on both sides');
  });

  it('shows the observed storage outcome per side and claims none before a save', () => {
    expect(text(render())).toContain('Record for this case: Nothing saved on this case yet');
    const keys = views().map((v) => v.incident.caseKey);
    const t = text(render({ [keys[0]]: 'saved', [keys[1]]: 'unconfirmed' }));
    expect(t).toContain('Record for this case: Saved on server');
    expect(t).toContain('Saved in this browser; server save unconfirmed.');
    expect(text(render({ [keys[0]]: 'failed' }))).toContain('No save confirmed.');
  });

  it('has a focusable heading and event buttons with a 44px touch target', () => {
    const html = render();
    expect(html).toMatch(/<h2[^>]*tabindex="-1"[^>]*>Shared Wi-Fi comparison/);
    const buttons = html.match(/<button[^>]*data-event-id[^>]*>/g) ?? [];
    expect(buttons.length).toBeGreaterThan(0);
    for (const b of buttons) expect(b).toMatch(/min-h-11/);
    for (const b of buttons) expect(b).toMatch(/min-w-11/);
  });
});

describe('note status after a reload', () => {
  it('shows the preserved outcome for a loaded record and claims none for a side without one', () => {
    const shared = views()[1];
    const html = text(render({ [shared.incident.caseKey]: 'unrecorded' }));
    expect(html).toContain('Record for this case: Saved in this browser; server status not recorded.');
    expect(html).toContain('Record for this case: Nothing saved on this case yet');
  });

  it('does not claim a browser copy for a record only the server returned', () => {
    const html = text(render({ [views()[1].incident.caseKey]: 'server-copy' }));
    expect(html).toContain('Record for this case: Loaded from the server; this browser has no copy of this version.');
    expect(html).not.toMatch(/saved in this browser/i);
  });
});
