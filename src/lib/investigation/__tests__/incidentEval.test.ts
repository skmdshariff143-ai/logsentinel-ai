import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runIncidentEval } from '../../../../scripts/incident-eval-core';
import { buildGroundTruth, buildIncidentFixtures } from '../../../../scripts/incident-fixtures';

const root = join(__dirname, '..', '..', '..', '..');
const dir = join(root, 'data', 'eval-incidents');

describe('incident-level correlation evaluation', () => {
  it('committed logs and ground truth match the fixture generator', () => {
    for (const f of buildIncidentFixtures().fixtures) {
      expect(readFileSync(join(dir, f.truth.logFile), 'utf8')).toBe(f.log);
    }
    expect(JSON.parse(readFileSync(join(dir, 'ground-truth.json'), 'utf8'))).toEqual(buildGroundTruth());
  });

  it('is deterministic and matches the committed result', () => {
    const first = runIncidentEval(dir);
    expect(runIncidentEval(dir)).toEqual(first);
    const committed = JSON.parse(readFileSync(join(root, 'docs', 'evidence', 'incident-eval-result.json'), 'utf8'));
    expect(first).toEqual(committed);
  });

  it('reports the expected totals for the new and old rules', () => {
    const { totals, review } = runIncidentEval(dir);
    expect(totals.new).toEqual({ TP: 4, FP: 0, FN: 0, correctNonLink: 4, correctUncertain: 2, statusMismatch: 0 });
    expect(totals.old).toEqual({ TP: 3, FP: 3, FN: 1, correctNonLink: 1, correctUncertain: 0, statusMismatch: 2 });
    expect(review).toEqual({ checked: 1, passed: 1 });
  });
});
