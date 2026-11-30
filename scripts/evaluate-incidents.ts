import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { runIncidentEval, type Totals } from './incident-eval-core';

const root = join(__dirname, '..');
const result = runIncidentEval(join(root, 'data', 'eval-incidents'));

mkdirSync(join(root, 'docs', 'evidence'), { recursive: true });
writeFileSync(join(root, 'docs', 'evidence', 'incident-eval-result.json'), JSON.stringify(result, null, 2) + '\n');

const pad = (s: string | number, n: number): string => String(s).padEnd(n);
console.log(`${pad('Case', 6)}${pad('Account', 9)}${pad('Expected', 12)}${pad('Observed', 12)}${pad('New', 19)}${pad('Old (SSH-003)', 32)}Event IDs (observed)`);
for (const c of result.cases) {
  for (const r of c.rows) {
    const ids = r.observed.status === 'none' ? '-' : `${r.observed.failureEventIds.join(',') || '-'} -> ${r.observed.successEventId}`;
    console.log(`${pad(c.id, 6)}${pad(r.account || '-', 9)}${pad(r.expected, 12)}${pad(r.observed.status, 12)}${pad(r.outcome, 19)}${pad(`${r.old.status} ${r.old.outcome}`, 32)}${ids}`);
  }
  if (c.review) console.log(`${pad(c.id, 6)}review-worthy incident for ${c.review.sourceIp}: raised=${c.review.incidentRaised ? 'yes' : 'no'} rules=${c.review.observedRuleIds.join(',') || '-'} linkedLogins=${c.review.linkedLogins} -> ${c.review.passed ? 'PASS' : 'FAIL'}`);
}

const row = (name: string, t: Totals): string =>
  `${pad(name, 24)}${pad(t.TP, 5)}${pad(t.FP, 5)}${pad(t.FN, 5)}${pad(t.correctNonLink, 18)}${pad(t.correctUncertain, 18)}${t.statusMismatch}`;
console.log(`\n${pad('Totals', 24)}${pad('TP', 5)}${pad('FP', 5)}${pad('FN', 5)}${pad('correct non-link', 18)}${pad('correct uncertain', 18)}status mismatch`);
console.log(row('New (same-account link)', result.totals.new));
console.log(row('Old (SSH-003 source)', result.totals.old));
console.log(`Review-worthy incidents raised: ${result.review.passed}/${result.review.checked}`);
