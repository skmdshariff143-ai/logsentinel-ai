// Pure text and count helpers for the evaluation screen. Data is passed in; only the eval components import it.

export function lineRates({ tp, fp, tn, fn }: { tp: number; fp: number; tn: number; fn: number }) {
  const rate = (label: string, name: string, num: number, den: number, meaning: string) => ({
    label,
    num,
    den,
    value: den === 0 ? 'n/a' : `${((num / den) * 100).toFixed(1)}%`,
    sentence:
      den === 0
        ? `${name} not defined (0 ${meaning})`
        : `${name} ${((num / den) * 100).toFixed(1)}% = ${num.toLocaleString('en-US')} of ${den.toLocaleString('en-US')} ${meaning}`,
  });
  return [
    rate('Precision', 'precision', tp, tp + fp, 'flagged lines that were attacks'),
    rate('Recall', 'recall', tp, tp + fn, 'attack lines flagged'),
    rate('F1', 'F1', 2 * tp, 2 * tp + fp + fn, '(twice the correct flags, over twice the correct flags plus false alarms plus misses)'),
    rate('False positive rate', 'false positive rate', fp, fp + tn, 'benign lines wrongly flagged'),
  ];
}

interface AblationRow {
  mode: string;
  precision: number;
  recall: number;
  f1: number;
  falsePositiveRate: number;
}

export function ablationVerdict(rows: AblationRow[]): string {
  const hybrid = rows.find((r) => r.mode === 'hybrid');
  const rules = rows.find((r) => r.mode === 'rules');
  if (!hybrid || !rules) return 'Hybrid and rules-only results are not both available.';
  const keys = [
    ['precision', 'precision'],
    ['recall', 'recall'],
    ['f1', 'F1'],
    ['falsePositiveRate', 'false positive rate'],
  ] as const;
  const diffs = keys
    .filter(([k]) => hybrid[k] !== rules[k])
    .map(([k, name]) => {
      const points = (hybrid[k] - rules[k]) * 100;
      return `${name} ${points > 0 ? '+' : ''}${points.toFixed(2)} points`;
    });
  return diffs.length === 0
    ? 'Hybrid adds zero lift over rules on this dataset: precision, recall, F1 and false positive rate are identical.'
    : `Hybrid minus rules-only on this dataset: ${diffs.join(', ')}.`;
}

export function differingCases<C extends { rows: { outcome: string; old: { outcome: string } }[] }>(cases: C[]): C[] {
  return cases.filter((c) => c.rows.some((r) => r.outcome !== r.old.outcome));
}

interface Totals {
  TP: number;
  FP: number;
  FN: number;
  correctNonLink: number;
  correctUncertain: number;
  statusMismatch: number;
}

export function incidentCounts(result: {
  cases: { rows: { expected: string }[] }[];
  totals: { new: Totals; old: Totals };
  review: { checked: number; passed: number };
}) {
  const expected = result.cases.flatMap((c) => c.rows.map((r) => r.expected));
  const count = (status: string) => expected.filter((e) => e === status).length;
  const linked = count('linked');
  const other = expected.length - linked;
  const row = (label: string, text: (t: Totals) => string) => ({ label, next: text(result.totals.new), old: text(result.totals.old) });
  return [
    row('Correct links', (t) => `${t.TP} of ${linked} expected links`),
    row('Missed links', (t) => `${t.FN} of ${linked} expected links`),
    row('False links', (t) => `${t.FP} (${other} relationships should not be linked)`),
    row('Correct "not linked"', (t) => `${t.correctNonLink} of ${count('not-linked')} expected non-links`),
    row('Correct "uncertain"', (t) => `${t.correctUncertain} of ${count('uncertain')} expected uncertain`),
    row('Wrong status without a false link', (t) => `${t.statusMismatch} of ${other} relationships that should not be linked`),
    { label: 'Review-worthy incident raised (C6)', next: `${result.review.passed} of ${result.review.checked} checks`, old: 'not scored' },
  ];
}
