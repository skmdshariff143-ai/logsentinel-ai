import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { labelFor, parseAuthJsonl, investigate, rankIncidents } from '../src/lib/investigate';
import type { PriorityLabel, ScoredIncident } from '../src/lib/investigate';

// Held-out evaluation of the Auth Investigations engine. The engine never sees the labels: they are read only here, after detection.
// Unit of evaluation = scenario. An incident matches a scenario when it covers >= 50% of the scenario's labeled event ids.

interface Scenario {
  scenarioId: string;
  queueDay: number;
  label: 'malicious' | 'benign';
  kind: string;
  eventIds: string[];
}
interface Labels {
  seed: number;
  version: number;
  queueDates: string[];
  scenarios: Scenario[];
}

type Mode = 'rules' | 'anomaly';
const MODES: Mode[] = ['rules', 'anomaly'];
const MODE_NAME: Record<Mode, string> = { rules: 'rules only', anomaly: 'rules + anomaly' };
const ORDER: Record<PriorityLabel, number> = { Low: 0, Medium: 1, High: 2 };

const r4 = (x: number) => Math.round(x * 10000) / 10000;
const div = (a: number, b: number) => (b === 0 ? 0 : a / b);

const text = readFileSync(join('data', 'eval', 'auth-eval.jsonl'), 'utf8');
const labels: Labels = JSON.parse(readFileSync(join('data', 'eval', 'auth-eval-labels.json'), 'utf8'));
const { events, report } = parseAuthJsonl(text);
if (report.rejected || report.duplicates) throw new Error(`eval file did not import cleanly: ${JSON.stringify(report)}`);

const result = investigate(events);
const queueStart = Date.parse(`${labels.queueDates[0]}T00:00:00Z`);
const queue = result.incidents.filter((i) => i.startMs >= queueStart);
const historyIncidents = result.incidents.length - queue.length;
const dayOf = (i: ScoredIncident) => labels.queueDates.indexOf(i.start.slice(0, 10)) + 1;
const labelOf = (i: ScoredIncident, m: Mode): PriorityLabel => (m === 'rules' ? labelFor(i.priority.rulePoints) : i.priority.label);
const flagged = (i: ScoredIncident, m: Mode) => labelOf(i, m) !== 'Low';

const matches = new Map<string, Scenario[]>();
for (const inc of queue) {
  const ids = new Set(inc.eventIds);
  matches.set(inc.id, labels.scenarios.filter((s) => s.eventIds.filter((id) => ids.has(id)).length >= s.eventIds.length / 2));
}
const matched = (i: ScoredIncident) => matches.get(i.id)!;
const malicious = labels.scenarios.filter((s) => s.label === 'malicious');
const benign = labels.scenarios.filter((s) => s.label === 'benign');
const isGenuine = (i: ScoredIncident) => matched(i).some((s) => s.label === 'malicious');
const tag = (i: ScoredIncident) => (matched(i).map((s) => `${s.scenarioId}:${s.kind}`).join(',') || 'unlabeled');

const dayIndexes = labels.queueDates.map((_, d) => d + 1);
const ranked = (m: Mode, day: number) => rankIncidents(queue.filter((i) => dayOf(i) === day), { useAnomaly: m === 'anomaly' });
const out: string[] = [];
const say = (s = '') => out.push(s);

const detected = malicious.filter((s) => queue.some((i) => matched(i).includes(s)));
const missedByRules = malicious.filter((s) => !detected.includes(s));

function evaluate(m: Mode) {
  const flaggedIncidents = queue.filter((i) => flagged(i, m));
  const tp = flaggedIncidents.filter(isGenuine);
  const fp = flaggedIncidents.filter((i) => !isGenuine(i));
  const covered = malicious.filter((s) => flaggedIncidents.some((i) => matched(i).includes(s)));
  const fn = malicious.filter((s) => !covered.includes(s));
  const benignFlagged = benign.filter((s) => flaggedIncidents.some((i) => matched(i).includes(s)));
  const perDay = dayIndexes.map((day) => {
    const top3 = ranked(m, day).slice(0, 3);
    const genuine = malicious.filter((s) => s.queueDay === day && top3.some((i) => matched(i).includes(s)));
    return { day, incidents: ranked(m, day).length, top3Slots: top3.length, genuineInTop3: genuine.length, genuineTotal: malicious.filter((s) => s.queueDay === day).length };
  });
  const top3Genuine = perDay.reduce((n, d) => n + d.genuineInTop3, 0);
  const top3Slots = perDay.reduce((n, d) => n + d.top3Slots, 0);
  return {
    flaggedIncidents,
    tp, fp, fn, covered, benignFlagged, perDay,
    metrics: {
      genuineInTop3: top3Genuine,
      genuineTotal: malicious.length,
      precisionAt3: r4(div(top3Genuine, top3Slots)),
      benignFlaggedScenarios: benignFlagged.length,
      benignTotal: benign.length,
      tp: tp.length,
      fp: fp.length,
      fn: fn.length,
      precision: r4(div(tp.length, tp.length + fp.length)),
      recall: r4(div(covered.length, malicious.length)),
    },
  };
}
const ev = { rules: evaluate('rules'), anomaly: evaluate('anomaly') };

say('Auth Investigations: held-out evaluation');
say(`seed ${labels.seed}, dataset version ${labels.version}, ${events.length} events, ${queue.length} queue-day incidents (${historyIncidents} earlier incidents in the 14-day history are not scored)`);
say(`scenarios: ${malicious.length} malicious, ${benign.length} benign; detected by rules at all: ${detected.length}/${malicious.length}`);
say();

for (const day of dayIndexes) {
  say(`Queue day ${day} (${labels.queueDates[day - 1]})`);
  const byRules = ranked('rules', day);
  const byAnomaly = ranked('anomaly', day);
  byAnomaly.forEach((inc, k) => {
    const rr = byRules.indexOf(inc) + 1;
    say(`  #${k + 1} (rules-only rank #${rr})  ${inc.priority.final} ${labelOf(inc, 'anomaly')} (rules ${inc.priority.rulePoints} ${labelOf(inc, 'rules')})  ${isGenuine(inc) ? 'GENUINE' : 'benign '}  [${tag(inc)}]  ${inc.title}`);
  });
  say(`  genuine in top 3: rules only ${ev.rules.perDay[day - 1].genuineInTop3}/${ev.rules.perDay[day - 1].genuineTotal}, rules + anomaly ${ev.anomaly.perDay[day - 1].genuineInTop3}/${ev.anomaly.perDay[day - 1].genuineTotal}`);
}

say();
say('Summary (flagged = Medium or High)');
const rows: [string, (m: Mode) => string][] = [
  ['genuine in top 3 (of 16)', (m) => `${ev[m].metrics.genuineInTop3}`],
  ['precision@3', (m) => `${ev[m].metrics.precisionAt3}`],
  ['benign scenarios flagged', (m) => `${ev[m].metrics.benignFlaggedScenarios}/${benign.length}`],
  ['TP / FP / FN', (m) => `${ev[m].metrics.tp} / ${ev[m].metrics.fp} / ${ev[m].metrics.fn}`],
  ['precision', (m) => `${ev[m].metrics.precision}`],
  ['recall', (m) => `${ev[m].metrics.recall}`],
];
say(`  ${'metric'.padEnd(28)}${'rules only'.padEnd(16)}rules + anomaly`);
for (const [name, f] of rows) say(`  ${name.padEnd(28)}${f('rules').padEnd(16)}${f('anomaly')}`);

// The anomaly line is always last in the explanation; rules-only output omits it.
const explain = (i: ScoredIncident, m: Mode) => (m === 'rules' ? i.priority.explanation.slice(0, -1) : i.priority.explanation);
const fpList = (m: Mode) => ev[m].fp.map((i) => ({ incidentId: i.id, scenario: tag(i), label: labelOf(i, m), points: m === 'rules' ? i.priority.rulePoints : i.priority.final, explanation: explain(i, m) }));
const fnList = (m: Mode) =>
  ev[m].fn.map((s) => {
    const inc = queue.find((i) => matched(i).includes(s));
    return { scenario: `${s.scenarioId}:${s.kind}`, queueDay: s.queueDay, reason: inc ? `incident detected but labeled ${labelOf(inc, m)}` : 'no incident: the rules never fired', explanation: inc ? explain(inc, m) : [] };
  });
for (const m of MODES) {
  say();
  say(`False positives, ${MODE_NAME[m]} (${ev[m].fp.length})`);
  for (const f of fpList(m)) say(`  ${f.scenario}  ${f.label} ${f.points}\n      ${f.explanation.join('\n      ')}`);
  say(`Missed malicious scenarios, ${MODE_NAME[m]} (${ev[m].fn.length})`);
  for (const f of fnList(m)) say(`  ${f.scenario} day ${f.queueDay}: ${f.reason}${f.explanation.length ? `\n      ${f.explanation.join('\n      ')}` : ''}`);
}

interface Change { incidentId: string; scenario: string; truth: string; rulesRank: number; anomalyRank: number; rulesLabel: PriorityLabel; anomalyLabel: PriorityLabel; effect: 'better' | 'worse' | 'neutral' }
const changes: Change[] = [];
for (const day of dayIndexes) {
  const byRules = ranked('rules', day);
  for (const [k, inc] of ranked('anomaly', day).entries()) {
    const rulesRank = byRules.indexOf(inc) + 1;
    const [rl, al] = [labelOf(inc, 'rules'), labelOf(inc, 'anomaly')];
    if (rulesRank === k + 1 && rl === al) continue;
    const up = ORDER[al] - ORDER[rl] || rulesRank - (k + 1);
    const good = isGenuine(inc) ? up : -up;
    changes.push({ incidentId: inc.id, scenario: tag(inc), truth: isGenuine(inc) ? 'malicious' : 'benign', rulesRank, anomalyRank: k + 1, rulesLabel: rl, anomalyLabel: al, effect: good > 0 ? 'better' : good < 0 ? 'worse' : 'neutral' });
  }
}
const effects = (e: Change['effect']) => changes.filter((c) => c.effect === e).length;
say();
say(`Anomaly changed rank or label for ${changes.length} of ${queue.length} incidents: ${effects('better')} better, ${effects('worse')} worse, ${effects('neutral')} neutral`);
for (const c of changes) say(`  ${c.effect.toUpperCase().padEnd(7)} ${c.scenario} (${c.truth}) rank ${c.rulesRank} -> ${c.anomalyRank}, label ${c.rulesLabel} -> ${c.anomalyLabel}`);
const assessed = queue.filter((i) => i.anomaly.status === 'ok').length;
say(`Anomaly assessed ${assessed} of ${queue.length} queue incidents; the rest had insufficient history and use rules only.`);

const same = JSON.stringify(ev.rules.metrics) === JSON.stringify(ev.anomaly.metrics);
const verdict = same
  ? 'The anomaly layer produced identical metrics to rules only on this dataset: no measurable value added.'
  : `The anomaly layer changed the metrics (see table); net incident effects: ${effects('better')} better, ${effects('worse')} worse.`;
say();
say(verdict);

console.log(out.join('\n'));

const outPath = join('docs', 'evidence', 'auth-eval-result.json');
mkdirSync(join('docs', 'evidence'), { recursive: true });
writeFileSync(
  outPath,
  JSON.stringify(
    {
      metadata: { seed: labels.seed, datasetVersion: labels.version, node: process.version, date: new Date().toISOString() },
      config: result.config,
      dataset: { events: events.length, queueIncidents: queue.length, historyIncidentsNotScored: historyIncidents, malicious: malicious.length, benign: benign.length, detectedByRules: detected.length, missedByRules: missedByRules.map((s) => `${s.scenarioId}:${s.kind}`), anomalyAssessed: assessed },
      rulesOnly: { metrics: ev.rules.metrics, perDay: ev.rules.perDay, falsePositives: fpList('rules'), missed: fnList('rules') },
      rulesPlusAnomaly: { metrics: ev.anomaly.metrics, perDay: ev.anomaly.perDay, falsePositives: fpList('anomaly'), missed: fnList('anomaly') },
      anomalyChanges: changes,
      verdict,
    },
    null,
    2,
  ) + '\n',
);
console.log(`\nWrote ${outPath}`);
