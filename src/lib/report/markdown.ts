import { formatReadableTimestamp } from '@/lib/investigation/builder';
import { loginLinkSentences, uncertainLinkGaps } from '@/lib/investigation/loginLinks';
import type { AnalystRecord, InvestigationBrief, InvestigationCase } from '@/lib/investigation/types';

const MAX_MISSING_SHOWN = 5;

function mdEscape(s: string): string {
  return String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function investigationToMarkdown(
  incident: InvestigationCase,
  record?: AnalystRecord | null,
  briefOverride?: InvestigationBrief | null,
): string {
  const brief = briefOverride ?? record?.brief ?? null;
  const status = record?.status ?? 'New';
  const disposition = record?.disposition ?? 'Unreviewed';
  const note = record?.note?.trim() || '_No analyst note recorded yet._';
  const updatedAt = record?.updatedAt ? formatReadableTimestamp(record.updatedAt) : 'Not saved yet';

  const lines: string[] = [];

  lines.push(`# Investigation Evidence Report: ${incident.id} — ${incident.title}`);
  lines.push('');

  if (incident.isSynthetic) {
    lines.push(
      `> **Synthetic Data Notice:** This investigation was generated from a synthetic demonstration dataset (\`${incident.datasetSource}\`) for training, demonstration, and academic evaluation. Do not treat synthetic entries as real production telemetry.`,
    );
    lines.push('');
  }

  lines.push('## 1. Case Overview');
  lines.push('');
  lines.push(`| Field | Value |`);
  lines.push(`| --- | --- |`);
  lines.push(`| Investigation ID | \`${incident.id}\` |`);
  lines.push(`| Case Key | \`${incident.caseKey}\` |`);
  lines.push(`| Case Type | ${incident.kind === 'incident' ? 'Flagged Incident' : 'Benign Comparison Window'} |`);
  lines.push(`| Engine Priority | **${incident.priority}** (Risk Score: ${incident.riskScore}/100) |`);
  lines.push(`| Primary Category | ${incident.category} |`);
  lines.push(`| Dataset Source | ${mdEscape(incident.datasetSource)}${incident.isSynthetic ? ' (Synthetic)' : ''} |`);
  lines.push(`| Log Format | ${incident.format.toUpperCase()} |`);
  lines.push(`| Source IP | \`${incident.sourceIp}\` |`);
  lines.push(`| Affected Accounts (${incident.counts.distinctAccounts}) | ${incident.affectedAccounts.length ? incident.affectedAccounts.map((a) => `\`${a}\``).join(', ') : 'None'} |`);
  lines.push(`| Time Window | ${incident.timeWindow.label} |`);
  lines.push(`| Why Flagged / Summary | ${mdEscape(incident.reason)} |`);
  lines.push('');

  lines.push('## 2. Observed Counts');
  lines.push('');
  lines.push(`- **Total events in window:** ${incident.counts.totalEvents}`);
  lines.push(`- **Login / request attempts:** ${incident.counts.loginAttempts}`);
  lines.push(`- **Failed attempts:** ${incident.counts.failures}${incident.failureEventIds.length ? ` (${incident.failureEventIds.join(', ')})` : ''}`);
  lines.push(`- **Successful attempts:** ${incident.counts.successes}`);
  lines.push(
    `- **Linked logins after repeated failures (same account and source, inside the window):** ${incident.counts.successAfterFailure}${
      incident.successAfterFailureEventIds.length ? ` (${incident.successAfterFailureEventIds.join(', ')})` : ''
    }`,
  );
  lines.push(`- **Distinct accounts involved:** ${incident.counts.distinctAccounts}`);
  lines.push(`- **Distinct sources involved:** ${incident.counts.distinctSources}`);
  lines.push(`- **Flagged threat events:** ${incident.counts.threatEvents}`);
  lines.push('');

  if (incident.loginLinks.length > 0 || incident.legacyAssociation) {
    lines.push('### Why these events are linked');
    lines.push('');
    for (const sentence of loginLinkSentences(incident.loginLinks, 10)) lines.push(`- ${mdEscape(sentence)}`);
    if (incident.legacyAssociation) lines.push(`- ${mdEscape(incident.legacyAssociation)}`);
    lines.push('');
  }

  lines.push('## 3. Detection Engine Findings');
  lines.push('');
  lines.push('### Layer 1: Deterministic Rule Findings');
  lines.push('');
  if (incident.rules.length === 0) {
    lines.push('_No deterministic attack rules triggered. Activity stayed below all configured thresholds._');
  } else {
    lines.push('| Rule ID | Category | Description | Threshold | Observed Count | Max Confidence | Supporting Event IDs |');
    lines.push('| --- | --- | --- | --- | ---: | ---: | --- |');
    for (const r of incident.rules) {
      lines.push(
        `| \`${r.ruleId}\` | ${mdEscape(r.category)} | ${mdEscape(r.description)} | ${mdEscape(r.threshold)} | ${r.observedCount} | ${r.maxConfidence}% | ${r.eventIds.map((id) => `\`${id}\``).join(', ')} |`,
      );
    }
  }
  lines.push('');

  lines.push('### Layer 2: Statistical Anomaly Score & Historical Baseline');
  lines.push('');
  lines.push(`- **Anomaly max score:** ${incident.anomaly.maxScore}/100 (average: ${incident.anomaly.avgScore}/100)`);
  lines.push(`- **Anomaly triggers:** ${incident.anomaly.triggers.length ? incident.anomaly.triggers.join('; ') : 'None'}`);
  lines.push(`- **Anomaly supporting event IDs:** ${incident.anomaly.eventIds.length ? incident.anomaly.eventIds.map((id) => `\`${id}\``).join(', ') : 'None'}`);
  lines.push(`- **Historical baseline:** ${incident.baseline.available ? incident.baseline.note : `Unavailable — ${incident.baseline.note}`}`);
  lines.push('');

  lines.push('## 4. Investigation Brief (Model / Local Evidence Observations)');
  lines.push('');
  if (!brief) {
    lines.push('_No investigation brief has been generated for this case yet._');
  } else {
    lines.push(`- **Source:** ${brief.label}`);
    lines.push(`- **Generated at:** ${formatReadableTimestamp(brief.generatedAt)}`);
    lines.push(
      `- **Citation validation:** ${brief.citationCheck.valid ? 'Passed' : 'Fallback applied'} (${brief.citationCheck.verifiedEventIds.length} verified event ID${brief.citationCheck.verifiedEventIds.length === 1 ? '' : 's'}, ${brief.citationCheck.rejectedEventIds.length} rejected)`,
    );
    if (brief.fallbackReason) {
      lines.push(`- **Fallback note:** ${brief.fallbackReason}`);
    }
    lines.push('- **Scope notice:** Advisory summary only; detection priority and analyst disposition are independent.');
    lines.push('');

    lines.push('### Observed Facts');
    for (const f of brief.observedFacts) {
      const cites = f.citations.length ? ` [${f.citations.map((c) => `\`${c}\``).join(', ')}]` : '';
      lines.push(`- ${f.statement}${cites}`);
    }
    lines.push('');

    lines.push('### Possible Interpretation');
    for (const p of brief.possibleInterpretation) {
      const cites = p.citations.length ? ` [${p.citations.map((c) => `\`${c}\``).join(', ')}]` : '';
      lines.push(`- ${p.statement}${cites}`);
    }
    lines.push('');

    lines.push('### Missing Evidence');
    // The brief's own reasons are always kept; only per-login gaps are capped, and the omitted ones
    // stay inspectable through their event IDs.
    const norm = (m: string) => mdEscape(m).replace(/\s+/g, ' ').trim();
    const briefReasons = [...new Set(brief.missingEvidence.map(norm))];
    const linkGaps = [...new Set(uncertainLinkGaps(incident.loginLinks).map(norm))].filter((g) => !briefReasons.includes(g));
    for (const m of [...linkGaps.slice(0, MAX_MISSING_SHOWN), ...briefReasons]) lines.push(`- ${m}`);
    if (linkGaps.length > MAX_MISSING_SHOWN) {
      const omitted = linkGaps.slice(MAX_MISSING_SHOWN);
      const omittedIds = [...new Set(omitted.flatMap((m) => m.match(/EVT-\d+/g) ?? []))];
      const inspect = omittedIds.length ? `; inspect ${omittedIds.join(', ')} in the timeline` : '';
      lines.push(`- +${omitted.length} more login${omitted.length === 1 ? '' : 's'} with missing evidence not shown${inspect}`);
    }
    lines.push('');

    lines.push('### Next Manual Check');
    for (const n of brief.nextManualCheck) {
      lines.push(`- ${n}`);
    }
  }
  lines.push('');

  lines.push('## 5. Analyst Judgment');
  lines.push('');
  lines.push(`- **Status:** ${status}`);
  lines.push(`- **Disposition:** ${disposition}`);
  lines.push(`- **Last updated:** ${updatedAt}`);
  lines.push(`- **Analyst note:** ${note}`);
  lines.push('');

  lines.push('## 6. Ordered Event Evidence');
  lines.push('');
  lines.push(`Event IDs in this investigation: ${incident.eventIds.map((id) => `\`${id}\``).join(', ')}`);
  lines.push('');
  lines.push('| Event ID | Line | Timestamp | Source IP | Account / Path | Action / Status | Rules | Risk | Raw Log |');
  lines.push('| --- | ---: | --- | --- | --- | --- | --- | ---: | --- |');
  for (const e of incident.events) {
    const target = e.username ?? e.path ?? '—';
    const action = incident.format === 'ssh' ? (e.sshEvent ?? 'other') : `${e.method ?? ''} ${e.status ?? ''}`.trim();
    const rulesCell = e.ruleIds.length ? e.ruleIds.map((r) => `\`${r}\``).join(', ') : '—';
    lines.push(
      `| \`${e.eventId}\` | ${e.lineNo} | ${formatReadableTimestamp(e.timestamp)} | \`${e.ip ?? '—'}\` | ${mdEscape(target)} | ${mdEscape(action)} | ${rulesCell} | ${e.riskScore} | \`${mdEscape(e.raw)}\` |`,
    );
  }
  lines.push('');

  return lines.join('\n');
}
