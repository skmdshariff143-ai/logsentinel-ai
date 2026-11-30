"use client";

import { useState } from "react";
// Display only: expected values come from ground truth, so the runtime detector must never import this.
import result from "../../../docs/evidence/incident-eval-result.json";
import rawLines from "@/data/eval-incident-lines.json";
import { differingCases, incidentCounts } from "@/lib/evaluation/view";
import { Card } from "@/components/dashboard/ui";
import ScrollTable, { TD, TH } from "./ScrollTable";

const fixtureLines: Record<string, string[]> = rawLines;
const differing = differingCases(result.cases);
const ids = (list: string[]) => list.join(", ") || "none listed";

export default function IncidentSection() {
  const [selected, setSelected] = useState(differing[0]?.id ?? "");
  const chosen = differing.find((c) => c.id === selected);
  const scope = `on ${result.cases.length} synthetic scenarios`;

  return (
    <section data-testid="eval-incident" aria-labelledby="eval-incident-title" className="min-w-0 space-y-4">
      <div>
        <h2 id="eval-incident-title" className="text-lg font-semibold">
          2. Incident level: Were the right failed logins linked to the right later success?
        </h2>
        <p className="mt-1 text-sm text-slate-400">
          Small SSH scenarios {scope}, written by the same author as the detector. They show how the logic behaves on these cases, not on real traffic.
        </p>
      </div>

      <Card title="New rule against the old rule">
        <ScrollTable caption={`Relationship outcomes, ${scope}`}>
          <thead>
            <tr>
              <th scope="col" className={TH}>Outcome</th>
              <th scope="col" className={TH}>New: same account, same source, time window</th>
              <th scope="col" className={TH}>Old: SSH-003, source address only</th>
            </tr>
          </thead>
          <tbody>
            {incidentCounts(result).map((r) => (
              <tr key={r.label}>
                <th scope="row" className={TH}>{r.label}</th>
                <td className={TD}>{r.next}, {scope}</td>
                <td className={TD}>{r.old === "not scored" ? r.old : `${r.old}, ${scope}`}</td>
              </tr>
            ))}
          </tbody>
        </ScrollTable>
        <p className="mt-2 text-xs text-slate-400">
          The old rule names no account and no failed attempts, so it is scored on the success line only: a correct link there means only that it flagged the right login.
        </p>
      </Card>

      <Card title="Scenarios where the old and new rules differ">
        <label htmlFor="eval-scenario" className="block text-sm text-slate-300">Scenario</label>
        <select
          id="eval-scenario"
          data-testid="eval-scenario-select"
          value={selected}
          onChange={(e) => setSelected(e.target.value)}
          className="mt-1 min-h-11 w-full max-w-full rounded-md border border-slate-700 bg-slate-950 px-3 text-sm text-slate-200"
        >
          {differing.map((c) => (
            <option key={c.id} value={c.id}>{c.id}: {c.title}</option>
          ))}
        </select>

        {chosen && (
          <div aria-live="polite" className="mt-3 space-y-3 text-sm">
            <p className="break-words text-slate-200">{chosen.id}: {chosen.title}</p>
            {chosen.rows.map((r) => (
              <div key={r.expectedSuccessEventId} className="space-y-3">
                <ScrollTable caption={`Expected and observed for ${r.account} from ${r.sourceIp}`}>
                  <thead>
                    <tr>
                      <th scope="col" className={TH}>Result</th>
                      <th scope="col" className={TH}>Status</th>
                      <th scope="col" className={TH}>Failed-login event IDs</th>
                      <th scope="col" className={TH}>Success event ID</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <th scope="row" className={TH}>Expected (ground truth)</th>
                      <td className={TD}>{r.expected}</td>
                      <td className={TD}>{ids(r.expectedFailureEventIds)}</td>
                      <td className={TD}>{r.expectedSuccessEventId}</td>
                    </tr>
                    <tr>
                      <th scope="row" className={TH}>Observed, new rule ({r.outcome})</th>
                      <td className={TD}>{r.observed.status}</td>
                      <td className={TD}>{ids(r.observed.failureEventIds)}</td>
                      <td className={TD}>{r.observed.successEventId}</td>
                    </tr>
                    <tr>
                      <th scope="row" className={TH}>Observed, old rule ({r.old.outcome})</th>
                      <td className={TD}>{r.old.status}</td>
                      <td className={TD}>not reported</td>
                      <td className={TD}>{r.expectedSuccessEventId}</td>
                    </tr>
                  </tbody>
                </ScrollTable>
                <p className="break-words text-slate-300">New rule explanation: {r.observed.text}</p>
              </div>
            ))}
            <p className="text-xs text-slate-400">Failed-login event IDs are scored only where a link is expected. EVT-0001 is line 1 of the file.</p>
            <figure className="min-w-0">
              <figcaption className="break-all text-xs text-slate-400">Synthetic source lines: data/eval-incidents/{chosen.id}.log</figcaption>
              <div
                tabIndex={0}
                role="region"
                aria-label={`Source lines for ${chosen.id}`}
                className="mt-1 overflow-x-auto rounded-md bg-slate-950 p-3"
              >
                <ol className="list-inside list-decimal font-mono text-xs text-slate-300">
                  {(fixtureLines[chosen.id] ?? []).map((line, i) => (
                    <li key={i} className="whitespace-pre">{line}</li>
                  ))}
                </ol>
              </div>
            </figure>
          </div>
        )}
      </Card>
    </section>
  );
}
