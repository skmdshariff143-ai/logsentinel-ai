"use client";

import { useState } from "react";
import { Check, Copy, Download } from "lucide-react";
import type { DetectionEvent } from "@/lib/detection/types";
import { blockableIps, firewallScript, nginxDenyList, NO_IPS_HINT, NO_SIGMA_HINT, sigmaRule } from "@/lib/report/defense";
import { downloadBlob } from "@/lib/report/csv";

interface Item {
  id: string;
  label: string;
  file: string;
  mime: string;
  build: (events: DetectionEvent[]) => string;
  hint: string;
}

const ITEMS: Item[] = [
  { id: "nginx", label: "Nginx deny list", file: "logsentinel-deny.conf", mime: "text/plain", build: (e) => nginxDenyList(e), hint: NO_IPS_HINT },
  { id: "fw", label: "Firewall script", file: "logsentinel-block.sh", mime: "text/x-shellscript", build: (e) => firewallScript(e), hint: NO_IPS_HINT },
  { id: "sigma", label: "Sigma rule", file: "logsentinel-sigma.yml", mime: "text/yaml", build: (e) => sigmaRule(e), hint: NO_SIGMA_HINT },
];

function Row({ item, events }: { item: Item; events: DetectionEvent[] }) {
  const [done, setDone] = useState(false);
  const enabled = item.id === "sigma" ? sigmaRule(events) !== "" : blockableIps(events).length > 0;
  const btn = "flex items-center gap-1 rounded border border-slate-600 px-2 py-1 text-xs hover:bg-slate-700 disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:bg-transparent";
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/40 px-3 py-2">
      <div className="min-w-0">
        <div className="text-sm font-medium text-slate-200">{item.label}</div>
        <div className="font-mono text-xs text-slate-500">{enabled ? item.file : item.hint}</div>
      </div>
      <div className="flex gap-2">
        <button
          disabled={!enabled}
          title={enabled ? undefined : item.hint}
          onClick={async () => {
            try {
              await navigator.clipboard.writeText(item.build(events));
              setDone(true);
              setTimeout(() => setDone(false), 1500);
            } catch {
              /* clipboard blocked */
            }
          }}
          className={btn}
        >
          {done ? <Check size={12} className="text-emerald-400" /> : <Copy size={12} />}
          {done ? "Copied" : "Copy"}
        </button>
        <button disabled={!enabled} title={enabled ? undefined : item.hint} onClick={() => downloadBlob(item.file, item.build(events), `${item.mime};charset=utf-8`)} className={btn}>
          <Download size={12} /> Download
        </button>
      </div>
    </div>
  );
}

export default function DefenseExports({ events }: { events: DetectionEvent[] }) {
  return (
    <div className="space-y-2" role="group" aria-label="Defense exports">
      <h3 className="text-sm font-semibold tracking-wide text-slate-300">Defense Exports</h3>
      <p className="text-xs text-slate-500">Block lists use only validated source IPs from High and Critical events. Review before applying.</p>
      <div className="grid grid-cols-1 gap-2 lg:grid-cols-3">
        {ITEMS.map((i) => (
          <Row key={i.id} item={i} events={events} />
        ))}
      </div>
    </div>
  );
}
