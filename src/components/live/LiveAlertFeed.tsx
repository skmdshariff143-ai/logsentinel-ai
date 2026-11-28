import type { DetectionEvent } from "@/lib/detection/types";
import type { IngestSource } from "@/lib/ingest/types";
import { sevOf } from "@/lib/client/theme";
import { Card, SevBadge } from "@/components/dashboard/ui";

export interface LiveAlert {
  key: string;
  at: number;
  source: IngestSource;
  event: DetectionEvent;
}

const clock = (t: number) => new Date(t).toLocaleTimeString([], { hour12: false });

export default function LiveAlertFeed({ alerts, onOpen }: { alerts: LiveAlert[]; onOpen: (e: DetectionEvent) => void }) {
  return (
    <Card title={`Live Alert Feed (${alerts.length})`}>
      <ul aria-live="polite" aria-label="Live threat alerts, newest first" className="scroll-thin max-h-96 space-y-1.5 overflow-y-auto">
        {alerts.length === 0 && <li className="py-8 text-center text-sm text-slate-500">No threats yet. Start the live feed or fire a test attack.</li>}
        {alerts.map(({ key, at, source, event: e }) => (
          <li key={key}>
            <button
              type="button"
              onClick={() => onOpen(e)}
              aria-label={`Open ${e.severity} ${e.category} alert from ${e.log.ip}`}
              className="flex w-full flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border border-slate-800 bg-slate-950/40 px-3 py-2 text-left text-xs hover:border-slate-600 focus-visible:outline focus-visible:outline-2 focus-visible:outline-sky-400"
              style={{ borderLeftColor: sevOf(e.severity).hex, borderLeftWidth: 3 }}
            >
              <span className="font-mono text-slate-500">{clock(at)}</span>
              <SevBadge severity={e.severity} />
              <span className="font-medium text-slate-200">{e.category}</span>
              <span className="font-mono text-slate-300">{e.log.ip}</span>
              <span className="min-w-0 max-w-full flex-1 truncate font-mono text-slate-500">{e.log.path ?? e.log.username ?? ""}</span>
              {source === "webhook" && (
                <span className="rounded border border-violet-500/40 bg-violet-500/15 px-1.5 py-0.5 font-semibold text-violet-300">Webhook</span>
              )}
            </button>
          </li>
        ))}
      </ul>
    </Card>
  );
}
