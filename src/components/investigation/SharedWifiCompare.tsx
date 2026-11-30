"use client";

import { useEffect, useRef } from "react";
import { Wifi } from "lucide-react";
import { formatDuration } from "@/lib/investigation/builder";
import { SHARED_WIFI_DEMO_SIDES, type DemoSideId, type SharedWifiSideView } from "@/lib/investigation/sharedWifiDemo";
import type { LoginLinkStatus } from "@/lib/investigation/types";
import { Empty } from "@/components/dashboard/ui";
import { EVENT_REF_BUTTON } from "@/lib/client/theme";
import type { RecordSaveState } from "@/hooks/useInvestigationStorage";

const STATUS_LABEL: Record<LoginLinkStatus, string> = {
  linked: "Linked",
  uncertain: "Uncertain",
  "not-linked": "Not linked",
};
const STATUS_CLASS: Record<LoginLinkStatus, string> = {
  linked: "border-rose-500/40 bg-rose-500/10 text-rose-200",
  uncertain: "border-amber-500/40 bg-amber-500/10 text-amber-200",
  "not-linked": "border-slate-600 bg-slate-800 text-slate-300",
};
const MAX_REFS_SHOWN = 8;
// What the save hook actually reported for the demo case; nothing is claimed before a save happens.
const STORAGE_OUTCOME: Record<RecordSaveState, string> = {
  saving: "Saving...",
  saved: "Saved on server for this browser",
  "browser-only": "Saved in this browser only",
  failed: "Not saved",
  conflict: "Not saved",
};

// A save made in this visit reports its real outcome; after a reload only "a note is loaded" is known.
export function noteStatus(storage: RecordSaveState | undefined, hasSavedNote: boolean): string {
  if (storage) return STORAGE_OUTCOME[storage];
  return hasSavedNote ? "A note saved earlier is loaded in this browser" : "No note saved on this case yet";
}

export default function SharedWifiCompare({
  sides,
  loading,
  saveStates,
  savedNoteKeys,
  focusHeading,
  onHeadingFocused,
  onLoad,
  onOpenEvent,
}: {
  sides: SharedWifiSideView[] | null;
  loading: boolean;
  saveStates: Record<string, RecordSaveState>;
  /** caseKeys that already have a non-empty analyst note loaded (from the server or this browser). */
  savedNoteKeys: ReadonlySet<string>;
  focusHeading: boolean;
  onHeadingFocused: () => void;
  onLoad: () => void;
  onOpenEvent: (side: DemoSideId, eventId: string, trigger: HTMLElement) => void;
}) {
  const heading = useRef<HTMLHeadingElement>(null);
  const ready = sides !== null;
  useEffect(() => {
    if (ready && focusHeading) {
      heading.current?.focus();
      onHeadingFocused();
    }
  }, [ready, focusHeading, onHeadingFocused]);

  if (!sides) {
    return (
      <Empty>
        <p className="text-base font-medium text-slate-200">Same Wi-Fi address, different outcomes</p>
        <p className="mt-1">Two synthetic SSH logs share one pattern: five failures, then a successful login. Compare how the engine treats each.</p>
        <button
          type="button"
          disabled={loading}
          onClick={onLoad}
          className="mt-4 inline-flex items-center gap-2 rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
        >
          <Wifi size={16} aria-hidden="true" />
          Compare shared Wi-Fi logins
        </button>
      </Empty>
    );
  }

  return (
    <div className="space-y-3">
      <h2 ref={heading} tabIndex={-1} className="text-base font-semibold text-slate-100">
        Shared Wi-Fi comparison
      </h2>
      <p className="text-sm text-slate-400">
        Each log below went through the same analysis as an upload. A login counts as linked only when earlier failures name the same account, come from the same address and fall inside the window.
      </p>
      <p className="text-xs text-slate-400">
        The demo does not replace your loaded dataset, KPIs or scan history. Notes you save on a demo case are stored like any other note; the outcome of the last save is shown on each side. Event IDs are numbered per log file, so EVT-0001 exists on both sides and points to a different line in each.
      </p>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {sides.map((v) => (
          <Side
            key={v.side}
            view={v}
            storage={saveStates[v.incident.caseKey]}
            hasSavedNote={savedNoteKeys.has(v.incident.caseKey)}
            onOpenEvent={onOpenEvent}
          />
        ))}
      </div>
    </div>
  );
}

function Side({
  view,
  storage,
  hasSavedNote,
  onOpenEvent,
}: {
  view: SharedWifiSideView;
  storage: RecordSaveState | undefined;
  hasSavedNote: boolean;
  onOpenEvent: (side: DemoSideId, eventId: string, trigger: HTMLElement) => void;
}) {
  const { link, incident, side } = view;
  const label = SHARED_WIFI_DEMO_SIDES.find((s) => s.id === side)?.label ?? side;
  const ref = (eventId: string) => (
    <button
      key={eventId}
      type="button"
      data-side={side}
      data-case-key={incident.caseKey}
      data-event-id={eventId}
      onClick={(e) => onOpenEvent(side, eventId, e.currentTarget)}
      aria-label={`Open ${eventId} from ${label}`}
      className={EVENT_REF_BUTTON}
    >
      {eventId}
    </button>
  );
  const failureIds = link.failureEventIds.slice(0, MAX_REFS_SHOWN);

  return (
    <section
      data-testid={`wifi-side-${side}`}
      aria-labelledby={`wifi-${side}-title`}
      className="min-w-0 space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id={`wifi-${side}-title`} className="text-sm font-semibold text-slate-100">
          {label}
        </h3>
        <span className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${STATUS_CLASS[link.status]}`}>
          {STATUS_LABEL[link.status]}
        </span>
      </div>

      <p className="break-words text-sm text-slate-200">{view.explanation}</p>

      <ul data-testid={`wifi-timing-${side}`} className="space-y-0.5 text-sm font-medium text-slate-100">
        {view.timing ? (
          <>
            <li>{`Login came ${formatDuration(view.timing.sinceFirst)} after the first failure`}</li>
            <li>{`Login came ${formatDuration(view.timing.sinceLast)} after the last failure${
              view.timing.lastFailureFor && view.timing.lastFailureFor !== link.account ? ` for ${view.timing.lastFailureFor}` : ""
            }`}</li>
          </>
        ) : (
          <li>No timed failure before the login</li>
        )}
      </ul>

      <dl className="grid grid-cols-2 gap-x-3 gap-y-2 text-xs">
        <Fact term="Source IP" value={incident.sourceIp} />
        <Fact term="Accounts involved" value={incident.affectedAccounts.join(", ") || "none"} />
        <Fact term="Failures were for" value={view.failureAccounts.join(", ") || "none"} />
        <Fact term="Login was for" value={link.account ?? "unknown"} />
        <Fact term="Window" value={formatDuration(link.windowSeconds)} />
        <Fact term="Failure count" value={String(link.failureCount)} />
      </dl>

      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        <span className="text-slate-500">Failures:</span>
        {failureIds.length > 0 ? failureIds.map(ref) : <span className="text-slate-500">none</span>}
        {link.failureEventIds.length > failureIds.length && (
          <span className="text-slate-500">+{link.failureEventIds.length - failureIds.length} more</span>
        )}
        <span className="ml-2 text-slate-500">Login:</span>
        {ref(link.successEventId)}
      </div>

      <p data-testid={`wifi-storage-${side}`} className="text-xs text-slate-400">
        {`Note on this case: ${noteStatus(storage, hasSavedNote)}`}
      </p>

      {view.reviewRules.length > 0 && (
        <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-100">
          <p className="font-semibold">Still worth reviewing at the source level</p>
          <ul className="mt-1.5 space-y-1.5">
            {view.reviewRules.map((r) => (
              <li key={r.ruleId} className="break-words">
                <span className="font-mono font-semibold">{r.ruleId}</span> {r.description} ({r.observedCount} event
                {r.observedCount === 1 ? "" : "s"}):{" "}
                <span className="inline-flex flex-wrap gap-1.5">{r.eventIds.slice(0, MAX_REFS_SHOWN).map(ref)}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}

function Fact({ term, value }: { term: string; value: string }) {
  return (
    <div className="min-w-0">
      <dt className="text-slate-500">{term}</dt>
      <dd className="break-words font-mono text-slate-200">{value}</dd>
    </div>
  );
}
