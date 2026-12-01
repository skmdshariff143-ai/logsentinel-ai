"use client";

import { useEffect, useId, useRef, useState } from "react";
import { Check, ChevronDown } from "lucide-react";
import {
  INVESTIGATION_DISPOSITIONS,
  INVESTIGATION_STATUSES,
  type InvestigationDisposition,
  type InvestigationStatus,
} from "@/lib/investigation/types";
import { HELD_UNTIL_RELOAD, canRetry, outcomeText, type RecordSaveState } from "@/lib/storage/save-outcome";

const STATUS_META: Record<InvestigationStatus, { description: string; tone: string }> = {
  New: {
    description: "Queued for initial analyst triage",
    tone: "text-sky-300",
  },
  Investigating: {
    description: "Active evidence review in progress",
    tone: "text-amber-300",
  },
  Closed: {
    description: "Investigation completed with disposition recorded",
    tone: "text-emerald-300",
  },
};

export function StatusDropdown({
  value,
  onChange,
  disabled = false,
}: {
  value: InvestigationStatus;
  onChange: (next: InvestigationStatus) => void;
  disabled?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(() =>
    Math.max(0, INVESTIGATION_STATUSES.indexOf(value)),
  );
  const containerRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const labelId = useId();
  const listboxId = useId();

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onPointerDown);
    return () => document.removeEventListener("mousedown", onPointerDown);
  }, [open]);

  const selectOption = (next: InvestigationStatus) => {
    onChange(next);
    setOpen(false);
    buttonRef.current?.focus();
  };

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (disabled) return;
    if (e.key === "Escape" && open) {
      e.preventDefault();
      e.stopPropagation();
      setOpen(false);
      buttonRef.current?.focus();
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (!open) {
        setActiveIndex(Math.max(0, INVESTIGATION_STATUSES.indexOf(value)));
        setOpen(true);
      } else {
        setActiveIndex((i) => (i + 1) % INVESTIGATION_STATUSES.length);
      }
      return;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      if (!open) {
        setActiveIndex(Math.max(0, INVESTIGATION_STATUSES.indexOf(value)));
        setOpen(true);
      } else {
        setActiveIndex((i) => (i - 1 + INVESTIGATION_STATUSES.length) % INVESTIGATION_STATUSES.length);
      }
      return;
    }
    if ((e.key === "Enter" || e.key === " ") && open) {
      e.preventDefault();
      selectOption(INVESTIGATION_STATUSES[activeIndex]);
    }
  };

  return (
    <div ref={containerRef} className="relative text-xs text-slate-300" onKeyDown={handleKeyDown}>
      <span id={labelId} className="mb-1 block font-medium">
        Status
      </span>
      <button
        ref={buttonRef}
        type="button"
        disabled={disabled}
        aria-labelledby={labelId}
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listboxId}
        onClick={() => {
          setActiveIndex(Math.max(0, INVESTIGATION_STATUSES.indexOf(value)));
          setOpen((prev) => !prev);
        }}
        className="flex w-full items-center justify-between gap-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-left text-sm text-slate-100 transition-colors hover:border-slate-500 disabled:opacity-50"
      >
        <span className={`font-medium ${STATUS_META[value].tone}`}>{value}</span>
        <ChevronDown
          size={15}
          aria-hidden="true"
          className={`shrink-0 text-slate-400 transition-transform ${open ? "rotate-180" : ""}`}
        />
      </button>

      {open && (
        <ul
          id={listboxId}
          role="listbox"
          aria-labelledby={labelId}
          className="absolute left-0 right-0 z-20 mt-1 overflow-hidden rounded-lg border border-slate-700 bg-slate-950 py-1 shadow-xl"
        >
          {INVESTIGATION_STATUSES.map((option, idx) => {
            const selected = option === value;
            const highlighted = idx === activeIndex;
            return (
              <li
                key={option}
                role="option"
                aria-selected={selected}
                onMouseEnter={() => setActiveIndex(idx)}
                onClick={() => selectOption(option)}
                className={`flex cursor-pointer items-start justify-between gap-2 px-3 py-2 transition-colors ${
                  highlighted ? "bg-slate-800" : "hover:bg-slate-800/70"
                }`}
              >
                <div className="min-w-0">
                  <div className={`text-sm font-medium ${STATUS_META[option].tone}`}>{option}</div>
                  <div className="text-[11px] text-slate-400">{STATUS_META[option].description}</div>
                </div>
                {selected && <Check size={15} className="mt-0.5 shrink-0 text-sky-400" aria-hidden="true" />}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

const QUICK_DISPOSITIONS = INVESTIGATION_DISPOSITIONS.filter((d) => d !== "Unreviewed");

export function DispositionInput({
  value,
  onChange,
  disabled = false,
}: {
  value: InvestigationDisposition;
  onChange: (next: InvestigationDisposition) => void;
  disabled?: boolean;
}) {
  const inputId = useId();
  const listId = useId();

  return (
    <div className="text-xs text-slate-300">
      <label htmlFor={inputId} className="mb-1 block font-medium">
        Qualitative disposition
      </label>
      <input
        id={inputId}
        type="text"
        list={listId}
        maxLength={160}
        disabled={disabled}
        value={value === "Unreviewed" ? "" : value}
        onChange={(e) => onChange(e.target.value)}
        placeholder="e.g. Expected activity, Needs further review..."
        className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 disabled:opacity-50"
      />
      <datalist id={listId}>
        {INVESTIGATION_DISPOSITIONS.map((d) => (
          <option key={d} value={d} />
        ))}
      </datalist>

      <div className="mt-1.5 flex flex-wrap items-center gap-1.5" role="group" aria-label="Quick disposition suggestions">
        {QUICK_DISPOSITIONS.map((preset) => {
          const active = value.trim().toLowerCase() === preset.toLowerCase();
          return (
            <button
              key={preset}
              type="button"
              disabled={disabled}
              onClick={() => onChange(preset)}
              className={`whitespace-nowrap rounded-md px-2 py-0.5 text-[11px] font-medium transition-colors ${
                active
                  ? "bg-sky-600/30 text-sky-200 ring-1 ring-sky-500/60"
                  : "bg-slate-800/80 text-slate-400 hover:bg-slate-800 hover:text-slate-200"
              }`}
            >
              {preset}
            </button>
          );
        })}
      </div>
    </div>
  );
}

export type SaveIndicatorState = RecordSaveState | "idle";

function saveTone(state: RecordSaveState): string {
  if (state === "saving") return "text-slate-400";
  if (state === "failed" || state === "conflict") return "text-red-400";
  return state === "saved" ? "text-emerald-400" : "text-amber-300";
}

export function SaveStatusIndicator({
  state,
  onRetry,
  onUseNewer,
  conflictAt,
}: {
  state: SaveIndicatorState;
  onRetry?: () => void;
  onUseNewer?: () => void;
  conflictAt?: string;
}) {
  const text =
    state === "conflict" && conflictAt
      ? `Not saved: a newer version of this note exists (saved ${new Date(conflictAt).toLocaleTimeString()}). ${HELD_UNTIL_RELOAD}`
      : state !== "idle" && outcomeText(state);
  return (
    <div role="status" aria-live="polite" className="min-h-4 text-xs">
      {state !== "idle" && (
        <span className={`inline-flex flex-wrap items-center gap-2 ${saveTone(state)}`}>
          {text}
          {canRetry(state) && onRetry && (
            <button
              type="button"
              onClick={onRetry}
              className="shrink-0 rounded-md bg-slate-800 px-2 py-0.5 font-medium text-slate-100 hover:bg-slate-700"
            >
              Retry save
            </button>
          )}
          {state === "conflict" && onUseNewer && (
            <button
              type="button"
              onClick={onUseNewer}
              className="shrink-0 rounded-md bg-slate-800 px-2 py-0.5 font-medium text-slate-100 hover:bg-slate-700"
            >
              Use newer version
            </button>
          )}
        </span>
      )}
    </div>
  );
}

export default function StatusDispositionControls({
  status,
  disposition,
  onStatusChange,
  onDispositionChange,
  disabled = false,
  saveState = "idle",
  onRetrySave,
  onUseNewer,
  conflictAt,
}: {
  status: InvestigationStatus;
  disposition: InvestigationDisposition;
  onStatusChange: (next: InvestigationStatus) => void;
  onDispositionChange: (next: InvestigationDisposition) => void;
  disabled?: boolean;
  saveState?: SaveIndicatorState;
  onRetrySave?: () => void;
  onUseNewer?: () => void;
  conflictAt?: string;
}) {
  return (
    <div className="mt-3">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <StatusDropdown value={status} onChange={onStatusChange} disabled={disabled} />
        <DispositionInput value={disposition} onChange={onDispositionChange} disabled={disabled} />
      </div>
      <div className="mt-2">
        <SaveStatusIndicator state={saveState} onRetry={onRetrySave} onUseNewer={onUseNewer} conflictAt={conflictAt} />
      </div>
    </div>
  );
}
