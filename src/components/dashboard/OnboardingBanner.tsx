"use client";

import { useSyncExternalStore } from "react";
import { X } from "lucide-react";

const KEY = "logsentinel.onboardingDismissed";
const listeners = new Set<() => void>();

function dismissed(): boolean {
  try {
    return localStorage.getItem(KEY) === "1";
  } catch {
    return false;
  }
}

function dismiss() {
  try {
    localStorage.setItem(KEY, "1");
  } catch {
    /* storage blocked: banner returns next visit */
  }
  listeners.forEach((l) => l());
}

export default function OnboardingBanner() {
  const hidden = useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      return () => void listeners.delete(cb);
    },
    dismissed,
    () => true,
  );
  if (hidden) return null;
  return (
    <div role="note" className="flex items-start gap-3 rounded-xl border border-sky-500/30 bg-sky-500/10 px-4 py-3">
      <div className="min-w-0 flex-1">
        <p className="text-sm font-semibold text-sky-100">Drop any Apache, Nginx, SSH, or JSON log—or test a live preset in 1 click.</p>
        <p className="mt-0.5 text-xs text-slate-400">Pick a preset to see detections, triage and exports in seconds. Custom rules you add run in your browser only.</p>
      </div>
      <button onClick={dismiss} aria-label="Dismiss" className="shrink-0 rounded p-1 text-slate-400 hover:text-white">
        <X size={16} />
      </button>
    </div>
  );
}
