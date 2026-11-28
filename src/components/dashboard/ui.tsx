import type { ReactNode } from "react";
import type { Severity } from "@/lib/detection/types";
import { sevOf } from "@/lib/client/theme";

export function Card({ title, children, className = "" }: { title?: string; children: ReactNode; className?: string }) {
  return (
    <section className={`min-w-0 rounded-xl border border-slate-800 bg-slate-900/70 p-4 ${className}`}>
      {title && <h3 className="mb-3 text-sm font-semibold tracking-wide text-slate-300">{title}</h3>}
      {children}
    </section>
  );
}

export function SevBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`inline-block rounded border px-2 py-0.5 text-xs font-semibold ${sevOf(severity).badge}`}>{severity}</span>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="rounded-xl border border-dashed border-slate-700 bg-slate-900/40 p-8 text-center text-sm text-slate-400">
      {children}
    </div>
  );
}
