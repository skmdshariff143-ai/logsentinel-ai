import type { ReactNode } from "react";

export const TH = "border-b border-slate-800 px-2 py-2 text-left align-top text-xs font-semibold text-slate-300";
export const TD = "border-b border-slate-800 px-2 py-2 align-top text-xs text-slate-200";

/** A captioned table that scrolls inside its own keyboard-focusable box, so the page never scrolls sideways. */
export default function ScrollTable({ caption, children }: { caption: string; children: ReactNode }) {
  return (
    <div tabIndex={0} role="region" aria-label={caption} className="max-w-full overflow-x-auto">
      <table className="w-full min-w-[28rem] border-collapse">
        <caption className="pb-1 text-left text-xs text-slate-400">{caption}</caption>
        {children}
      </table>
    </div>
  );
}
