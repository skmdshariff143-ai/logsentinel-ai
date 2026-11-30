import type { ImportReport } from "@/lib/detection/types";

export function importStatus(report: ImportReport, flagged: number): string {
  if (!report.parsed.apache && !report.parsed.ssh) return "No supported records found";
  if (report.truncatedLines) {
    const partial = `${report.skipped ? "Some lines could not be parsed. " : ""}Some long lines were only partly analysed`;
    return flagged ? partial : `${partial}. No activity flagged in the analysed text`;
  }
  if (report.skipped) {
    return flagged ? "Some lines could not be parsed" : "Some lines could not be parsed. No activity flagged in the parsed records";
  }
  return flagged ? "Records analysed" : "All records analysed — no activity flagged";
}

export default function ImportSummary({
  source,
  report,
  flagged,
  rejected = false,
}: {
  source: string;
  report: ImportReport;
  flagged: number;
  rejected?: boolean;
}) {
  const n = (v: number) => v.toLocaleString("en-US");
  const id = rejected ? "import-failed" : "import-summary";
  const notes = [
    report.unreadableTimestamp > 0 && `Parsed records with an unreadable timestamp: ${n(report.unreadableTimestamp)}`,
    report.truncatedLines > 0 && `Lines cut to 8,000 characters: ${n(report.truncatedLines)}`,
    report.repeatedLines > 0 && `Parsed lines repeating an earlier line (each kept as a distinct event): ${n(report.repeatedLines)}`,
  ].filter((note): note is string => Boolean(note));
  const hidden = report.skipped - report.skippedPreview.length;

  return (
    <section
      data-testid={id}
      aria-label={rejected ? "Rejected upload summary" : "Import summary"}
      className={`min-w-0 space-y-1 break-words rounded-lg border px-3.5 py-2.5 text-xs text-slate-300 ${
        rejected ? "border-rose-500/40 bg-rose-500/10" : "border-slate-800 bg-slate-900/60"
      }`}
    >
      <p>
        {rejected ? "Not loaded: " : "Import: "}
        <strong data-testid={`${id}-source`} className="break-all font-medium text-slate-100">{source}</strong>
        {" · "}
        <span data-testid={`${id}-status`} className="font-medium text-sky-200">{importStatus(report, flagged)}</span>
      </p>
      <p data-testid={`${id}-counts`}>
        {`${n(report.inputLines)} input lines = ${n(report.parsed.apache)} Apache + ${n(report.parsed.ssh)} SSH + ${n(report.skipped)} skipped + ${n(report.blankLines)} blank`}
      </p>
      {notes.length > 0 && (
        <ul data-testid={`${id}-notes`} className="text-slate-400">
          {notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      )}
      {report.skipped > 0 && report.skippedPreview.length === 0 && (
        <p className="text-slate-400">Skipped-line previews are not kept after a refresh. Import the file again to see them.</p>
      )}
      {report.skippedPreview.length > 0 && (
        <details data-testid={`${id}-skipped`}>
          <summary data-testid={`${id}-skipped-toggle`} className="cursor-pointer text-sky-300">
            Show skipped lines
          </summary>
          {/* focusable so the scrolling list can be read by keyboard */}
          <ul className="mt-2 max-h-64 space-y-2 overflow-y-auto" tabIndex={0} aria-label="Skipped lines">
            {report.skippedPreview.map((line) => (
              <li key={line.lineNo} data-testid={`${id}-skipped-row`}>
                <span>{`Line ${line.lineNo}: ${line.reason}`}</span>
                <code className="block whitespace-pre-wrap break-all rounded bg-slate-950 px-2 py-1 text-slate-200">{line.text}</code>
              </li>
            ))}
          </ul>
          {hidden > 0 && (
            <p data-testid={`${id}-skipped-more`} className="mt-1 text-slate-400">{`${n(hidden)} more skipped lines are not shown.`}</p>
          )}
        </details>
      )}
    </section>
  );
}
