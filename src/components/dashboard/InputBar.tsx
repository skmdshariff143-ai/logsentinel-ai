"use client";

import { useRef, useState } from "react";
import { FolderSearch, LoaderCircle, Upload, Wifi } from "lucide-react";

const MAX_BYTES = 2 * 1024 * 1024;

export const SAMPLE_INVESTIGATION = {
  label: "Sample Investigation (Synthetic SSH)",
  file: "sample-investigation.log",
  isSynthetic: true,
};

export const PRESETS = [
  { label: "SSH Brute-Force", file: "ssh-bruteforce.log", isSynthetic: true },
  { label: "Web Attack Simulation", file: "web-attack-apache.log", isSynthetic: true },
  { label: "Clean Apache", file: "clean-apache.log", isSynthetic: true },
];

export default function InputBar({
  loading,
  error,
  activeSource,
  isSynthetic,
  onText,
  onError,
  onLoadSample,
  onCompareSharedWifi,
}: {
  loading: boolean;
  error: string | null;
  activeSource: string | null;
  isSynthetic: boolean;
  onText: (text: string, source: string, isSynthetic?: boolean) => void;
  onError: (msg: string) => void;
  onLoadSample: () => void;
  onCompareSharedWifi: () => void;
}) {
  const fileInput = useRef<HTMLInputElement>(null);
  const [drag, setDrag] = useState(false);

  const handleFile = async (f: File | undefined) => {
    if (!f) return;
    if (!/\.(log|txt)$/i.test(f.name)) return onError("Unsupported file type. Please choose a .log or .txt file.");
    if (f.size > MAX_BYTES) return onError(`File is ${(f.size / 1048576).toFixed(1)} MB. The limit is 2 MB; please upload a smaller excerpt.`);
    let text: string;
    try {
      text = await f.text();
    } catch {
      return onError(`Could not read ${f.name}. Check that the file still exists and try again.`);
    }
    onText(text, f.name, false);
  };

  const preset = async (p: (typeof PRESETS)[number]) => {
    try {
      const res = await fetch(`/samples/${p.file}`);
      if (!res.ok) throw new Error();
      onText(await res.text(), p.label, p.isSynthetic);
    } catch {
      onError("Could not load the demo log. Please try again.");
    }
  };

  return (
    <div className="space-y-3">
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDrag(true);
        }}
        onDragLeave={() => setDrag(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDrag(false);
          void handleFile(e.dataTransfer.files[0]);
        }}
        className={`flex flex-col gap-3 rounded-xl border p-4 transition-colors lg:flex-row lg:items-center ${
          drag ? "border-sky-400 bg-sky-500/10" : "border-slate-800 bg-slate-900/60"
        }`}
      >
        <div className="flex flex-1 flex-col gap-2 sm:flex-row sm:items-center">
          <button
            type="button"
            disabled={loading}
            onClick={onLoadSample}
            className="inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-lg bg-sky-600 px-4 py-2.5 text-sm font-semibold text-white transition-colors hover:bg-sky-500 disabled:opacity-50"
          >
            <FolderSearch size={16} aria-hidden="true" />
            Load sample investigation
          </button>

          <button
            type="button"
            disabled={loading}
            onClick={onCompareSharedWifi}
            className="inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-lg border border-sky-500/60 bg-sky-500/10 px-3.5 py-2.5 text-sm font-semibold text-sky-200 transition-colors hover:bg-sky-500/20 disabled:opacity-50"
          >
            <Wifi size={15} aria-hidden="true" />
            Compare shared Wi-Fi logins
          </button>

          <button
            type="button"
            onClick={() => fileInput.current?.click()}
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-lg border border-slate-700 bg-slate-950/70 px-3.5 py-2.5 text-sm font-medium text-slate-200 transition-colors hover:border-slate-500 hover:bg-slate-800 disabled:opacity-50"
          >
            <Upload size={15} className="text-sky-400" aria-hidden="true" />
            Upload .log / .txt
          </button>
          <input
            ref={fileInput}
            type="file"
            accept=".log,.txt,text/plain"
            aria-label="Upload log file"
            className="sr-only"
            onChange={(e) => {
              void handleFile(e.target.files?.[0]);
              e.target.value = "";
            }}
          />
        </div>

        <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Additional synthetic log presets">
          <span className="text-xs text-slate-500">Other presets:</span>
          {PRESETS.map((p) => (
            <button
              key={p.file}
              type="button"
              disabled={loading}
              onClick={() => void preset(p)}
              className="whitespace-nowrap rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-sky-500/60 hover:text-white disabled:opacity-50"
            >
              {p.label}
            </button>
          ))}
        </div>
      </div>

      {activeSource && !loading && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-400">
          <span>
            Active dataset: <strong className="font-medium text-slate-200">{activeSource}</strong>
          </span>
          <span aria-hidden="true">·</span>
          <span>{isSynthetic ? "Synthetic demonstration dataset (not live production traffic)" : "Uploaded log file"}</span>
          <span aria-hidden="true">·</span>
          <span>Re-importing the same file preserves saved analyst notes and dispositions</span>
        </div>
      )}

      {loading && (
        <p role="status" className="flex items-center gap-2 text-sm text-sky-300">
          <LoaderCircle className="animate-spin" size={16} aria-hidden="true" /> Analyzing logs and building ranked incident queue...
        </p>
      )}
      {error && (
        <p role="alert" data-testid="input-error" className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-sm text-rose-200">
          {error}
        </p>
      )}
    </div>
  );
}
