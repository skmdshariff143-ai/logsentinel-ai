"use client";

import { useRef, useState } from "react";
import { LoaderCircle, Upload } from "lucide-react";

const MAX_BYTES = 2 * 1024 * 1024;

export const PRESETS = [
  { label: "Clean Apache", file: "clean-apache.log" },
  { label: "Web Attack Simulation", file: "web-attack-apache.log" },
  { label: "SSH Brute-Force", file: "ssh-bruteforce.log" },
  { label: "Cloud API (JSON)", file: "cloud-api-json.log" },
];

export default function InputBar({
  loading,
  error,
  onText,
  onError,
}: {
  loading: boolean;
  error: string | null;
  onText: (text: string, source: string) => void;
  onError: (msg: string) => void;
}) {
  const fileInput = useRef<HTMLInputElement>(null);
  const [drag, setDrag] = useState(false);

  const handleFile = async (f: File | undefined) => {
    if (!f) return;
    if (!/\.(log|txt|json|jsonl)$/i.test(f.name)) return onError("Unsupported file type. Please choose a .log, .txt, .json or .jsonl file.");
    if (f.size > MAX_BYTES) return onError(`File is ${(f.size / 1048576).toFixed(1)} MB. The limit is 2 MB; please upload a smaller excerpt.`);
    onText(await f.text(), f.name);
  };

  const preset = async (p: (typeof PRESETS)[number]) => {
    try {
      const res = await fetch(`/samples/${p.file}`);
      if (!res.ok) throw new Error();
      onText(await res.text(), p.label);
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
        className={`flex flex-col items-stretch gap-3 rounded-xl border-2 border-dashed p-4 transition-colors lg:flex-row lg:items-center ${
          drag ? "border-sky-400 bg-sky-500/10" : "border-slate-700 bg-slate-900/50"
        }`}
      >
        <button
          onClick={() => fileInput.current?.click()}
          disabled={loading}
          className="flex flex-1 items-center gap-3 rounded-lg px-2 py-2 text-left hover:bg-slate-800/60 disabled:opacity-50"
        >
          <Upload className="shrink-0 text-sky-400" size={22} />
          <span className="min-w-0">
            <span className="block text-sm font-medium">Drop a .log / .txt / .json / .jsonl file here, or click to upload</span>
            <span className="block text-xs text-slate-400">Apache/Nginx access logs, SSH auth logs and JSON lines, up to 2 MB</span>
          </span>
        </button>
        <input
          ref={fileInput}
          type="file"
          accept=".log,.txt,.json,.jsonl,text/plain,application/json"
          aria-label="Upload log file"
          className="sr-only"
          onChange={(e) => {
            void handleFile(e.target.files?.[0]);
            e.target.value = "";
          }}
        />
        <div className="flex flex-wrap gap-2" role="group" aria-label="Demo presets">
          {PRESETS.map((p) => (
            <button
              key={p.file}
              disabled={loading}
              onClick={() => void preset(p)}
              className="rounded-md border border-slate-600 bg-slate-800 px-3 py-2 text-sm hover:border-sky-500 hover:bg-slate-700 disabled:opacity-50"
            >
              {p.label}
            </button>
          ))}
        </div>
      </div>
      {loading && (
        <p role="status" className="flex items-center gap-2 text-sm text-sky-300">
          <LoaderCircle className="animate-spin" size={16} /> Analyzing logs...
        </p>
      )}
      {error && (
        <p role="alert" className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-200">
          {error}
        </p>
      )}
    </div>
  );
}
