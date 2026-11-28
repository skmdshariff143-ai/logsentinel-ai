"use client";

import { useEffect, useRef, useState } from "react";
import { X } from "lucide-react";
import { getApiKey, setApiKey } from "@/lib/client/apikey";

export default function ApiKeyModal({ onClose }: { onClose: () => void }) {
  const [value, setValue] = useState(() => getApiKey());
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => {
    input.current?.focus();
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const save = () => {
    setApiKey(value.trim());
    onClose();
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" onClick={onClose}>
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="key-title"
        className="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-5"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between">
          <h2 id="key-title" className="text-base font-semibold">
            LLM API Key (optional)
          </h2>
          <button onClick={onClose} aria-label="Close" className="rounded p-1 text-slate-400 hover:text-white">
            <X size={18} />
          </button>
        </div>
        <p className="mt-2 text-xs leading-relaxed text-slate-400">
          Paste a Gemini or Groq key to generate AI playbooks. It is kept in this tab&apos;s session storage only and is sent
          solely to this app&apos;s playbook endpoint. Without a key the offline MITRE playbook is used.
        </p>
        <label htmlFor="llm-key" className="mt-4 block text-xs font-medium text-slate-300">
          API key
        </label>
        <input
          id="llm-key"
          ref={input}
          type="password"
          autoComplete="off"
          spellCheck={false}
          value={value}
          onChange={(e) => setValue(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && save()}
          className="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-sm"
        />
        <div className="mt-4 flex justify-end gap-2">
          <button
            onClick={() => {
              setApiKey("");
              onClose();
            }}
            className="rounded-md border border-slate-700 px-3 py-1.5 text-sm text-slate-300 hover:bg-slate-800"
          >
            Clear key
          </button>
          <button onClick={save} className="rounded-md bg-sky-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-sky-500">
            Save
          </button>
        </div>
      </div>
    </div>
  );
}
