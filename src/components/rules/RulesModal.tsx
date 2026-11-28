"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { Trash, X } from "lucide-react";
import type { AttackCategory } from "@/lib/detection/types";
import { RULE_CATEGORIES, RULE_SEVERITIES, RULE_TARGETS, type CustomRule, type RuleSeverity, type RuleTarget } from "@/lib/rules/types";
import { validatePattern } from "@/lib/rules/validate";

const field = "mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm";

export default function RulesModal({ rules, onChange, onClose }: { rules: CustomRule[]; onChange: (r: CustomRule[]) => void; onClose: () => void }) {
  const [name, setName] = useState("");
  const [pattern, setPattern] = useState("");
  const [flags, setFlags] = useState<"i" | "">("i");
  const [target, setTarget] = useState<RuleTarget>("path");
  const [category, setCategory] = useState<AttackCategory>(RULE_CATEGORIES[0]);
  const [severity, setSeverity] = useState<RuleSeverity>("High");
  const [sample, setSample] = useState("");
  const first = useRef<HTMLInputElement>(null);

  useEffect(() => {
    first.current?.focus();
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const check = useMemo(() => (pattern ? validatePattern(pattern, flags) : null), [pattern, flags]);
  const matched = useMemo(() => {
    if (!sample || !check?.ok) return null;
    return new RegExp(pattern, flags).test(sample.slice(0, 8000));
  }, [sample, check, pattern, flags]);
  const canAdd = !!check?.ok && name.trim().length > 0;

  const add = () => {
    if (!canAdd) return;
    const rule: CustomRule = { id: crypto.randomUUID(), name: name.trim().slice(0, 80), pattern, flags, target, category, severity, enabled: true, createdAt: new Date().toISOString() };
    onChange([...rules, rule]);
    setName("");
    setPattern("");
    setSample("");
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" onClick={onClose}>
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="rules-title"
        className="scroll-thin max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-xl border border-slate-700 bg-slate-900 p-5"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between">
          <h2 id="rules-title" className="text-base font-semibold">
            Custom Rules
          </h2>
          <button onClick={onClose} aria-label="Close" className="rounded p-1 text-slate-400 hover:text-white">
            <X size={18} />
          </button>
        </div>
        <p className="mt-2 text-xs leading-relaxed text-slate-400">
          Custom rules run in your browser only: patterns are saved in this browser&apos;s local storage and are never sent to the server. A matching event is
          re-scored and added to the current scan and the live stream.
        </p>

        <ul className="mt-4 space-y-2" aria-label="Saved custom rules">
          {rules.length === 0 && <li className="rounded-lg border border-dashed border-slate-700 px-3 py-4 text-center text-sm text-slate-500">No custom rules yet.</li>}
          {rules.map((r) => (
            <li key={r.id} className="flex items-center gap-3 rounded-lg border border-slate-800 bg-slate-950/40 px-3 py-2">
              <input
                type="checkbox"
                checked={r.enabled}
                aria-label={`Enable ${r.name}`}
                onChange={() => onChange(rules.map((x) => (x.id === r.id ? { ...x, enabled: !x.enabled } : x)))}
                className="h-4 w-4 accent-sky-500"
              />
              <div className="min-w-0 flex-1">
                <div className="truncate text-sm font-medium text-slate-200">{r.name}</div>
                <div className="truncate font-mono text-xs text-slate-500">
                  /{r.pattern}/{r.flags} on {r.target} · {r.category} · {r.severity}
                </div>
              </div>
              <button onClick={() => onChange(rules.filter((x) => x.id !== r.id))} aria-label={`Delete ${r.name}`} className="rounded p-1 text-slate-400 hover:text-rose-300">
                <Trash size={14} />
              </button>
            </li>
          ))}
        </ul>

        <form
          className="mt-5 border-t border-slate-800 pt-4"
          onSubmit={(e) => {
            e.preventDefault();
            add();
          }}
        >
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">Add a rule</h3>
          <div className="mt-2 grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="text-xs font-medium text-slate-300">
              Name
              <input ref={first} value={name} onChange={(e) => setName(e.target.value)} maxLength={80} className={field} />
            </label>
            <label className="text-xs font-medium text-slate-300">
              Pattern (regex, max 200 chars)
              <input value={pattern} onChange={(e) => setPattern(e.target.value)} spellCheck={false} aria-invalid={check ? !check.ok : undefined} className={`${field} font-mono`} />
            </label>
            <label className="text-xs font-medium text-slate-300">
              Case
              <select value={flags} onChange={(e) => setFlags(e.target.value as "i" | "")} className={field}>
                <option value="i">Ignore case</option>
                <option value="">Case sensitive</option>
              </select>
            </label>
            <label className="text-xs font-medium text-slate-300">
              Match against
              <select value={target} onChange={(e) => setTarget(e.target.value as RuleTarget)} className={field}>
                {RULE_TARGETS.map((t) => (
                  <option key={t}>{t}</option>
                ))}
              </select>
            </label>
            <label className="text-xs font-medium text-slate-300">
              Category
              <select value={category} onChange={(e) => setCategory(e.target.value as AttackCategory)} className={field}>
                {RULE_CATEGORIES.map((c) => (
                  <option key={c}>{c}</option>
                ))}
              </select>
            </label>
            <label className="text-xs font-medium text-slate-300">
              Severity
              <select value={severity} onChange={(e) => setSeverity(e.target.value as RuleSeverity)} className={field}>
                {RULE_SEVERITIES.map((s) => (
                  <option key={s}>{s}</option>
                ))}
              </select>
            </label>
          </div>
          {check && !check.ok && (
            <p role="alert" className="mt-2 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
              {check.error}
            </p>
          )}
          <label className="mt-3 block text-xs font-medium text-slate-300">
            Test against sample text
            <textarea value={sample} onChange={(e) => setSample(e.target.value)} rows={2} spellCheck={false} className={`${field} font-mono`} />
          </label>
          {matched !== null && (
            <p role="status" className={`mt-1 text-xs ${matched ? "text-emerald-300" : "text-slate-400"}`}>
              {matched ? "Match: this rule would flag that text." : "No match."}
            </p>
          )}
          <div className="mt-4 flex justify-end gap-2">
            <button type="button" onClick={onClose} className="rounded-md border border-slate-700 px-3 py-1.5 text-sm text-slate-300 hover:bg-slate-800">
              Close
            </button>
            <button type="submit" disabled={!canAdd} className="rounded-md bg-sky-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-sky-500 disabled:opacity-40">
              Add rule
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
