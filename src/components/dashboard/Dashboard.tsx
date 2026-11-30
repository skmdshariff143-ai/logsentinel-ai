"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { AnalysisResult, DetectionEvent } from "@/lib/detection/types";
import { analyzeText, fetchHealth, type Provider } from "@/lib/client/api";
import { clearHistory, loadHistory, saveScan, type StoredScan } from "@/lib/storage/history";
import { applyToResult } from "@/lib/rules/apply";
import { loadRules, saveRules } from "@/lib/rules/storage";
import type { CustomRule } from "@/lib/rules/types";
import Header from "./Header";
import OnboardingBanner from "./OnboardingBanner";
import InputBar from "./InputBar";
import KpiRow from "./KpiRow";
import { Empty } from "./ui";
import OverviewCharts from "@/components/charts/OverviewCharts";
import TriageTab from "@/components/triage/TriageTab";
import DetailDrawer, { type PlaybookCache } from "@/components/triage/DetailDrawer";
import EvalTab from "@/components/eval/EvalTab";
import HistoryTab from "@/components/history/HistoryTab";
import LiveStreamTab from "@/components/live/LiveStreamTab";
import InspectorTab from "@/components/inspector/InspectorTab";
import InvestigateTab from "@/components/investigate/InvestigateTab";

const TABS = [
  { id: "auth", label: "Auth Investigations" },
  { id: "overview", label: "Threat Overview" },
  { id: "triage", label: "Incident Triage & AI Playbooks" },
  { id: "eval", label: "Model Evaluation" },
  { id: "history", label: "Scan History & Reports" },
  { id: "live", label: "Live Stream" },
  { id: "inspector", label: "Threat Inspector" },
] as const;
type TabId = (typeof TABS)[number]["id"];

export default function Dashboard() {
  const [health, setHealth] = useState<"checking" | "online" | "offline">("checking");
  const [provider, setProvider] = useState<Provider>("auto");
  const [tab, setTab] = useState<TabId>("auth");
  const [base, setBase] = useState<AnalysisResult | null>(null);
  const [rules, setRules] = useState<CustomRule[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<StoredScan[]>([]);
  const [selected, setSelected] = useState<DetectionEvent | null>(null);
  const [cache] = useState<PlaybookCache>(() => new Map());
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const rulesRef = useRef(rules);
  const result = useMemo(() => (base ? applyToResult(base, rules) : null), [base, rules]);

  useEffect(() => {
    fetchHealth().then((h) => setHealth(h?.status === "ok" ? "online" : "offline"));
    loadHistory().then(setHistory);
    Promise.resolve(loadRules()).then((saved) => {
      rulesRef.current = saved;
      setRules(saved);
    });
  }, []);

  const changeRules = useCallback((next: CustomRule[]) => {
    rulesRef.current = next;
    setRules(next);
    saveRules(next);
  }, []);

  const run = useCallback(
    async (text: string, source: string) => {
      setError(null);
      if (!text.trim()) return setError("The selected file is empty.");
      setLoading(true);
      try {
        const r = await analyzeText(text);
        cache.clear();
        setSelected(null);
        setBase(r);
        const scan = await saveScan(source, applyToResult(r, rulesRef.current));
        setHistory((h) => [scan, ...h].slice(0, 20));
      } catch (e) {
        setError(e instanceof Error ? e.message : "Analysis failed. Please try again.");
      } finally {
        setLoading(false);
      }
    },
    [cache],
  );

  const onTabKey = (e: React.KeyboardEvent, i: number) => {
    const d = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    if (!d) return;
    e.preventDefault();
    const n = (i + d + TABS.length) % TABS.length;
    setTab(TABS[n].id);
    tabRefs.current[n]?.focus();
  };

  const closeDrawer = useCallback(() => setSelected(null), []);
  const needScan = (
    <Empty>
      <p className="text-base font-medium text-slate-200">No scan yet</p>
      <p className="mt-1">Run a demo preset above (Clean Apache, Web Attack Simulation, SSH Brute-Force or Cloud API JSON) or upload a log file to begin.</p>
    </Empty>
  );

  return (
    <>
      <Header health={health} provider={provider} onProvider={setProvider} rules={rules} onRules={changeRules} />
      <main className="mx-auto w-full max-w-7xl flex-1 space-y-5 px-4 py-5">
        {tab !== "auth" && (
          <>
            <OnboardingBanner />
            <InputBar loading={loading} error={error} onText={run} onError={setError} />
            <KpiRow summary={result?.summary ?? null} />
          </>
        )}

        <div role="tablist" aria-label="Dashboard sections" className="scroll-thin flex gap-1 overflow-x-auto border-b border-slate-800">
          {TABS.map((t, i) => (
            <button
              key={t.id}
              ref={(el) => {
                tabRefs.current[i] = el;
              }}
              role="tab"
              id={`tab-${t.id}`}
              aria-selected={tab === t.id}
              aria-controls={`panel-${t.id}`}
              tabIndex={tab === t.id ? 0 : -1}
              onClick={() => setTab(t.id)}
              onKeyDown={(e) => onTabKey(e, i)}
              className={`whitespace-nowrap border-b-2 px-4 py-2.5 text-sm font-medium ${
                tab === t.id ? "border-sky-400 text-sky-300" : "border-transparent text-slate-400 hover:text-slate-200"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>

        <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`}>
          {tab === "auth" && <InvestigateTab />}
          {tab === "overview" && (result ? <OverviewCharts summary={result.summary} /> : needScan)}
          {tab === "triage" && (result ? <TriageTab events={result.events} onOpen={setSelected} /> : needScan)}
          {tab === "eval" && <EvalTab />}
          {tab === "live" && <LiveStreamTab onOpen={setSelected} rules={rules} />}
          {tab === "inspector" && <InspectorTab />}
          {tab === "history" && (
            <HistoryTab
              scans={history}
              onClear={async () => {
                await clearHistory();
                setHistory([]);
              }}
            />
          )}
        </div>
      </main>
      <footer className="border-t border-slate-800 py-4 text-center text-xs text-slate-500">
        <span>LogSentinel AI · Open source · </span>
        <a href="https://github.com/skmdshariff143-ai/logsentinel-ai" target="_blank" rel="noopener noreferrer" className="text-sky-400 hover:underline">
          github.com/skmdshariff143-ai/logsentinel-ai
        </a>
      </footer>
      {selected && <DetailDrawer key={selected.id} event={selected} provider={provider} cache={cache} onClose={closeDrawer} />}
    </>
  );
}
