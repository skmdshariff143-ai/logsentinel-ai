"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { checkUpload } from "@/lib/detection/lines";
import type { AnalysisResult, DetectionEvent, ImportReport } from "@/lib/detection/types";
import { analyzeText, fetchHealth, type HealthResponse } from "@/lib/client/api";
import { buildInvestigations, isSyntheticSourceName } from "@/lib/investigation/builder";
import { DEFAULT_QUEUE_VIEW, DEFAULT_RAW_VIEW, defaultComparePair } from "@/lib/investigation/filters";
import type { AnalystRecord, InvestigationCase } from "@/lib/investigation/types";
import { clearHistory, loadHistory, saveScan, type StoredScan } from "@/lib/storage/history";
import { useInvestigationStorage } from "@/hooks/useInvestigationStorage";
import { loadActiveSession, loadActiveSessionNotice, saveActiveSession } from "@/lib/storage/investigations";
import Header from "./Header";
import InputBar, { SAMPLE_INVESTIGATION } from "./InputBar";
import KpiRow from "./KpiRow";
import ImportSummary from "./ImportSummary";
import { Empty } from "./ui";
import InvestigationQueue from "@/components/investigation/InvestigationQueue";
import InvestigationDetail from "@/components/investigation/InvestigationDetail";
import CompareView from "@/components/investigation/CompareView";
import SharedWifiCompare from "@/components/investigation/SharedWifiCompare";
import { citationAnnouncement, comparisonAnnouncement, describeSharedWifiSide, SHARED_WIFI_DEMO_SIDES, type DemoSideId, type SharedWifiSideView } from "@/lib/investigation/sharedWifiDemo";
import OverviewCharts from "@/components/charts/OverviewCharts";
import TriageTab from "@/components/triage/TriageTab";
import DetailDrawer, { type PlaybookCache } from "@/components/triage/DetailDrawer";
import EvalTab from "@/components/eval/EvalTab";
import HistoryTab from "@/components/history/HistoryTab";

const TABS = [
  { id: "investigations", label: "Investigations" },
  { id: "compare", label: "Compare Cases" },
  { id: "wifi", label: "Shared Wi-Fi demo" },
  { id: "overview", label: "Threat Overview" },
  { id: "triage", label: "Raw Events" },
  { id: "eval", label: "Model Evaluation" },
  { id: "history", label: "Scan History" },
] as const;
type TabId = (typeof TABS)[number]["id"];

export default function Dashboard() {
  const [health, setHealth] = useState<"checking" | "online" | "offline">("checking");
  const [geminiConfigured, setGeminiConfigured] = useState(false);
  const [aiHealth, setAiHealth] = useState<HealthResponse["ai"] | null>(null);
  const [tab, setTab] = useState<TabId>("investigations");
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [activeSource, setActiveSource] = useState<string | null>(null);
  const [isSynthetic, setIsSynthetic] = useState<boolean>(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // An upload with no supported records is explained on screen, never loaded or saved
  const [rejected, setRejected] = useState<{ source: string; report: ImportReport } | null>(null);
  const [history, setHistory] = useState<StoredScan[]>([]);
  const { records, saveRecord, saveStates, conflictTimes, retrySave, reloadRecords } = useInvestigationStorage();
  const [selectedCaseKey, setSelectedCaseKey] = useState<string | null>(null);
  const [compareIds, setCompareIds] = useState<string[]>([]);
  const [comparePair, setComparePair] = useState<[string, string]>(["", ""]);
  const [selectedEvent, setSelectedEvent] = useState<DetectionEvent | null>(null);
  // Filter and page state lives here so switching tabs or closing a case keeps the analyst's place
  const [rawView, setRawView] = useState(DEFAULT_RAW_VIEW);
  const [queueView, setQueueView] = useState(DEFAULT_QUEUE_VIEW);
  const [cache] = useState<PlaybookCache>(() => new Map());
  // The Wi-Fi demo is analysed on its own: it never replaces the loaded dataset, history or active session.
  const [wifiSides, setWifiSides] = useState<SharedWifiSideView[] | null>(null);
  const [wifiOpen, setWifiOpen] = useState<{ side: DemoSideId; eventId: string } | null>(null);
  const [wifiFocusPending, setWifiFocusPending] = useState(false);
  const [liveMessage, setLiveMessage] = useState("");
  const [restoreNotice, setRestoreNotice] = useState<string | null>(null);
  const returnFocus = useRef<HTMLElement | null>(null);
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

  useEffect(() => {
    fetchHealth().then((h) => {
      setHealth(h?.status === "ok" ? "online" : "offline");
      setGeminiConfigured(Boolean(h?.providers?.gemini));
      setAiHealth(h?.ai ?? null);
    });
    loadHistory().then((scans) => {
      setHistory(scans);
      // Restore last active session on browser refresh so analyst work stays visible immediately
      const restored = loadActiveSession();
      setRestoreNotice(loadActiveSessionNotice());
      if (restored) {
        setResult(restored.result);
        setActiveSource(restored.source);
        setIsSynthetic(restored.isSynthetic);
      }
    });
  }, []);

  // Build ranked incident queue and benign comparison windows from real engine output
  const priorScans = useMemo(() => {
    // Exclude the very latest scan if it matches the currently active dataset source so baseline reflects *prior* scans
    if (!activeSource) return history;
    const idx = history.findIndex((s) => s.source === activeSource);
    return idx >= 0 ? history.slice(idx + 1) : history;
  }, [history, activeSource]);

  const savedNoteKeys = useMemo(
    () => new Set(Object.values(records).filter((r) => r.note.trim() !== "").map((r) => r.caseKey)),
    [records],
  );
  const { incidents, benignWindows, allCases } = useMemo(() => {
    if (!result || !activeSource) {
      return { incidents: [] as InvestigationCase[], benignWindows: [] as InvestigationCase[], allCases: [] as InvestigationCase[] };
    }
    return buildInvestigations(result, { datasetSource: activeSource, isSynthetic }, priorScans);
  }, [result, activeSource, isSynthetic, priorScans]);

  const selectedCase = useMemo(
    () => (selectedCaseKey ? allCases.find((c) => c.caseKey === selectedCaseKey) ?? null : null),
    [allCases, selectedCaseKey],
  );

  const run = useCallback(
    async (text: string, source: string, syntheticFlag?: boolean) => {
      setError(null);
      setRejected(null);
      const problem = checkUpload(text);
      if (problem) {
        setError(problem);
        return;
      }
      setLoading(true);
      try {
        const r = await analyzeText(text);
        if (!r.events.length) {
          setError(`No supported records found in ${source}.`);
          if (r.importReport) setRejected({ source, report: r.importReport });
          return;
        }
        const synthetic = syntheticFlag ?? isSyntheticSourceName(source);
        cache.clear();
        setSelectedEvent(null);
        setSelectedCaseKey(null);
        setRawView(DEFAULT_RAW_VIEW);
        setQueueView(DEFAULT_QUEUE_VIEW);
        setRestoreNotice(null);
        setResult(r);
        setActiveSource(source);
        setIsSynthetic(synthetic);
        saveActiveSession({
          source,
          isSynthetic: synthetic,
          loadedAt: new Date().toISOString(),
          result: r,
        });

        // Pre-populate default compare pair (top incident vs top benign window, or two different cases)
        const [defaultLeft, defaultRight] = defaultComparePair(
          buildInvestigations(r, { datasetSource: source, isSynthetic: synthetic }, history),
        );
        setCompareIds(defaultLeft ? [defaultLeft, defaultRight] : []);
        setComparePair([defaultLeft, defaultRight]);

        // Refresh persisted analyst records so re-importing the same file always shows saved work
        await reloadRecords();

        const scan = await saveScan(source, r);
        setHistory((h) => [scan, ...h].slice(0, 20));
        setTab("investigations");
      } catch (e) {
        setError(e instanceof Error ? e.message : "Analysis failed. Please try again.");
      } finally {
        setLoading(false);
      }
    },
    [cache, history, reloadRecords],
  );

  const loadSampleInvestigation = useCallback(async () => {
    setError(null);
    try {
      const res = await fetch(`/samples/${SAMPLE_INVESTIGATION.file}`);
      if (!res.ok) throw new Error("Sample investigation file could not be fetched.");
      const text = await res.text();
      await run(text, SAMPLE_INVESTIGATION.label, true);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not load the sample investigation.");
    }
  }, [run]);

  const loadSharedWifiDemo = useCallback(async () => {
    setError(null);
    setLoading(true);
    try {
      const views = await Promise.all(
        SHARED_WIFI_DEMO_SIDES.map(async (side) => {
          const res = await fetch(`/samples/shared-wifi/${side.file}`);
          if (!res.ok) throw new Error("A Shared Wi-Fi demo log could not be fetched.");
          const analysis = await analyzeText(await res.text());
          const built = buildInvestigations(analysis, { datasetSource: side.label, isSynthetic: true });
          const view = describeSharedWifiSide(side.id, built);
          if (!view) throw new Error(`${side.label} has no login to compare.`);
          return view;
        }),
      );
      setWifiSides(views);
      setWifiFocusPending(true);
      setLiveMessage(comparisonAnnouncement(views));
      setTab("wifi");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not load the Shared Wi-Fi demo.");
    } finally {
      setLoading(false);
    }
  }, []);

  const handleSaveRecord = useCallback(
    async (next: AnalystRecord) => {
      await saveRecord(next);
    },
    [saveRecord],
  );

  const handleToggleCompare = useCallback((caseKey: string) => {
    setCompareIds((prev) => {
      if (prev.includes(caseKey)) return prev.filter((k) => k !== caseKey);
      if (prev.length >= 2) return [prev[1], caseKey];
      return [...prev, caseKey];
    });
  }, []);

  const handleComparePair = useCallback((leftKey: string, rightKey: string) => {
    setCompareIds([leftKey, rightKey]);
    setComparePair([leftKey, rightKey]);
    setSelectedCaseKey(null);
    setTab("compare");
  }, []);

  const handleCompareFromDetail = useCallback(
    (caseKey: string) => {
      const other =
        benignWindows.find((c) => c.caseKey !== caseKey)?.caseKey ??
        allCases.find((c) => c.caseKey !== caseKey)?.caseKey ??
        "";
      if (other) {
        handleComparePair(caseKey, other);
      } else {
        setSelectedCaseKey(null);
        setTab("compare");
      }
    },
    [allCases, benignWindows, handleComparePair],
  );

  const onTabKey = (e: React.KeyboardEvent, i: number) => {
    const n = {
      ArrowRight: (i + 1) % TABS.length,
      ArrowLeft: (i - 1 + TABS.length) % TABS.length,
      Home: 0,
      End: TABS.length - 1,
    }[e.key];
    if (n === undefined) return;
    e.preventDefault();
    setTab(TABS[n].id);
    tabRefs.current[n]?.focus();
  };

  const wifiOpenView = wifiOpen ? wifiSides?.find((v) => v.side === wifiOpen.side) ?? null : null;
  const restoreFocus = useCallback(() => {
    const trigger = returnFocus.current;
    returnFocus.current = null;
    if (trigger?.isConnected) trigger.focus();
  }, []);
  const closeWifiDetail = useCallback(() => {
    setWifiOpen(null);
    restoreFocus();
  }, [restoreFocus]);
  const closeCaseDetail = useCallback(() => {
    setSelectedCaseKey(null);
    restoreFocus();
  }, [restoreFocus]);
  const openCase = useCallback((c: InvestigationCase) => {
    returnFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setSelectedCaseKey(c.caseKey);
  }, []);
  const openWifiEvent = useCallback(
    (side: DemoSideId, eventId: string, trigger: HTMLElement) => {
      const view = wifiSides?.find((v) => v.side === side);
      returnFocus.current = trigger;
      if (view) setLiveMessage(citationAnnouncement(eventId, view));
      setWifiOpen({ side, eventId });
    },
    [wifiSides],
  );
  const onWifiHeadingFocused = useCallback(() => setWifiFocusPending(false), []);
  const openEvent = useCallback((e: DetectionEvent) => {
    returnFocus.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setSelectedEvent(e);
  }, []);
  const closeEventDrawer = useCallback(() => {
    setSelectedEvent(null);
    restoreFocus();
  }, [restoreFocus]);
  const needScan = (
    <Empty>
      <p className="text-base font-medium text-slate-200">No dataset analyzed yet</p>
      <p className="mt-1">Click &ldquo;Load sample investigation&rdquo; above or upload a log file to populate this view.</p>
    </Empty>
  );

  return (
    <>
      <Header
        health={health}
        geminiConfigured={geminiConfigured}
        aiHealth={aiHealth}
        onLoadSample={() => void loadSampleInvestigation()}
        loading={loading}
      />

      <main className="mx-auto w-full max-w-7xl flex-1 space-y-5 px-4 py-5">
        <InputBar
          loading={loading}
          error={error && result ? `${error} Your previous results are still shown.` : error}
          activeSource={activeSource}
          isSynthetic={isSynthetic}
          onText={(t, s, syn) => void run(t, s, syn)}
          onError={(msg) => {
            setRejected(null);
            setError(msg);
          }}
          onLoadSample={() => void loadSampleInvestigation()}
          onCompareSharedWifi={() => void loadSharedWifiDemo()}
        />

        {restoreNotice && (
          <p role="status" data-testid="restore-notice" className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-sm text-amber-200">
            {restoreNotice}
          </p>
        )}

        {rejected && <ImportSummary key={`rejected:${rejected.source}`} source={rejected.source} report={rejected.report} flagged={0} rejected />}
        {result?.importReport && activeSource && (
          <ImportSummary key={activeSource} source={activeSource} report={result.importReport} flagged={result.summary.threats} />
        )}

        <KpiRow
          summary={result?.summary ?? null}
          inputLines={result?.importReport?.inputLines}
          investigations={result ? { incidents: incidents.length, benign: benignWindows.length } : null}
        />

        <div
          role="tablist"
          aria-label="Investigation workbench sections"
          className="scroll-thin flex gap-1 overflow-x-auto border-b border-slate-800"
        >
          {TABS.map((t, i) => (
            <button
              key={t.id}
              ref={(el) => {
                tabRefs.current[i] = el;
              }}
              role="tab"
              id={`tab-${t.id}`}
              aria-selected={tab === t.id}
              aria-controls={tab === t.id ? `panel-${t.id}` : undefined}
              tabIndex={tab === t.id ? 0 : -1}
              onClick={() => setTab(t.id)}
              onKeyDown={(e) => onTabKey(e, i)}
              className={`whitespace-nowrap border-b-2 px-4 py-2.5 text-sm font-medium transition-colors ${
                tab === t.id ? "border-sky-400 text-sky-300" : "border-transparent text-slate-400 hover:text-slate-200"
              }`}
            >
              {t.label}
              {t.id === "investigations" && incidents.length > 0 ? ` (${incidents.length})` : ""}
            </button>
          ))}
        </div>

        <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`}>
          {tab === "investigations" && (
            <InvestigationQueue
              incidents={incidents}
              benignWindows={benignWindows}
              records={records}
              compareIds={compareIds}
              onToggleCompare={handleToggleCompare}
              onClearCompare={() => setCompareIds([])}
              onCompareNow={() => {
                if (compareIds.length === 2) {
                  setComparePair([compareIds[0], compareIds[1]]);
                  setTab("compare");
                }
              }}
              onComparePair={handleComparePair}
              onOpenCase={openCase}
              onLoadSample={() => void loadSampleInvestigation()}
              hasResult={Boolean(result)}
              view={queueView}
              onViewChange={setQueueView}
            />
          )}

          {tab === "compare" && (
            <CompareView
              incidents={incidents}
              benignWindows={benignWindows}
              records={records}
              saveStates={saveStates}
              leftKey={comparePair[0] || compareIds[0] || ""}
              rightKey={comparePair[1] || compareIds[1] || ""}
              onChangeLeft={(k) => setComparePair(([, r]) => [k, r])}
              onChangeRight={(k) => setComparePair(([l]) => [l, k])}
              onSwap={() => setComparePair(([l, r]) => [r, l])}
              onOpenCase={openCase}
              onLoadSample={() => void loadSampleInvestigation()}
            />
          )}

          {tab === "wifi" && (
            <SharedWifiCompare
              sides={wifiSides}
              loading={loading}
              saveStates={saveStates}
              savedNoteKeys={savedNoteKeys}
              focusHeading={wifiFocusPending}
              onHeadingFocused={onWifiHeadingFocused}
              onLoad={() => void loadSharedWifiDemo()}
              onOpenEvent={openWifiEvent}
            />
          )}

          {tab === "overview" && (result ? <OverviewCharts summary={result.summary} events={result.events} /> : needScan)}
          {tab === "triage" && (result ? <TriageTab events={result.events} view={rawView} onViewChange={setRawView} onOpen={openEvent} /> : needScan)}
          {tab === "eval" && <EvalTab />}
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

      <div role="status" aria-live="polite" className="sr-only">
        {liveMessage}
      </div>

      <footer className="border-t border-slate-800 py-4 text-center text-xs text-slate-500">
        LogSentinel AI · Deterministic rules + anomaly analysis + citation-checked investigation briefs · EduSkills AI in Cyber Security Capstone
      </footer>

      {selectedCase && (
        <InvestigationDetail
          key={selectedCase.caseKey}
          incident={selectedCase}
          record={records[selectedCase.caseKey] ?? null}
          apiKeyAvailable={geminiConfigured}
          onSaveRecord={handleSaveRecord}
          saveState={saveStates[selectedCase.caseKey] ?? "idle"}
          onRetrySave={() => void retrySave(selectedCase.caseKey)}
          conflictAt={conflictTimes[selectedCase.caseKey] || undefined}
          onCompare={handleCompareFromDetail}
          onClose={closeCaseDetail}
        />
      )}

      {wifiOpenView && wifiOpen && (
        <InvestigationDetail
          key={`${wifiOpen.side}:${wifiOpenView.incident.caseKey}`}
          incident={wifiOpenView.incident}
          record={records[wifiOpenView.incident.caseKey] ?? null}
          apiKeyAvailable={geminiConfigured}
          onSaveRecord={handleSaveRecord}
          saveState={saveStates[wifiOpenView.incident.caseKey] ?? "idle"}
          onRetrySave={() => void retrySave(wifiOpenView.incident.caseKey)}
          conflictAt={conflictTimes[wifiOpenView.incident.caseKey] || undefined}
          onClose={closeWifiDetail}
          initialEventId={wifiOpen.eventId}
        />
      )}

      {selectedEvent && (
        <DetailDrawer
          key={selectedEvent.id}
          event={selectedEvent}
          provider="auto"
          cache={cache}
          onClose={closeEventDrawer}
        />
      )}
    </>
  );
}
