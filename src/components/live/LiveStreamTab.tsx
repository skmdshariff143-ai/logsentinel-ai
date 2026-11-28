"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Activity, Gauge, Pause, Play, RotateCcw, ShieldCheck, Siren } from "lucide-react";
import { Area, AreaChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { DetectionEvent } from "@/lib/detection/types";
import type { IngestSource } from "@/lib/ingest/types";
import { fetchFeed, postIngest } from "@/lib/client/liveApi";
import { mulberry32, nextBatch, nextDelay } from "@/lib/client/liveTraffic";
import { pct, SEV } from "@/lib/client/theme";
import { applyCustomRules } from "@/lib/rules/apply";
import type { CustomRule } from "@/lib/rules/types";
import { Card } from "@/components/dashboard/ui";
import LiveAlertFeed, { type LiveAlert } from "./LiveAlertFeed";
import TestAttackBox from "./TestAttackBox";

const TOKEN_KEY = "logsentinel.ingestToken";
const WINDOW_MS = 60_000;
const BUCKET_MS = 5_000;
const MAX_ALERTS = 100;
const POLL_MS = 2_000;
const tip = {
  contentStyle: { background: "#0f172a", border: "1px solid #334155", borderRadius: 8, fontSize: 12 },
  itemStyle: { color: "#e2e8f0" },
  labelStyle: { color: "#94a3b8" },
};
const axis = { stroke: "#64748b", fontSize: 11 };
const ZERO = { total: 0, threats: 0, crit: 0, latSum: 0, latN: 0 };

interface Point {
  t: number;
  threat: boolean;
}

export default function LiveStreamTab({ onOpen, rules }: { onOpen: (e: DetectionEvent) => void; rules: CustomRule[] }) {
  const [streaming, setStreaming] = useState(false);
  const [stats, setStats] = useState(ZERO);
  const [points, setPoints] = useState<Point[]>([]);
  const [alerts, setAlerts] = useState<LiveAlert[]>([]);
  const [store, setStore] = useState<"supabase" | "memory" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [token, setToken] = useState(() => (typeof window === "undefined" ? "" : (sessionStorage.getItem(TOKEN_KEY) ?? "")));
  const [origin] = useState(() => (typeof window === "undefined" ? "" : window.location.origin));
  const tokenRef = useRef(token);
  const rulesRef = useRef(rules);
  const cursorRef = useRef<number | null>(null);
  const seenRef = useRef(new Set<number>());
  const seqRef = useRef(0);
  const [rng] = useState(() => mulberry32(Date.now()));

  useEffect(() => {
    rulesRef.current = rules;
  }, [rules]);

  const onToken = (v: string) => {
    setToken(v);
    tokenRef.current = v;
    sessionStorage.setItem(TOKEN_KEY, v);
  };

  const add = useCallback((incoming: DetectionEvent[], source: IngestSource, latencyMs?: number) => {
    if (incoming.length === 0) return;
    const events = applyCustomRules(incoming, rulesRef.current);
    const at = Date.now();
    setNow(at);
    setStats((s) => ({
      total: s.total + events.length,
      threats: s.threats + events.filter((e) => e.isThreat).length,
      crit: s.crit + events.filter((e) => e.severity === "Critical" || e.severity === "High").length,
      latSum: s.latSum + (latencyMs ?? 0),
      latN: s.latN + (latencyMs === undefined ? 0 : 1),
    }));
    setPoints((p) => [...p.filter((x) => at - x.t < WINDOW_MS + 60_000), ...events.map((e) => ({ t: at, threat: e.isThreat }))]);
    const fresh = events.filter((e) => e.isThreat).map((event) => ({ key: `${source}-${seqRef.current++}`, at, source, event }));
    if (fresh.length) setAlerts((a) => [...fresh.reverse(), ...a].slice(0, MAX_ALERTS));
  }, []);

  // generator loop: sequential (no overlapping requests), backs off on errors
  useEffect(() => {
    if (!streaming) return;
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    let fails = 0;
    const tick = async () => {
      try {
        const r = await postIngest(nextBatch(rng), "live-feed", tokenRef.current);
        if (stop) return;
        add(r.events, "live-feed", r.latencyMs);
        setError(null);
        fails = 0;
      } catch (e) {
        if (stop) return;
        fails++;
        setError(e instanceof Error ? e.message : "Ingest failed.");
      }
      timer = setTimeout(tick, fails ? Math.min(2000 * 2 ** (fails - 1), 15000) : nextDelay(rng));
    };
    tick();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [streaming, add, rng]);

  // poll for events posted by other clients (webhook); runs while the tab is mounted
  useEffect(() => {
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    let fails = 0;
    const poll = async () => {
      try {
        const r = await fetchFeed(cursorRef.current ?? "latest", tokenRef.current);
        if (stop) return;
        setStore(r.store);
        if (cursorRef.current !== null) {
          const hook = r.events.filter((x) => x.source === "webhook" && !seenRef.current.has(x.seq));
          hook.forEach((x) => seenRef.current.add(x.seq));
          add(hook.map((x) => x.event), "webhook");
        }
        cursorRef.current = r.cursor; // first poll only sets the baseline
        fails = 0;
        setError((m) => (m && m.startsWith("Feed:") ? null : m));
      } catch (e) {
        if (stop) return;
        fails++;
        setError(`Feed: ${e instanceof Error ? e.message : "poll failed."}`);
      }
      timer = setTimeout(poll, fails ? Math.min(POLL_MS * 2 ** fails, 20000) : POLL_MS);
    };
    poll();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, [add]);

  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  const reset = () => {
    setStats(ZERO);
    setPoints([]);
    setAlerts([]);
    setError(null);
  };

  const data = useMemo(() => {
    const end = Math.ceil(now / BUCKET_MS) * BUCKET_MS;
    const n = WINDOW_MS / BUCKET_MS;
    const rows = Array.from({ length: n }, (_, i) => ({ t: end - (n - i) * BUCKET_MS, attacks: 0, benign: 0 }));
    for (const p of points) {
      const i = Math.floor((p.t - (end - WINDOW_MS)) / BUCKET_MS);
      if (i >= 0 && i < n) rows[i][p.threat ? "attacks" : "benign"]++;
    }
    return rows.map((r) => ({ ...r, label: new Date(r.t).toLocaleTimeString([], { hour12: false, minute: "2-digit", second: "2-digit" }) }));
  }, [points, now]);

  const eps = points.filter((p) => now - p.t < 10_000).length / 10;
  const items = [
    { label: "Events Streamed", value: stats.total.toLocaleString(), sub: `${eps.toFixed(1)} events/sec`, Icon: Activity, tone: "text-sky-400" },
    { label: "Threats", value: stats.threats.toLocaleString(), sub: `${pct(stats.total ? stats.threats / stats.total : 0)} threat rate`, Icon: ShieldCheck, tone: "text-amber-400" },
    { label: "Critical / High", value: stats.crit.toLocaleString(), sub: "Needs immediate triage", Icon: Siren, tone: "text-rose-400" },
    { label: "Avg Ingest Latency", value: stats.latN ? `${(stats.latSum / stats.latN).toFixed(1)} ms` : "—", sub: "Per request, server side", Icon: Gauge, tone: "text-emerald-400" },
  ];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <span role="status" className="inline-flex items-center gap-2 text-sm font-medium text-slate-200">
          <span className={`h-2.5 w-2.5 rounded-full ${streaming ? "animate-pulse bg-emerald-400" : "bg-slate-500"}`} aria-hidden="true" />
          {streaming ? "Streaming" : "Paused"}
        </span>
        <button
          type="button"
          onClick={() => setStreaming((s) => !s)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-sky-500 px-3 py-1.5 text-sm font-semibold text-slate-950 hover:bg-sky-400"
        >
          {streaming ? <Pause size={14} /> : <Play size={14} />}
          {streaming ? "Pause Live Feed" : "Start Live Feed"}
        </button>
        <button type="button" onClick={reset} className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 px-3 py-1.5 text-sm text-slate-300 hover:border-slate-500">
          <RotateCcw size={14} /> Reset
        </button>
        <span className="font-mono text-xs text-slate-400">{eps.toFixed(1)} events/sec</span>
        {store && <span className="rounded border border-slate-700 px-2 py-0.5 text-xs text-slate-400">store: {store}</span>}
        {error && (
          <span role="alert" className="rounded border border-amber-500/40 bg-amber-500/15 px-2 py-0.5 text-xs text-amber-300">
            {error} (retrying)
          </span>
        )}
        <label className="ml-auto flex items-center gap-2 text-xs text-slate-400">
          Ingest token (optional)
          <input
            type="password"
            value={token}
            onChange={(e) => onToken(e.target.value)}
            autoComplete="off"
            className="w-32 rounded border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-slate-200"
          />
        </label>
        {store === "memory" && (
          <p className="w-full text-xs text-slate-500">Webhook events from other terminals are reliable with Supabase; memory mode is best-effort on serverless.</p>
        )}
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {items.map(({ label, value, sub, Icon, tone }) => (
          <div key={label} className="min-w-0 rounded-xl border border-slate-800 bg-slate-900/70 p-4">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>{label}</span>
              <Icon size={16} className={tone} />
            </div>
            <div className={`mt-2 font-mono text-3xl font-semibold ${tone}`}>{value}</div>
            <div className="mt-1 text-xs text-slate-500">{sub}</div>
          </div>
        ))}
      </div>

      <Card title="Live Timeline (last 60 s, 5 s buckets)">
        <div className="h-56" role="img" aria-label="Attacks versus benign events over the last minute">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data} margin={{ left: -10, right: 8, top: 8 }}>
              <CartesianGrid stroke="#1e293b" vertical={false} />
              <XAxis dataKey="label" {...axis} minTickGap={24} />
              <YAxis {...axis} allowDecimals={false} />
              <Tooltip {...tip} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Area type="monotone" dataKey="benign" name="Benign" stroke={SEV.Benign.hex} fill={SEV.Benign.hex} fillOpacity={0.2} isAnimationActive={false} />
              <Area type="monotone" dataKey="attacks" name="Attacks" stroke={SEV.Critical.hex} fill={SEV.Critical.hex} fillOpacity={0.35} isAnimationActive={false} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </Card>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <LiveAlertFeed alerts={alerts} onOpen={onOpen} />
        <TestAttackBox origin={origin} token={token} onDirect={(ev) => add(ev, "webhook")} />
      </div>
    </div>
  );
}
