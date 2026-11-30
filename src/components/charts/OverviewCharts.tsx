"use client";

import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { AnalysisSummary, DetectionEvent, Severity } from "@/lib/detection/types";
import { SEV, SEVERITIES } from "@/lib/client/theme";
import { Card } from "@/components/dashboard/ui";

const tip = {
  contentStyle: { background: "#0f172a", border: "1px solid #334155", borderRadius: 8, fontSize: 12 },
  itemStyle: { color: "#e2e8f0" },
  labelStyle: { color: "#94a3b8" },
};
const pad = (n: number) => String(n).padStart(2, "0");
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
function tickFormatter(buckets: { bucket: string }[]) {
  const spansDays = buckets.length > 0 && buckets[0].bucket.slice(0, 10) !== buckets[buckets.length - 1].bucket.slice(0, 10);
  return (iso: string) => {
    const d = new Date(iso);
    const hm = `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
    return spansDays ? `${MON[d.getUTCMonth()]} ${d.getUTCDate()} ${hm}` : hm;
  };
}
const axis = { stroke: "#64748b", fontSize: 11 };

function Caption({ children }: { children: string }) {
  return <p className="mb-3 text-xs text-slate-400">{`${children} Selected dataset, unfiltered.`}</p>;
}

export default function OverviewCharts({ summary: s, events }: { summary: AnalysisSummary; events: DetectionEvent[] }) {
  const plotted = s.timeline.reduce((n, b) => n + b.attacks + b.benign, 0);
  const untimed = events.filter((e) => !e.log.timestamp).length;
  const outliers = s.total - plotted - untimed;
  const sevData = SEVERITIES.map((k) => ({ name: k, value: s[k.toLowerCase() as Lowercase<Severity>] })).filter((d) => d.value > 0);
  const cats = Object.entries(s.byCategory)
    .filter(([k]) => k !== "Benign")
    .sort((a, b) => b[1] - a[1]);
  const maxCat = Math.max(1, ...cats.map(([, v]) => v));
  const ips = s.topIps;
  const ipEvents = ips.reduce((n, i) => n + i.count, 0);

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <Card title="Severity Distribution">
        <Caption>{`Severity of all ${s.total} parsed events.`}</Caption>
        <div className="h-64" role="img" aria-label="Severity distribution donut chart">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie data={sevData} dataKey="value" nameKey="name" innerRadius="55%" outerRadius="85%" paddingAngle={2} stroke="#0f172a">
                {sevData.map((d) => (
                  <Cell key={d.name} fill={SEV[d.name].hex} />
                ))}
              </Pie>
              <Tooltip {...tip} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </Card>

      <Card title="Attack vs Benign Timeline">
        <Caption>
          {`Events over time (UTC): ${plotted} of ${s.total} parsed events plotted; ${untimed} ${untimed === 1 ? "has no timestamp and is" : "have no timestamp and are"} not plotted.${
            outliers > 0 ? ` ${outliers} more than 30 days from the median time also left out.` : ""
          }`}
        </Caption>
        <div className="h-64" role="img" aria-label="Attack versus benign events over time">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={s.timeline} margin={{ left: -10, right: 8, top: 8 }}>
              <CartesianGrid stroke="#1e293b" vertical={false} />
              <XAxis dataKey="bucket" {...axis} minTickGap={24} tickFormatter={tickFormatter(s.timeline)} />
              <YAxis {...axis} allowDecimals={false} />
              <Tooltip {...tip} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Area type="monotone" dataKey="benign" name="Benign" stroke={SEV.Benign.hex} fill={SEV.Benign.hex} fillOpacity={0.2} />
              <Area type="monotone" dataKey="attacks" name="Attacks" stroke={SEV.Critical.hex} fill={SEV.Critical.hex} fillOpacity={0.35} />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </Card>

      <Card title="Top Attacking Source IPs">
        <Caption>{`Flagged events per source IP: ${ipEvents} of ${s.threats} flagged events, top 10 source IPs only.`}</Caption>
        {ips.length === 0 ? (
          <p className="py-10 text-center text-sm text-slate-500">No source IPs recorded.</p>
        ) : (
          <div className="h-80" role="img" aria-label="Top 10 source IPs by flagged event count">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={ips} layout="vertical" margin={{ left: 8, right: 16 }}>
                <CartesianGrid stroke="#1e293b" horizontal={false} />
                <XAxis type="number" {...axis} allowDecimals={false} />
                <YAxis type="category" dataKey="ip" interval={0} width={110} {...axis} tick={{ fontFamily: "var(--font-mono-app)", fontSize: 11, fill: "#94a3b8" }} />
                <Tooltip {...tip} cursor={{ fill: "#1e293b" }} />
                <Bar dataKey="count" name="Events" fill={SEV.High.hex} radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </Card>

      <Card title="Attack Categories">
        <Caption>{`${s.threats} flagged of ${s.total} parsed events, by category.`}</Caption>
        {cats.length === 0 ? (
          <p className="py-10 text-center text-sm text-slate-500">No attack categories detected.</p>
        ) : (
          <ul className="space-y-3">
            {cats.map(([name, n]) => (
              <li key={name}>
                <div className="flex justify-between text-sm">
                  <span>{name}</span>
                  <span className="font-mono text-slate-300">{n}</span>
                </div>
                <div className="mt-1 h-2 overflow-hidden rounded bg-slate-800">
                  <div className="h-full rounded bg-sky-500" style={{ width: `${(n / maxCat) * 100}%` }} />
                </div>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}
