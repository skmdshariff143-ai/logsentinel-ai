import { jsPDF } from "jspdf";
import autoTable from "jspdf-autotable";
import type { StoredScan } from "@/lib/storage/history";
import { safeName } from "./csv";

const IP = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f:]+)$/i;

export function containmentFor(ip: string, category: string): string[] {
  if (!IP.test(ip)) return [];
  const cmds = [`sudo iptables -A INPUT -s ${ip} -j DROP`];
  if (/Brute|Credential/.test(category)) cmds.push(`sudo fail2ban-client set sshd banip ${ip}`);
  else cmds.push(`# add a WAF deny rule for source ${ip}`);
  return cmds;
}

export function downloadPdf(scan: StoredScan) {
  const doc = new jsPDF({ unit: "pt", format: "a4" });
  const s = scan.summary;
  const W = doc.internal.pageSize.getWidth();
  let y = 112;

  doc.setFillColor(9, 13, 22);
  doc.rect(0, 0, W, 90, "F");
  doc.setTextColor(255);
  doc.setFontSize(20);
  doc.text("LogSentinel AI - Incident Report", 40, 45);
  doc.setFontSize(9);
  doc.setTextColor(160, 174, 192);
  doc.text(
    `Source: ${scan.source}  |  Scan: ${new Date(scan.createdAt).toLocaleString()}  |  Generated: ${new Date().toLocaleString()}`,
    40,
    66,
  );
  doc.setTextColor(30);

  const h = (t: string) => {
    doc.setFontSize(13);
    doc.setFont("helvetica", "bold");
    doc.text(t, 40, y);
    doc.setFont("helvetica", "normal");
    y += 8;
  };
  const after = () => {
    y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 24;
    if (y > 740) {
      doc.addPage();
      y = 50;
    }
  };
  const base = {
    margin: { left: 40, right: 40 },
    styles: { fontSize: 8 },
    headStyles: { fillColor: [15, 23, 42] as [number, number, number] },
  };

  h("Executive Summary");
  autoTable(doc, {
    ...base,
    startY: y,
    head: [["Events analyzed", "Threats", "Threat rate", "Critical / High", "Avg latency", "Format"]],
    body: [[s.total, s.threats, `${(s.threatRate * 100).toFixed(1)}%`, `${s.critical} / ${s.high}`, `${s.latencyMs} ms`, s.format]],
  });
  after();

  h("Severity Breakdown");
  autoTable(doc, {
    ...base,
    startY: y,
    head: [["Critical", "High", "Medium", "Low", "Benign"]],
    body: [[s.critical, s.high, s.medium, s.low, s.benign]],
  });
  after();

  h("Attack Categories");
  autoTable(doc, {
    ...base,
    startY: y,
    head: [["Category", "Events"]],
    body: Object.entries(s.byCategory)
      .sort((a, b) => b[1] - a[1])
      .map(([k, v]) => [k, v]),
  });
  after();

  h("Top Source IPs");
  autoTable(doc, {
    ...base,
    startY: y,
    head: [["IP", "Events", "Max risk"]],
    body: s.topIps.slice(0, 10).map((t) => [t.ip, t.count, t.maxRisk]),
  });
  after();

  h("Flagged Events (top 100 by risk)");
  autoTable(doc, {
    ...base,
    startY: y,
    head: [["Line", "IP", "Severity", "Risk", "Category", "Log"]],
    body: scan.flagged
      .slice(0, 100)
      .map((e) => [e.log.lineNo, e.log.ip ?? "-", e.severity, e.riskScore, e.category, e.log.raw.slice(0, 110)]),
    columnStyles: { 5: { cellWidth: 190, font: "courier", fontSize: 6 } },
  });
  after();

  h("Recommended Containment (top IPs)");
  const catByIp = new Map<string, string>();
  for (const e of scan.flagged) if (e.log.ip && !catByIp.has(e.log.ip)) catByIp.set(e.log.ip, e.category);
  const rows = s.topIps.slice(0, 5).flatMap((t) => containmentFor(t.ip, catByIp.get(t.ip) ?? "").map((c) => [t.ip, c]));
  autoTable(doc, {
    ...base,
    startY: y,
    head: [["IP", "Command"]],
    body: rows.length ? rows : [["-", "No source IPs to contain"]],
    columnStyles: { 1: { font: "courier" } },
  });

  doc.save(`logsentinel-report-${safeName(scan.source)}-${scan.createdAt.slice(0, 10)}.pdf`);
}
