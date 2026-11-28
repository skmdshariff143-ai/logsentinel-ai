import { apacheTime, syslogTime } from "./liveTraffic";

export type SnippetShell = "bash" | "powershell";

export function sqliLine(now: Date): string {
  return `203.0.113.66 - - [${apacheTime(now)}] "GET /products?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1" 200 512 "-" "sqlmap/1.8"`;
}

export function bruteForceLines(now: Date): string[] {
  return Array.from({ length: 6 }, (_, i) => {
    const t = new Date(now.getTime() + i * 5000);
    return `${syslogTime(t)} web01 sshd[4242]: Failed password for root from 198.51.100.23 port ${52000 + i * 7} ssh2`;
  });
}

export function buildSnippet(shell: SnippetShell, origin: string, logLine: string | string[]): string {
  const url = `${origin}/api/ingest`;
  const json = JSON.stringify({ logLine });
  if (shell === "powershell") {
    return `Invoke-RestMethod -Method Post -Uri '${url}' -ContentType 'application/json' -Body '${json.replaceAll("'", "''")}'`;
  }
  return `curl -X POST ${url} -H "Content-Type: application/json" -d '${json.replaceAll("'", "'\\''")}'`;
}
