import { describe, expect, it } from "vitest";
import { bruteForceLines, buildSnippet, sqliLine } from "./curlSnippets";

const now = new Date(2026, 10, 28, 19, 35, 27);
const bashBody = (s: string) => JSON.parse(/ -d '([\s\S]*)'$/.exec(s)![1].replaceAll("'\\''", "'"));
const psBody = (s: string) => JSON.parse(/-Body '([\s\S]*)'$/.exec(s)![1].replaceAll("''", "'"));

describe("curl snippets", () => {
  it("bash -d payload is valid JSON carrying the SQLi line", () => {
    const line = sqliLine(now);
    const s = buildSnippet("bash", "https://logsentinel-ai.vercel.app", line);
    expect(s).toContain("https://logsentinel-ai.vercel.app/api/ingest");
    expect(bashBody(s)).toEqual({ logLine: line });
    expect(line).toMatch(/\[28\/Nov\/2026:19:35:27 [+-]\d{4}\]/);
  });

  it("powershell body round-trips and survives a single quote", () => {
    const s = buildSnippet("powershell", "http://localhost:3000", "it's \"quoted\"");
    expect(psBody(s)).toEqual({ logLine: "it's \"quoted\"" });
  });

  it("bash survives a single quote", () => {
    expect(bashBody(buildSnippet("bash", "http://x", "it's"))).toEqual({ logLine: "it's" });
  });

  it("brute-force batch is 6 syslog lines within one minute", () => {
    const lines = bruteForceLines(now);
    expect(bashBody(buildSnippet("bash", "http://x", lines)).logLine).toHaveLength(6);
    expect(lines[0]).toMatch(/^Nov 28 19:35:27 .*Failed password for root from 198\.51\.100\.23 port 52\d+ ssh2$/);
    expect(lines[5]).toContain("19:35:52");
  });
});
