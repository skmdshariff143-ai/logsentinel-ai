# LogSentinel AI: AI-Assisted Cybersecurity Investigation Workbench

A full-stack SOC log investigation web application that reads Apache and SSH logs, detects threats with a deterministic rule + statistical anomaly engine, ranks incidents into an analyst queue, compares suspicious activity side by side against benign windows, generates citation-checked Gemini or offline local investigation briefs, and exports readable Markdown evidence reports.

Capstone project for the AICTE–EduSkills "AI in Cyber Security" Virtual Internship (June–August 2026), reviewed at Vasireddy Venkatadri Institute of Technology (VVIT).

Author: Shaik Mahammad Shariff  
Repository: https://github.com/skmdshariff143-ai/logsentinel-ai

## Problem statement

A SOC analyst triaging raw web and SSH logs faces two common pitfalls: pure signature scanners miss cross-line sequences and lack side-by-side context, while pure LLM log analyzers are slow, costly per line, non-deterministic, and vulnerable to prompt injection hidden in attacker-controlled log fields.

LogSentinel AI separates deterministic detection from advisory AI synthesis:
- **Deterministic detection** parses logs, runs signature + behavioral rules, computes statistical anomaly features, and ranks incidents with canonical event IDs (`EVT-0001`, `EVT-0002`, ...).
- **Analyst workflow** supports side-by-side case comparison (including benign comparison windows), persistent notes/status/dispositions across refresh/restart/re-import, and Markdown evidence export.
- **Optional Gemini brief** sends only minimum structured, redacted evidence from the server using `GEMINI_API_KEY`, validates every cited `EVT-xxxx` ID against the selected incident, and falls back transparently to a clearly labeled **Local evidence summary** whenever no key or network is available.

## Features

- **One-click sample investigation**: Load `public/samples/sample-investigation.log` (synthetic SSH dataset containing a compromised single-account brute force, multi-account credential stuffing, a focused brute force, and a benign office NAT window).
- **Ranked incident queue & detail workbench**: Immediately highlights the top-ranked incident and its plain-English reason, plus ordered event timelines, rule matches with exact thresholds, observed counts, time windows, and canonical `EVT-xxxx` event IDs.
- **Persistent analyst judgment**: Save notes, status (`New`, `Investigating`, `Closed`), and disposition (`Expected activity`, `Needs further review`, `Confirmed malicious`, `False positive`) persisted to `.data/investigations.json` (via `/api/investigations`) and browser `localStorage`, keyed by deterministic content fingerprint so refreshing, restarting the server, or re-importing the same file preserves analyst work.
- **Compare two investigations**: Side-by-side comparison of any two incidents or an incident vs. a benign activity window across six consistent dimensions (time window & attempts, accounts & sources, failures & post-failure successes, rules & thresholds, historical baseline & anomaly score, and supporting `EVT-xxxx` IDs), plus a live **"Why these cases differ"** explanation.
- **Optional Gemini investigation brief**: Server-side `POST /api/brief` using `@google/genai` (`gemini-4-hydrogen` by default) returns four concise sections (*Observed facts*, *Possible interpretation*, *Missing evidence*, *Next manual check*), validates all event citations against the incident, keeps priority and analyst decisions independent, and falls back cleanly to a **Local evidence summary** without a key.
- **Markdown evidence export**: Export any investigation as a `.md` report containing dataset source, explicit synthetic-data notice, time window, rule findings, anomaly/baseline details, brief observations, analyst note/disposition, and ordered event evidence matching the screen.
- **Preserved analytics & evaluation**: Includes Threat Overview charts, Raw Events + MITRE ATT&CK playbooks, Model Evaluation (ablation + confusion matrix), and Scan History with PDF/CSV exports.

## Architecture

```mermaid
flowchart LR
  U["Load sample / Upload log"] --> A["POST /api/analyze"]
  A --> P["Parser (Apache / SSH)"]
  P --> R["Rule engine"]
  P --> N["Anomaly engine"]
  R --> F["Fusion"]
  N --> F
  F --> Q["Investigation builder (EVT-xxxx + Queue + Benign windows)"]
  Q --> C["Compare cases + Why they differ"]
  Q --> B["POST /api/brief (Server Gemini or Local summary + Citation check)"]
  Q --> S["GET/PUT /api/investigations + localStorage"]
  Q --> M["Markdown (.md) / PDF / CSV export"]
```

Further architecture notes and viva Q&A are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/VIVA_QA.md](docs/VIVA_QA.md).

## Benchmark (Unchanged Evaluation)

Measured by `npm run evaluate`, which writes `src/data/eval-metrics.json`. Dataset: 3,238 synthetic log lines (1,080 attack, 2,158 benign) in Apache and SSH formats.

| Mode | Precision | Recall | F1 | False Positive Rate |
|---|---:|---:|---:|---:|
| Hybrid | 1.0 | 0.9028 | 0.9489 | 0 |
| Rules only | 1.0 | 0.9028 | 0.9489 | 0 |
| Anomaly only | 1.0 | 0.0065 | 0.0129 | 0 |

Confusion matrix (Hybrid): **TP 975, FP 0, TN 2,158, FN 105** (Accuracy **96.76%**).

**Important finding preserved:** On this synthetic evaluation dataset, Hybrid equals Rules-only (zero measurable lift from the anomaly layer; Anomaly-only recall is 0.0065). The anomaly layer provides statistical explainability and a capped Medium-severity safety net rather than recall lift on this benchmark. Real-world precision and recall should be expected to be lower than on self-authored synthetic logs.

## Running on Windows (PowerShell / Command Prompt)

Requires Node.js 20.9 or newer and npm.

```powershell
npm install
npx tsx scripts/generate-samples.ts
npm run dev
```

Open `http://localhost:3000` in your browser and click **Load sample investigation**.

### Verification commands on Windows

```powershell
npm test
npm run lint
npx tsc --noEmit
npm run evaluate
npm run build
```

### Optional Gemini API key (server-side only)

The entire app works offline with zero environment variables (using **Local evidence summary** and offline MITRE playbooks). To enable optional Gemini investigation briefs:

1. Copy `.env.example` to `.env.local`.
2. Set `GEMINI_API_KEY=<your-key>` (and optionally `GEMINI_MODEL=gemini-4-hydrogen`).
3. Restart `npm run dev`. The key stays strictly on the server and is never exposed to the browser.

## Security safeguards

- **Server-side API key**: `/api/brief` reads `process.env.GEMINI_API_KEY` only on the server and never logs or returns secrets.
- **Redacted, untrusted evidence boundary**: Passwords, tokens, Bearer headers, emails, control characters, and delimiter sequences are redacted before prompting, and evidence is isolated inside `<<<UNTRUSTED_EVIDENCE ... UNTRUSTED_EVIDENCE>>>`.
- **Citation validation**: Every `EVT-xxxx` ID returned by Gemini is checked against the selected incident's real event IDs before rendering; hallucinated IDs are rejected or trigger fallback to the deterministic local summary.
- **Independent verdicts**: Detection priority and analyst status/disposition are never altered by LLM output.
- **Input validation & safe exports**: `/api/analyze`, `/api/brief`, `/api/playbook`, and `/api/investigations` validate payload types and bounds; CSV cells neutralize formula prefixes; containment commands are strictly allowlisted.
