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
- **Persistent analyst judgment**: Save notes, status (`New`, `Investigating`, `Closed`), and disposition (`Expected activity`, `Needs further review`, `Confirmed malicious`, `False positive`) persisted through `/api/investigations` to a per-browser workspace file under `.data/` and to browser `localStorage`, keyed by deterministic content fingerprint so refreshing, restarting the server, or re-importing the same file preserves analyst work. Details are in [docs/STORAGE.md](docs/STORAGE.md).
- **Compare two investigations**: Side-by-side comparison of any two incidents or an incident vs. a benign activity window across six consistent dimensions (time window & attempts, accounts & sources, failures & post-failure successes, rules & thresholds, historical baseline & anomaly score, and supporting `EVT-xxxx` IDs), plus a live **"Why these cases differ"** explanation.
- **Optional Gemini investigation brief**: Server-side `POST /api/brief` using `@google/genai` (`gemini-4-hydrogen` by default) returns four concise sections (*Observed facts*, *Possible interpretation*, *Missing evidence*, *Next manual check*), validates all event citations against the incident, keeps priority and analyst decisions independent, and falls back cleanly to a **Local evidence summary** without a key.
- **Markdown evidence export**: Export any investigation as a `.md` report containing dataset source, explicit synthetic-data notice, time window, rule findings, anomaly/baseline details, brief observations, analyst note/disposition, and ordered event evidence matching the screen.
- **Preserved analytics & evaluation**: Includes Threat Overview charts, Raw Events + MITRE ATT&CK playbooks, Model Evaluation (ablation + confusion matrix), and Scan History with PDF/CSV exports.

## What's new in this release

**Evidence-linked SSH logins.** The investigation detail screen has a "Why these events are linked" section. A successful login is linked to earlier failures only when all of these hold:

- the failures name the same account as the login,
- they come from the same source IP,
- they are ordered by timestamp and fall inside a 15-minute window (`SSH_LINK_WINDOW_MS` in `src/lib/detection/ruleEngine.ts`),
- there are at least 2 of them.

If the account or timestamp is missing on the failures, the result is "uncertain". If failures came from the same IP but for a different account, the result is "not linked". Event references in the explanation are clickable and jump to the matching timeline row. "Confirmed malicious" is set only by the analyst's disposition, never by the detector. The same sentence is used in the queue, the compare view, the local brief, the Gemini evidence packet and the Markdown export. An unlinked `SSH-003` match no longer sets the case priority.

**Event IDs.** `EVT-0001` to `EVT-9999` are unchanged. `EVT-10000` to `EVT-20000` cover the 20,000-line input limit (`src/lib/investigation/eventId.ts`).

**Save status.** Each note shows one of: saved on server, saved in this browser only, or not saved (with a Retry button). Server saves are scoped by a per-browser workspace cookie. See [docs/STORAGE.md](docs/STORAGE.md).

![Linked timeline for a 10,014-line log: carol from 203.0.113.50, failures EVT-10008 to EVT-10013 linked to the login EVT-10014, 60s after the first failure, inside the 900s window](docs/screenshots/linked-timeline.jpg)

Real capture of the linked timeline for a 10,014-line log: failures `EVT-10008` to `EVT-10013` for carol from `203.0.113.50` are linked to the login `EVT-10014`, 60s after the first failure and inside the 900s window. The screenshot was taken before the "after the last failure" interval was added; the current build also shows "40s after the last failure" for this login.

### Shared Wi-Fi comparison and clearer dashboard numbers

**Dashboard numbers say what they count.**

- Parsed events: 55 for the sample.
- Flagged events: 35, which is 63.6% of parsed events.
- Ranked investigations: 3, plus 2 benign comparison windows.
- Critical / High events: 35 / 0. This is event severity, not investigation priority.
- Batch analysis time: one parse and detect run over all events. It was previously labelled "Avg Detection Latency", which was wrong.

**"Compare shared Wi-Fi logins" button.** It is on the first screen. One click runs two small logs through the same analysis as an upload and shows them side by side:

- Same-account log: alice fails 5 times from 203.0.113.10, then alice logs in 30s after the first failure and 22s after the last failure. Result: Linked.
- Shared-IP log: alice fails 5 times from 198.51.100.20, then bob logs in 5m after alice's first failure and 4m 52s after alice's last failure. Result: Not linked. The `SSH-001` failed-login burst stays visible as "Still worth reviewing".

Clicking an event ID opens that side's own case and highlights the row. Both logs have an `EVT-0001`, which is alice's first failed password from that side's own IP (203.0.113.10 on the left, 198.51.100.20 on the right). Event IDs are numbered per log file, so each citation is scoped to its own side. The logs are copies of `data/eval-incidents/C1.log` and `C2.log`. The app never serves or reads the ground truth.

**Wording.** Engine and AI text describe observed logins ("failed SSH logins for alice", "accepted login for bob"). "Confirmed malicious" appears only when the analyst chooses it. An uncertain link says what is missing (no username, or no readable timestamp). The local brief and the Gemini brief use the same evidence packet, and everything works without an API key.

![Desktop capture of the shared Wi-Fi comparison: the same-account log is Linked, the shared-IP log is Not linked](docs/screenshots/shared-wifi-compare.jpg)

## Three-minute demo

1. Load the sample investigation: KPIs read 55 parsed events, 35 flagged, 3 ranked investigations.
2. Open INC-01: the login `EVT-0022` is linked, 44s after the first failure and 5s after the last failure, inside the 900s window. Generate the brief (no key needed): "Local evidence summary", 0 rejected.
3. Click "Compare shared Wi-Fi logins". Left: Linked, login came 30s after the first failure and 22s after the last failure. Right: Not linked, bob's login came 4m 52s after the last failure for alice.
4. On the right, click `EVT-0001`: it opens alice's first failed password from 198.51.100.20 in the shared-IP log. The left `EVT-0001` is a different line in a different file.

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

## Incident-level evaluation

The line-level benchmark above is unchanged in this release: rules precision 1, recall 0.9028, F1 0.9489, false positive rate 0. Hybrid is identical, so there is no measurable lift from the anomaly layer.

A separate check asks whether a successful login is linked to the right failures. It uses 11 synthetic scenarios (C1 to C10, including C5a and C5b) and runs with `npm run evaluate:incidents`.

Counts on 11 synthetic scenarios:

| Rule | TP | FP | FN | Correct non-link | Correct uncertain | Status mismatch |
|---|---:|---:|---:|---:|---:|---:|
| New: same account, same source, 15-minute window | 4 | 0 | 0 | 4 | 2 | 0 |
| Old: source-level `SSH-003` | 3 | 3 | 1 | 1 | 0 | 2 |

The review-worthy multi-account burst (C6) was raised 1 of 1 times.

The cases are synthetic, few, and written by the same author as the detector. No AI is involved in the linking, so no AI improvement is claimed. Method and per-case results: [docs/evidence/incident-eval-notes.md](docs/evidence/incident-eval-notes.md).

## Observed results (2026-11-30, this machine)

- `npm test`: vitest, 31 files, 335 tests passed.
- `npm run test:e2e`: Playwright, 9 of 9 passed in Edge (timing labels, duplicate EVT-0001, keyboard-only use, note persistence across two browser contexts, 375px, KPIs 55 / 35 / 3, local brief, Markdown agreement).
- `npm run evaluate` (line-level detection, unchanged): rules and hybrid both precision 1, recall 0.9028, F1 0.9489, so anomaly scoring adds zero lift.
- `npm run evaluate:incidents` (SSH login relationship, on 11 synthetic scenarios, unchanged): new rule TP 4, FP 0, FN 0, correct non-link 4, correct uncertain 2. Old `SSH-003`: TP 3, FP 3, FN 1.
- Linking speed: 10,000 failed plus 10,000 accepted logins for one account and source in 342 ms (was 7,376 ms before indexing).
- `npm run lint`: eslint clean.
- `npx tsc --noEmit`: clean.
- `npm run build`: succeeded. Routes: `/`, `/api/analyze`, `/api/brief`, `/api/health`, `/api/investigations`, `/api/playbook`.

## UI verification (manual, in the built app)

- Sample incident INC-01 (root 198.51.100.44): failures `EVT-0006` to `EVT-0020` linked to the login `EVT-0022`, 44s after the first failure and 5s after the last failure.
- Clicking an event reference scrolls to the timeline row and highlights it.
- Offline brief citation check: 6 verified, 0 rejected.
- A note plus the "Confirmed malicious" disposition was saved and survived a refresh and a re-import (with browser storage cleared). The Markdown export showed the same sentence and decision.
- A second visitor without the cookie saw no records.
- 12 parallel saves all persisted, and a late older write was rejected as stale.
- Shared-IP case (alice fails 6 times, bob logs in from 172.16.0.9): shown as "Not linked: different accounts", risk 85 instead of 99.
- Five-digit IDs `EVT-10001` to `EVT-10014` worked in the queue, the detail view and the comparison.
- A save sent after a newer version was stored (an older tab) showed "Not saved: a newer version of this note exists" and kept the typed text.
- Desktop and 375px phone width were both checked.
- Sample KPIs: 55 parsed events, 35 flagged, 3 ranked investigations, 35 / 0 Critical / High.
- Top investigation, local brief citation check: 6 verified, 0 rejected. The Markdown export shows the same linked sentence.
- Shared Wi-Fi citations `EVT-0006` (left) and `EVT-0001` (right) open the correct case with the row focused.
- A synthetic note on the shared-IP case was saved on the server and reloaded after a refresh. A visitor without the cookie saw 0 records.

## Limitations

- All data is synthetic.
- Detection groups by source, so there is one case per source IP.
- The link window is fixed at 15 minutes.
- There is no authentication. The workspace cookie identifies a browser, not a person. Clearing cookies loses access to the server-side notes.
- Server notes use a local JSON file, so this is not suitable for multi-instance deployments. On read-only or serverless hosts, saves fall back to memory and the UI reports browser-only.
- Legacy shared notes (from before workspaces) are claimed by the first browser that saves.
- Saved briefs from earlier versions are flagged, not rewritten.
- The Gemini path has been tested only with a mocked client.
- Logs without a year: the parser moves to the next year when the month drops from December to January. If lines across New Year arrive shuffled, a late December line can be given the following year and a link can be missed.
- The save rate limit (60 per minute per IP) trusts the `x-forwarded-for` header, so it is best-effort unless a proxy such as Vercel sets that header. The workspace cap (`MAX_WORKSPACES`, default 500) counts files on disk only, so on a read-only host it does not limit the in-memory fallback.
- A note that hit a save conflict is kept only until the page reloads; after a reload the newer server copy wins.
- A slow or hung first save holds later saves in the queue until the browser gives up (no request timeout).
- When more than 50 failures fall inside the window, only the 50 most recent event IDs are kept as citations; the count stays exact.
- Category labels such as "Brute Force" still come from the rule engine's category names.
- The detail dialog opened from the shared Wi-Fi comparison has no "Compare" button. The Compare tab only covers the loaded dataset.
- Notes saved on the demo cases use the same per-browser storage as any other case.
- The end-to-end tests depend on Microsoft Edge being installed.

## Running on Windows (PowerShell / Command Prompt)

Requires Node.js 20.9 or newer and npm. Commands are for Windows PowerShell 5.1.

Install dependencies:

```powershell
npm ci
```

Start the app, then open `http://localhost:3000` and click **Load sample investigation**:

```powershell
npm run dev
```

Optional: keep notes in the browser only (no server file). Run these two commands in the same PowerShell window:

```powershell
$env:INVESTIGATION_STORAGE = "browser"
```

```powershell
npm run dev
```

### Verification commands on Windows

Run each one separately.

```powershell
npm test
```

```powershell
npm run lint
```

`npx tsc --noEmit` needs `npm run build` (or `next dev`) to have run first, because Next.js generates the `LayoutProps` type.

```powershell
npm run build
```

```powershell
npx tsc --noEmit
```

```powershell
npm run evaluate
```

```powershell
npm run evaluate:incidents
```

The end-to-end tests use Playwright with the installed Microsoft Edge (`channel: "msedge"`), so no browser is downloaded. The command builds the app, then starts `next start -p 3130`. Edge must be installed and port 3130 must be free.

```powershell
npm run test:e2e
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
