# LogSentinel AI: AI-Assisted Cybersecurity Investigation Workbench

A full-stack SOC log investigation web application that reads Apache and SSH logs, detects threats with a deterministic rule and statistical anomaly engine, ranks incidents into an analyst queue, compares suspicious activity side by side against benign windows, writes investigation briefs (a local summary, or optionally Gemini with automated checks on its statements), and exports Markdown evidence reports.

Capstone project for the AICTE–EduSkills "AI in Cyber Security" Virtual Internship (June–August 2026), reviewed at Vasireddy Venkatadri Institute of Technology (VVIT).

Author: Shaik Mahammad Shariff  
Repository: https://github.com/skmdshariff143-ai/logsentinel-ai

## Problem statement

A SOC analyst triaging raw web and SSH logs faces two common pitfalls: pure signature scanners miss cross-line sequences and lack side-by-side context, while pure LLM log analyzers are slow, costly per line, non-deterministic, and vulnerable to prompt injection hidden in attacker-controlled log fields.

LogSentinel AI separates deterministic detection from advisory AI synthesis:
- **Deterministic detection** parses logs, runs signature + behavioral rules, computes statistical anomaly features, and ranks incidents with canonical event IDs (`EVT-0001`, `EVT-0002`, ...).
- **Analyst workflow** supports side-by-side case comparison (including benign comparison windows), persistent notes/status/dispositions across refresh/restart/re-import, and Markdown evidence export.
- **Optional Gemini brief** sends a structured, redacted evidence packet (no raw log lines) from the server using `GEMINI_API_KEY`. Observed facts are computed in code, and model-written statements that fail pattern checks are dropped. Without a key, the app builds a labelled **Local evidence summary**.

## Features

- **One-click sample investigation**: Load `public/samples/sample-investigation.log` (synthetic SSH dataset containing a compromised single-account brute force, multi-account credential stuffing, a focused brute force, and a benign office NAT window).
- **Ranked incident queue & detail workbench**: Immediately highlights the top-ranked incident and its plain-English reason, plus ordered event timelines, rule matches with exact thresholds, observed counts, time windows, and canonical `EVT-xxxx` event IDs.
- **Persistent analyst judgment**: Save notes, status (`New`, `Investigating`, `Closed`), and disposition (`Expected activity`, `Needs further review`, `Confirmed malicious`, `False positive`) saved to browser `localStorage` and sent to `/api/investigations`, which writes a per-browser workspace file under `.data/` when it can. Records are keyed by a deterministic content fingerprint, so re-importing the same file finds whatever copy was stored; the save status says where that is. Details are in [docs/STORAGE.md](docs/STORAGE.md).
- **Compare two investigations**: Side-by-side comparison of any two incidents or an incident vs. a benign activity window across six consistent dimensions (time window & attempts, accounts & sources, failures & post-failure successes, rules & thresholds, historical baseline & anomaly score, and supporting `EVT-xxxx` IDs), plus a live **"Why these cases differ"** explanation.
- **Optional Gemini investigation brief**: Server-side `POST /api/brief` using `@google/genai` (`gemini-4-hydrogen` by default) fills four sections (*Observed facts*, *Possible interpretation*, *Missing evidence*, *Next manual check*), keeps priority and analyst decisions independent, and falls back to a **Local evidence summary** without a key. See [AI use](#ai-use-and-what-is-checked).
- **Markdown evidence export**: Export any investigation as a `.md` report containing dataset source, explicit synthetic-data notice, time window, rule findings, anomaly/baseline details, brief observations, analyst note/disposition, and ordered event evidence matching the screen.
- **Analytics, evaluation and history**: Threat Overview charts, Raw Events with MITRE ATT&CK playbooks for flagged events, Model Evaluation, and Scan History with PDF/CSV exports.

## Explain this upload

After an import, a summary panel accounts for every input line. This is a real capture of uploading `public/samples/mixed-upload.log`:

![Import summary for mixed-upload.log: 13 input lines = 4 Apache + 7 SSH + 1 skipped + 1 blank, with one unreadable timestamp, one repeated line and the skipped line shown; below it, 11 parsed events, 7 flagged and 1 investigation](docs/screenshots/upload-summary.png)

- 13 input lines = 4 Apache + 7 SSH + 1 skipped + 1 blank.
- 11 parsed events, 7 flagged, 1 ranked investigation.
- 1 parsed record has an unreadable timestamp (hour 25), and 1 parsed line repeats an earlier line. Repeated lines are each kept as a distinct event.

**How lines are counted** (`src/lib/detection/lines.ts`): lines split on `\n` (CRLF accepted, leading BOM stripped). A final newline ends the last line and adds none; empty input has 0 lines. Line N of the result is physical line N of the file.

**Limits:** 20,000 lines and 2,000,000 characters per input, and 2 MB per uploaded file. Lines longer than 8,000 characters are cut to that length, and the summary counts them.

**Failed uploads:** if an upload is empty, over a limit, fails to analyse or has no supported records, the previous investigation stays loaded. When there are no supported records, a "Not loaded" summary shows the line counts.

**Skipped lines:** the panel previews at most 20, each cut to 200 characters, with the reason. The preview text is kept in memory only. It is not written to browser storage, so it is gone after a refresh, and it is never sent to AI.

### Supported input

The parser reads `sshd` syslog lines and Apache combined or common format lines. One of each, from the sample file:

```text
Mar 14 10:00:01 web01 sshd[5001]: Failed password for alice from 198.51.100.23 port 50001 ssh2
```

```text
10.20.0.5 - - [14/Mar/2026:10:05:00 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0"
```

JSON logs are not supported. A JSON line is skipped with the reason "JSON lines are not supported".

## Analyst workflow

- **Queue search:** filter investigations and benign windows by account, source IP, rule ID, event ID or case ID.
- **Raw Events:** lists all parsed events, with a **Flagged only** toggle, a severity filter, search that includes event IDs, and **Reset filters**. Filters persist when you switch tabs; loading a new dataset resets them.
- **Unsaved changes:** closing an investigation with unsaved changes asks for confirmation first.
- **Large uploads:** if an upload does not fit in browser storage, a refresh shows a notice asking you to re-import the file. A partial dataset is never restored. Saved notes reattach on re-import.
- **History exports:** CSV and PDF carry event IDs, the dataset name, the scan time in UTC and "N of M flagged events stored in history". History stores the 300 highest-risk flagged events per scan, and the PDF lists the top 100 of those. Neither includes analyst decisions or notes; those are in the per-case Markdown report.

## AI use and what is checked

- Observed facts are computed in code. Model-written text is used only for interpretation, missing evidence and next checks. In that text, event IDs are checked against this case and some pattern filters remove counts, other accounts and outcome claims; remaining AI text can still be wrong.
- These checks do **not** verify meaning, causality, claims of compromise, severity wording or times. Treat AI text as unverified. The full list is in [docs/AI_DATA_FLOW.md](docs/AI_DATA_FLOW.md).
- The playbook request sends no raw log line. It does send fields such as source IP, path and username. The playbook's explanation, MITRE mapping, confidence score and hardening advice are not validated.
- Everything works without a key, using the local summary and offline playbooks.
- No live provider call was exercised. Provider behaviour is based on the code and on tests that mock the SDKs.

## What's new in this release

**Evidence-linked SSH logins.** The investigation detail screen has a "Why these events are linked" section. A successful login is linked to earlier failures only when all of these hold:

- the failures name the same account as the login,
- they come from the same source IP,
- they are ordered by timestamp and fall inside a 15-minute window (`SSH_LINK_WINDOW_MS` in `src/lib/detection/ruleEngine.ts`),
- there are at least 2 of them.

If the account or timestamp is missing on the failures, the result is "uncertain". If failures came from the same IP but for a different account, the result is "not linked". Event references in the explanation are clickable and jump to the matching timeline row. "Confirmed malicious" is set only by the analyst's disposition, never by the detector. The same sentence is used in the queue, the compare view, the local brief and the Markdown export. An unlinked `SSH-003` match no longer sets the case priority.

**Event IDs.** `EVT-0001` to `EVT-9999` are unchanged. `EVT-10000` to `EVT-20000` cover the 20,000-line input limit (`src/lib/investigation/eventId.ts`).

**Save status.** Each note shows what storage acknowledged: saved on server, saved in this browser (with whether the server could not write it to disk, has storage off, refused it, or did not confirm it), or not saved. A record that only the server returned is shown as loaded from the server, with no browser copy of that version. The last outcome is kept across a refresh, and saves that could succeed on a second try have a Retry button. Every save sends the record, including the note, to the server, even when server storage is off. Server saves are scoped by a per-browser workspace cookie. See [docs/STORAGE.md](docs/STORAGE.md).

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

**Wording.** Engine and AI text describe observed logins ("failed SSH logins for alice", "accepted login for bob"). "Confirmed malicious" appears only when the analyst chooses it. An uncertain link says what is missing (no username, or no readable timestamp).

![Desktop capture of the shared Wi-Fi comparison: the same-account log is Linked, the shared-IP log is Not linked](docs/screenshots/shared-wifi-compare.jpg)

## Three-minute demo

1. Load the sample investigation: KPIs read 55 parsed events, 35 flagged, 3 ranked investigations.
2. Open INC-01: the login `EVT-0022` is linked, 44s after the first failure and 5s after the last failure, inside the 900s window. Click "Generate Investigation Brief" (no key needed): it produces a "Local evidence summary".
3. Click "Compare shared Wi-Fi logins". Left: Linked, login came 30s after the first failure and 22s after the last failure. Right: Not linked, bob's login came 4m 52s after the last failure for alice.
4. On the right, click `EVT-0001`: it opens alice's first failed password from 198.51.100.20 in the shared-IP log. The left `EVT-0001` is a different line in a different file.

## Architecture

```mermaid
flowchart LR
  U["Load sample / Upload log"] --> A["POST /api/analyze"]
  A --> P["Parser (Apache / SSH)"]
  P --> I["Import summary (line accounting)"]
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

## Evaluation

The Model Evaluation screen answers two separate questions on synthetic data. No AI is involved in either, and no AI improvement is claimed.

### 1. Line level: which log lines were flagged?

Measured by `npm run evaluate` on 3,238 synthetic log lines (1,080 attack, 2,158 benign) in Apache and SSH formats.

| Mode | Precision | Recall | F1 | False positive rate |
|---|---:|---:|---:|---:|
| Hybrid | 1.0 | 0.9028 | 0.9489 | 0 |
| Rules only | 1.0 | 0.9028 | 0.9489 | 0 |
| Anomaly only | 1.0 | 0.0065 | 0.0129 | 0 |

Recall is 975 of 1,080 attack lines, and the false positive rate is 0 of 2,158 benign lines.

Hybrid equals rules-only, so the anomaly layer adds zero lift on this dataset. It provides statistical explanations and a Medium-capped safety net. The data and the rules have the same author, so expect lower precision and recall on real logs.

### 2. Incident level: were the right failed logins linked to the right later success?

Measured by `npm run evaluate:incidents` on 11 synthetic scenarios (C1 to C10, including C5a and C5b).

| Outcome | New rule: same account, same source, 15-minute window | Old rule: source-only `SSH-003` |
|---|---|---|
| Correct links | 4 on 11 synthetic scenarios | 3 on 11 synthetic scenarios |
| False links | 0 on 11 synthetic scenarios | 3 on 11 synthetic scenarios |
| Missed links | 0 on 11 synthetic scenarios | 1 on 11 synthetic scenarios |
| Correct non-links | 4 on 11 synthetic scenarios | not compared here |
| Correct uncertain | 2 on 11 synthetic scenarios | not compared here |

The scenarios are few and written by the same author as the detector. Method and per-case results: [docs/evidence/incident-eval-notes.md](docs/evidence/incident-eval-notes.md).

## Observed results (2026-12-01, this Windows machine)

- `npm test`: vitest, 50 files, 620 tests passed.
- `npm run lint`: eslint clean.
- `npx tsc --noEmit`: clean.
- `npm run build`: succeeded.
- `npm run test:e2e`: Playwright, 36 of 36 passed in Edge. It also starts a second local server with a fake key and a zero AI budget, so no provider is called.

## Limitations

- All sample and evaluation data is synthetic.
- Claim checks on AI text are word and pattern filters and do not verify meaning. A false statement worded in a way the filter does not know can pass, and some harmless sentences (for example ones containing a number) are dropped.
- `/api/analyze`, `/api/brief` and `/api/playbook` have no authentication. [Request limits](#request-limits) are held in memory per server instance, so on Vercel they are best-effort: a platform firewall rate-limit rule is the real global control and a provider-side spending cap is the real spend control. They count requests; they do not cap tokens or cost, and no output-token maximum is set on provider calls.
- The shared limits can be used against other visitors: several busy clients can fill the global `/api/analyze` limit, and one client can use up the 200-call AI budget for up to 24 hours, after which everyone on that instance gets local summaries.
- `PUT /api/investigations` checks its size only after reading the whole body. The three capped routes have no limit on requests in progress and no body read deadline.
- `/api/playbook` still accepts a caller-supplied `x-llm-api-key` header, although no screen sets one.
- Parsed log lines are kept unredacted in browser storage (active session and scan history). No security headers (CSP, frame, nosniff) are set. GitHub Actions are pinned by version tag, not commit SHA.
- The import status counts a long line that was cut and then skipped as "partly analysed". An export made while a save is still in flight, or after a reload that followed a failed save, shows that attempt's time as "Last updated". A Gemini brief still loading when its dialog closes is discarded without notice. A file with `CR CR LF` line endings counts each pair as an extra blank line.
- The restored-session cache can take up to 3,000,000 characters of browser storage, which it shares with scan history and notes.
- Redaction misses secrets in path segments, JSON bodies and unusual parameter names ([full list](docs/AI_DATA_FLOW.md#redaction-and-its-limits)). If a key is configured, IP addresses, usernames and paths still go to the provider.
- No live Gemini or Groq call has been exercised; tests mock the SDKs.
- Large uploads need a re-import after a refresh.
- Syslog lines have no year, so the current year is assumed. A Feb 29 line may show an unreadable timestamp.
- History PDF and CSV exports carry no analyst decisions or notes.
- Scan History cannot reopen a past scan.
- The `ApiKeyModal` component is not used in the UI.
- Only Microsoft Edge has been tested.
- Detection groups by source, so there is one case per source IP.
- The link window is fixed at 15 minutes.
- There is no authentication, and notes are scoped per browser. The workspace cookie identifies a browser, not a person. Clearing cookies loses access to the server-side notes.
- Server notes use a local JSON file, so this is not suitable for multi-instance deployments. On read-only hosts such as Vercel the server still receives each note and may keep a temporary in-memory copy per instance, scoped by the workspace cookie. That copy is not durable; the lasting copy is the one in the browser, and the UI says so.
- Legacy shared notes (from before workspaces) are claimed by the first browser that saves.
- Saved briefs from earlier versions are flagged, not rewritten.
- When the syslog month drops by six or more (December to January), the parser moves to the next year. If lines across New Year arrive shuffled, a late December line can be given the following year and a link can be missed.
- Per-IP limits trust proxy headers (see [Request limits](#request-limits)). Each limiter remembers at most 2,000 addresses, so a client that invents many can push others out. The workspace cap (`MAX_WORKSPACES`, default 500) counts files on disk only, so on a read-only host it does not limit the in-memory fallback.
- A note that failed to save or hit a save conflict is kept only until the page reloads; after a reload the newer server copy wins.
- Edits made on two different devices are not protected: only tabs of one browser see each other's saves.
- A save request is given up after 15 seconds and shown as unconfirmed. Until a first save succeeds, saves are sent one at a time, so each queued save ahead can add up to 15 seconds of waiting.
- When more than 50 failures fall inside the window, only the 50 most recent event IDs are kept as citations; the count stays exact.
- Category labels such as "Brute Force" still come from the rule engine's category names.
- The detail dialog opened from the shared Wi-Fi comparison has no "Compare" button. The Compare tab only covers the loaded dataset.
- Notes saved on the demo cases use the same per-browser storage as any other case.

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

Optional: turn server note storage off (no server file; each save is still sent to the server, which does not store it). Run these two commands in the same PowerShell window:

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

The end-to-end tests use Playwright with the installed Microsoft Edge (`channel: "msedge"`), so no browser is downloaded. The command builds the app and starts it on port 3130 with blank provider keys, then starts a second copy on port 3131 with a fake key and `AI_DAILY_LIMIT=0` to test the exhausted-budget screens. Edge must be installed and both ports must be free.

```powershell
npm run test:e2e
```

`npm run evaluate` rewrites `src/data/eval-metrics.json` with a new timestamp and latency figures. It also regenerates `src/data/eval-misses.json`.

```powershell
npm run evaluate
```

To restore the committed metrics file afterwards:

```powershell
git checkout -- src/data/eval-metrics.json
```

```powershell
npm run evaluate:incidents
```

### Continuous integration

[.github/workflows/ci.yml](.github/workflows/ci.yml) runs on `windows-latest` with no provider keys: `npm ci`, tests, lint, type check, both evaluations and the end-to-end tests (which build the app). It has not yet run on GitHub.

### Optional Gemini API key (server-side only)

The app works with no environment variables, using the **Local evidence summary** and offline MITRE playbooks. To enable optional Gemini investigation briefs:

1. Copy `.env.example` to `.env.local`.
2. Set `GEMINI_API_KEY=<your-key>` (and optionally `GEMINI_MODEL=gemini-4-hydrogen`).
3. Restart `npm run dev`. The key stays strictly on the server and is never exposed to the browser.

## Request limits

These count **requests**, not tokens or money. No limit here caps what a provider charges: set a spending cap with the provider.

| Limit | Value | Scope | Over the limit |
|---|---|---|---|
| `/api/analyze` per client IP | 60 per 60 s | one server instance | 429 with `Retry-After`; body not read |
| `/api/analyze` all clients | 300 per 60 s | one server instance | same |
| `/api/brief`, `/api/playbook` per client IP | 10 per 60 s on each route | one server instance | 429 |
| `PUT /api/investigations` per client IP | 60 per 60 s | one server instance | 429 |
| Server-key AI calls, brief and playbook together | 30 per 60 s and 200 per 24 h | one server instance | 200 response with the local summary or offline playbook and the reason "AI request budget reached ..." |

How they count:

- **Sliding windows**, not clock minutes or calendar days. A slot frees exactly 60 s (or 24 h for the daily budget) after the request that used it.
- **In memory.** A restart or a new instance starts from zero. With several instances (to be expected on Vercel) each has its own counters, so the combined totals can be several times these numbers.
- **Simultaneous requests** are counted one at a time: each check and record happens with no pause in between, so a burst cannot slip past a limit within one instance.
- **A request rejected by a rate limit uses no slot** and does not extend the window. A request that passes the rate limit and is then rejected as too large (413) or invalid (400) **has used** its per-IP slot (and, for `/api/analyze`, a global slot). It makes no provider call and uses no AI budget.
- **AI budget:** one reservation is taken just before each server-key call and allows at most one HTTP request (Groq retries are off and the Gemini SDK is given no retry options; both are checked with mocked SDKs). A call that fails or times out still counts. `AI_MINUTE_LIMIT` and `AI_DAILY_LIMIT` change the numbers; `0` makes no server-key call at all; an invalid value means the default. Offline and no-key requests do not count. A playbook request with the caller's own `x-llm-api-key` uses only that key (it never falls back to the server key) and does not count.
- **`/api/health` makes no provider call.** It reports which keys are configured and that the local engine is ready. It does not check that a provider is reachable or that a key works.
- **One IP cannot take all 300 analyze slots**, because it stops at 60; it takes at least five addresses. Everyone behind one shared network address (a classroom, an office) shares one allowance of 60.

**Which address counts.** On Vercel (`VERCEL` set) the app reads `x-vercel-forwarded-for`, then `x-real-ip`, then `x-forwarded-for`. [Vercel's documentation](https://vercel.com/docs/headers/request-headers) says it overwrites forwarded-address headers; this has not been tested on a deployment. Elsewhere it reads `x-real-ip`, then the first value of `x-forwarded-for`. **When self-hosting, a client can choose its own identity unless your proxy overwrites `X-Real-IP`** (appending to `X-Forwarded-For` is not enough, because the first value is the client's). Without that, the per-IP limits can be bypassed, and only the global analyze limit and the AI budget remain.

**Upload sizes** are three different measurements:

| What | Limit | Checked by |
|---|---|---|
| File on disk | 2,097,152 bytes (2 MiB) | the browser, before reading the file |
| Text | 2,000,000 characters (UTF-16 units) and 20,000 lines | the browser and the server |
| `/api/analyze` request body | 12,001,024 bytes of the JSON body as the app reads it | the server, from `Content-Length` and again while reading |

The body cap is `6 × 2,000,000 + 1,024`. JSON needs at most 6 bytes for one character (a `\uXXXX` escape), so any text within the character limit fits. Tests send exactly 2,000,000 characters as quote-heavy, multi-byte, ASCII-escaped and control-character text, plus bodies at the cap and over it. `/api/brief` is capped at 262,144 bytes and `/api/playbook` at 32,768 bytes; tests build the largest requests the current interface can produce, with every field at its maximum length, and check that they stay under 175,000 and 14,000 bytes.

**Vercel** has its own request body limit, 4.5 MB by default according to [its limits page](https://vercel.com/docs/functions/limitations) (read 2026-12-01), and answers 413 `FUNCTION_PAYLOAD_TOO_LARGE` before the app runs. So on Vercel, a body over the platform limit is refused even though it is under the app's analyze cap. Ordinary log text encodes to much less than that; a file full of control characters might not. For a 413 or 429 that carries no app error message, the browser shows its own plain message and keeps the open investigation. None of this has been tested on a Vercel deployment.

## Security safeguards

- **Server-side API key**: `/api/brief` reads `process.env.GEMINI_API_KEY` only on the server and never logs or returns secrets.
- **Redacted, untrusted evidence boundary**: Pattern-based redaction covers common password, token and secret parameters, Bearer and Basic credentials and plain email addresses, and removes control characters and prompt delimiters. Upload content is delimited as untrusted in both prompts. This lowers, but does not remove, the risk of leaks and prompt injection.
- **Statement checks**: AI brief statements that cite unknown event IDs or fail another pattern check are dropped. If nothing passes, the local summary is shown. Meaning is not verified.
- **Independent verdicts**: Detection priority and analyst status/disposition are never altered by LLM output.
- **Input validation & safe exports**: `/api/analyze`, `/api/brief`, `/api/playbook`, and `/api/investigations` validate payload types and bounds; CSV cells neutralize formula prefixes; containment commands are strictly allowlisted.
- **Request limits and body caps**: see [Request limits](#request-limits).
