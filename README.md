# LogSentinel AI: Autonomous SOC Log Analyzer & Incident Responder

A web dashboard that reads Apache and SSH logs, flags attacks with a hybrid rule and anomaly engine, explains every verdict, and drafts a MITRE ATT&CK incident playbook for each flagged event. It also scores live log lines posted to a webhook endpoint in real time.

Capstone project for the AICTE–EduSkills "AI in Cyber Security" Virtual Internship (June–August 2026), reviewed at Vasireddy Venkatadri Institute of Technology (VVIT).

Author: Shaik Mahammad Shariff
Repository: https://github.com/skmdshariff143-ai/logsentinel-ai

Live demo: https://logsentinel-ai.vercel.app/
Screenshots: TODO (add images of the five dashboard tabs).

## Problem statement

A SOC analyst facing raw web and SSH logs has two bad options. Pure signature tools miss behavior that spans many lines, such as slow password guessing. Pure LLM tools are slow, cost money per line, give different answers on different runs, and can be steered by text an attacker puts into a log line.

LogSentinel AI splits the job. Deterministic code decides what is an attack. An LLM, if you configure one, only writes the response playbook for events that are already flagged. With no API key at all, a built-in offline MITRE playbook takes over, so the tool still works.

## Features

- Hybrid detection: a rule engine (signatures plus per-IP behavior) and a statistical anomaly engine score every line, then a fusion step combines them into a 0 to 100 risk score and a severity.
- Explainable scoring: every alert shows the rule IDs that matched, their confidence, the anomaly triggers, and the raw feature values (entropy, burst rate, error ratio, unique endpoint ratio, length z-score).
- MITRE ATT&CK playbooks: for a flagged event the server asks Gemini or Groq (free tiers) for a JSON playbook. If no key is set, the provider fails, or the output fails validation, it falls back to an offline playbook mapped to ATT&CK techniques.
- Real-time ingestion: `POST /api/ingest` accepts one or many log lines from any shell, agent or webhook and runs the same hybrid pipeline. The Live Stream tab shows a simulated feed and any webhook events as they arrive (see [Live ingestion](#live-ingestion)).
- Benign high-entropy suppression: JWTs, UUIDs, OAuth parameters and hashed static assets no longer inflate the anomaly score, while the rules still read the original path (see [Benign high-entropy suppression](#benign-high-entropy-suppression)).
- Five dashboard tabs: Threat Overview, Incident Triage & AI Playbooks, Model Evaluation, Scan History & Reports, Live Stream.
- Reports: PDF incident report (jsPDF) and CSV export of flagged events.
- History: scans are saved to Supabase if configured, otherwise to browser localStorage (last 20 scans, top 300 flagged events each).
- Three demo presets (Clean Apache, Web Attack Simulation, SSH Brute-Force) and drag-and-drop upload of `.log` or `.txt` files.
- Works with zero environment variables.

## Architecture

```mermaid
flowchart LR
  U["Upload or preset"] --> A["POST /api/analyze"]
  W["Webhook or live feed"] --> I["POST /api/ingest"]
  A --> P["Parser"]
  I --> P
  P --> R["Rule engine"]
  P --> N["Anomaly engine"]
  R --> F["Fusion"]
  N --> F
  F --> D["Dashboard"]
  D -->|flagged event| L["POST /api/playbook"]
  L --> M["Gemini / Groq / offline MITRE"]
  M --> C["Command filter"]
  C --> T["Triage panel"]
  D --> H["History: Supabase or localStorage"]
  H --> X["PDF / CSV reports"]
  I --> S["Ingest store: Supabase or memory"]
  S -->|"GET /api/ingest"| D
```

The full design, with rule IDs, thresholds, formulas and a sequence diagram of the fallback path, is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Viva preparation notes are in [docs/VIVA_QA.md](docs/VIVA_QA.md).

## Live ingestion

`POST /api/ingest` runs the same parser, rule engine, anomaly engine and fusion as `/api/analyze`, and returns the scored events with the server-side processing time (`latencyMs`).

```bash
# one SQL injection line
curl -X POST https://logsentinel-ai.vercel.app/api/ingest \
  -H "Content-Type: application/json" \
  -d '{"logLine": "203.0.113.66 - - [28/Nov/2026:19:35:27 +0530] \"GET /products?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1\" 200 512 \"-\" \"sqlmap/1.8\""}'
```

```powershell
# a batch of SSH lines (add more failed-password lines from one IP to trigger Brute Force)
Invoke-RestMethod -Method Post -Uri 'https://logsentinel-ai.vercel.app/api/ingest' -ContentType 'application/json' -Body '{"logLine": ["Nov 28 19:35:27 web01 sshd[4242]: Failed password for root from 198.51.100.23 port 52000 ssh2"]}'
```

Request rules:

- Body is `{"logLine": "one log line"}` or `{"logLine": ["line one", "line two"]}`; `logLines` is accepted as an alias. At most 500 lines per request and 8,000 characters per line (HTTP 413 above that). Invalid JSON or a wrong type returns 400.
- Lines in one request are analysed together, so per-IP context is kept inside the batch. Six failed SSH logins from one IP sent in a single array are flagged as Brute Force. Sent as six separate requests, they are six unrelated single lines.
- `GET /api/ingest?since=<seq>` returns events stored after that sequence number, with `limit` (1 to 500, default 100). `since=latest` returns only the current cursor, so a new client starts from now.
- If `INGEST_TOKEN` is set, both POST and GET need the header `x-ingest-token: <token>` (compared in constant time) and return 401 otherwise. CORS is open (`access-control-allow-origin: *`) so webhooks can call it from anywhere.

Measured locally (POST `latencyMs`, server side, one run each): a single SQL injection line scored Critical in 0.39 ms, and a 6-line SSH batch scored Critical Brute Force in 0.98 ms. Both curl requests appeared in the dashboard's live feed within one 2 second poll.

Storage and its limits:

- With `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY` set, events go to the Supabase table `ingest_events`. Without them, events go to an in-memory ring buffer of the last 500 events. If a Supabase call fails, the route falls back to memory.
- Memory mode is reliable on a local `npm run dev` server. On Vercel, each serverless instance has its own memory, so a POST and the dashboard's next poll can land on different instances. Cross-terminal webhook delivery on the live site is therefore reliable only when Supabase is configured. Without Supabase it is best-effort.
- The scored result is returned in the POST response either way. Only the live feed replay depends on storage.

The Live Stream tab has a Start/Pause Live Feed button that posts mixed Apache and SSH traffic at about 1 to 2 events per second, four live KPIs, a 60 second timeline, a live alert feed (events that came in through the webhook carry a Webhook badge), copyable curl and PowerShell snippets, and a "Fire test attack now" button. An optional ingest token can be typed into the tab; it is kept in that tab's sessionStorage.

## Benign high-entropy suppression

Before the anomaly engine computes entropy and the length z-score, it replaces known benign tokens in the payload with a fixed placeholder: JWTs, UUIDs, the values of OAuth and session parameters (`code`, `state`, `token`, `access_token`, `id_token`, `refresh_token`, `nonce`, `session_state`, `sid`, `v`), `/_next/static/` paths and hashed static asset file names. The rule engine still reads the original path, so an attack hidden inside such a parameter (for example a SQL injection in `state=`) is still matched by Layer 1.

Fusion adds a second guard. If the anomaly score comes only from entropy and length, it is capped at `UNCORROBORATED_CAP = 19`, which is Benign. Only burst rate, error ratio or enumeration evidence keeps the normal cap of 64. When a discount applied, the alert shows the trigger "Benign high-entropy token discounted (...)" listing the token kinds.

Trade-off: this also removes the anomaly-only safety net for high-entropy payloads that have no rule signature, for example encoded shellcode placed inside one of these parameters. Such a request now stays Benign unless a rule matches or the source IP also shows burst or error behavior.

Engineering note: the first version of the new token regex was found quadratic in code review (long runs of `-`). It now uses bounded quantifiers (`{6,64}`, bounded JWT segments) and an extension prefilter that skips the hash scan unless the path ends in an asset extension. Adversarial 40-line inputs run in about 140 ms or less.

## Benchmark

Measured by `npm run evaluate`, which writes `src/data/eval-metrics.json`. Dataset: 3,450 synthetic log lines (1,112 attack, 2,338 benign) in Apache and SSH formats, including about 212 benign high-entropy hard negatives and 32 attacks hidden in token parameters. A line counts as detected when it is flagged as a threat, whether or not the category label matches.

| Metric | Hybrid |
|---|---|
| Precision | 1.0 |
| Recall | 0.9056 |
| F1 | 0.9504 |
| False positive rate | 0 |
| Accuracy | 0.9696 |
| Confusion matrix | TP 1007, FP 0, TN 2338, FN 105 |

Latency (full parse and detect pipeline, mean and p95 of 20 runs after 3 warm-ups, on the author's machine): about 13.88 ms per 1,000 lines (up from the previous run because of the extra token normalisation). The full 3,450-line run averages 47.87 ms, with p95 at 55.96 ms.

Recall per attack category:

| Category | Detected / lines | Recall |
|---|---|---|
| Path Traversal | 75 / 75 | 1.0 |
| Cross-Site Scripting | 99 / 99 | 1.0 |
| Credential Stuffing | 158 / 158 | 1.0 |
| Brute Force | 362 / 380 | 0.9526 |
| Command Injection | 71 / 82 | 0.8659 |
| Vulnerability Scanner | 153 / 192 | 0.7969 |
| SQL Injection | 89 / 126 | 0.7063 |

Ablation (which layer does the work):

| Mode | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| Hybrid | 1.0 | 0.9056 | 0.9504 | 0 |
| Rules only | 1.0 | 0.9056 | 0.9504 | 0 |
| Anomaly only | 1.0 | 0.0063 | 0.0125 | 0 |

### How to read these numbers

These figures come from a synthetic dataset, and the same author wrote the dataset generator (`scripts/eval-data.ts`) and the rules, so they share assumptions. Treat the results as a regression check, not as a claim about real traffic.

- The dataset includes variants that signature rules are expected to miss (slow-and-low scans and password guessing, blind boolean SQL injection, obfuscated payloads). The 105 missed lines have not been broken down by cause yet (TODO); SQL injection has the lowest recall.
- One precision guard was added after the first run: the SSH overall-failure rule now ignores IPs with many successful logins, because benign users sharing a NAT address had triggered false positives. The reported precision is the post-fix value.
- Hybrid equals rules-only on this data. The anomaly layer alone catches almost nothing (recall 0.0063), so it adds explainability and a capped Medium-severity safety net, with no measured lift here.
- The new hard negatives (OAuth callbacks, JWT and UUID paths, hashed assets) and the 32 hidden attacks (all 32 detected) show no metric change on this benchmark. The previous engine scored the new benign lines the same way, because single requests never crossed the threat threshold on entropy alone. The suppression hardens explainability and guards against regressions; it did not produce measured lift.
- Expect real-world precision and recall to be lower.

## Tech stack

- Next.js 16 (App Router, API routes on the Node runtime), React 19, TypeScript
- Tailwind CSS 4, Recharts, lucide-react
- `@google/genai` (Gemini) and `groq-sdk` (Groq) for optional playbook generation
- `@supabase/supabase-js` for optional history storage
- jsPDF and jspdf-autotable for PDF reports
- Vitest for tests, tsx for scripts

## Project structure

```
logsentinel-ai/
├── docs/
│   ├── ARCHITECTURE.md        design, diagrams, formulas
│   └── VIVA_QA.md             viva questions and answers
├── public/samples/            demo logs (clean Apache, web attacks, SSH brute force)
├── scripts/
│   ├── eval-data.ts           labeled synthetic benchmark generator
│   ├── evaluate.ts            runs the benchmark, writes src/data/eval-metrics.json
│   ├── generate-samples.ts    writes the demo logs into public/samples
│   └── loggen.ts              shared log-line helpers and seeded RNG
├── src/
│   ├── app/
│   │   ├── api/analyze/       POST: run detection on uploaded text
│   │   ├── api/playbook/      POST: build a playbook for one flagged event
│   │   ├── api/health/        GET: status and which provider keys are set
│   │   ├── api/ingest/        POST: score pasted or webhook log lines; GET: live feed
│   │   ├── layout.tsx, page.tsx, globals.css
│   ├── components/
│   │   ├── dashboard/         Dashboard, Header, InputBar, KpiRow, ApiKeyModal
│   │   ├── charts/            Threat Overview charts
│   │   ├── triage/            TriageTab, DetailDrawer
│   │   ├── eval/              EvalTab (reads eval-metrics.json)
│   │   ├── live/              LiveStreamTab, LiveAlertFeed, TestAttackBox
│   │   └── history/           HistoryTab
│   ├── data/eval-metrics.json benchmark output
│   └── lib/
│       ├── detection/         parser, ruleEngine, anomalyEngine, fusion, types
│       ├── playbook/          offline MITRE playbooks, LLM client and command filter
│       ├── ingest/            ingest store (Supabase or in-memory ring buffer) and types
│       ├── storage/           history.ts, schema.sql
│       ├── report/            pdf.ts, csv.ts
│       └── client/            browser helpers (api, apikey, theme, liveApi, liveTraffic, curlSnippets)
├── .env.example
└── package.json
```

Tests live next to the code: in `__tests__` folders under `src/lib/detection`, `src/lib/playbook` and `src/app/api`, and as `*.test.ts` files beside the helpers in `src/lib/client` and `src/lib/report`.

## Local setup

Requires Node.js 20.9 or newer (the minimum for Next.js 16) and npm.

```bash
npm install
npm run dev          # http://localhost:3000
npm test             # vitest
npm run evaluate     # re-runs the benchmark, rewrites src/data/eval-metrics.json
npx tsx scripts/generate-samples.ts   # regenerate the demo logs in public/samples
```

Test result at the time of writing: 14 test files, 252 tests passed (`npm test`, under 1 s).

Optional: copy `.env.example` to `.env.local` and fill in the values you want. Nothing is required to run.

## Free API keys

The app runs without any key. Keys only upgrade the playbook text from the built-in offline version to an LLM-written one.

1. Gemini: create a key in Google AI Studio (https://aistudio.google.com/apikey) and set `GEMINI_API_KEY`.
2. Groq: create a key at https://console.groq.com and set `GROQ_API_KEY`.
3. Optional model overrides: `GEMINI_MODEL` (default `gemini-2.5-flash`) and `GROQ_MODEL` (default `llama-3.3-70b-versatile`).
4. Alternatively, paste a key into the dashboard's API key dialog. It stays in that tab's sessionStorage and is sent only with playbook requests. Keys starting with `gsk_` are treated as Groq keys; any other pasted key is treated as Gemini.

Free-tier limits and model availability change over time, so check each provider's current terms. When a provider returns a rate-limit or auth error, the app shows the offline playbook and records the reason.

### Optional Supabase history and live feed

1. Create a free project at https://supabase.com.
2. Run `src/lib/storage/schema.sql` in the SQL editor. It creates a `scans` table for history and an `ingest_events` table for the live feed, both with row level security enabled.
3. Set `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY`.

Warning: the policies in `schema.sql` are demo grade. They let anyone holding the anon key (which the browser can read) select, insert and delete every `scans` row, and select and insert every `ingest_events` row, with no per-user check. Do not store real logs there until you add authentication and tighten the policies. Without these variables the app uses localStorage, and it also falls back to localStorage if a Supabase call fails.

## Deploy to Vercel

1. Push the repository to GitHub.
2. In Vercel, choose Add New Project and import the GitHub repository. The framework is detected as Next.js.
3. Under Environment Variables, add `GEMINI_API_KEY` or `GROQ_API_KEY` (optional). Add the two Supabase variables if webhook events must be visible across serverless instances, and `INGEST_TOKEN` to protect `/api/ingest`.
4. Click Deploy.

With zero environment variables the deployment still works and serves the offline playbook. The live deployment runs this way: `/api/health` reports no Gemini or Groq key, so it serves the offline MITRE playbook.

## Security notes

- LLM key handling: a key pasted in the UI lives only in sessionStorage and travels in the `x-llm-api-key` request header to `/api/playbook`. The route does not log or return it. Server-side keys come from environment variables.
- Command allowlist: model-written containment commands are kept only if the binary is `ufw`, `iptables`, `ip6tables`, `fail2ban-client`, `nginx`, or the exact `systemctl reload nginx`. Shell metacharacters, destructive verbs (flush, delete, allow, stop and similar) and any IP other than the validated one are rejected. If nothing survives, the offline commands are used.
- IP validation: the source IP must be a valid IPv4 or IPv6 literal, otherwise the placeholder `<ATTACKER_IP>` is used. It cannot reach a command or prompt in any other form.
- Prompt-injection handling: log fields go into the prompt inside a `<<<LOG_DATA ... LOG_DATA>>>` block that is labeled untrusted, control characters and the delimiters are stripped, and field lengths are capped. The model also never decides the verdict. Category and severity in the final playbook are overwritten with the values from the detection engine.
- Response validation: the model's JSON is schema-checked and length-capped before use.
- CSV formula-injection guard: cells starting with `=`, `+`, `-`, `@`, tab or carriage return get a leading single quote.
- Ingest endpoint: `INGEST_TOKEN` (optional) gates POST and GET with the `x-ingest-token` header, compared in constant time. Requests are limited to 500 lines and 8,000 characters per line. CORS is open on purpose so webhooks work, so set a token on any public deployment that should not accept arbitrary events.
- Input limits: `/api/analyze` rejects bodies over 2,000,000 characters or 20,000 lines (HTTP 413); the UI rejects files over 2 MB and anything but `.log` or `.txt`.

## Limitations and future work

Limitations:

- The benchmark is synthetic and self-authored (see above). No real-world or public dataset such as a published honeypot log has been evaluated.
- Only Apache access logs and SSH auth logs are parsed. Other lines are marked unknown.
- Per-IP behavior is computed only within one upload or one ingest request (batch). There is no sliding-window state across requests.
- Without Supabase, the ingest feed is a 500-event in-memory buffer that is best-effort on serverless hosts such as Vercel.
- The benign-token suppression removes the anomaly-only safety net for non-signature high-entropy payloads inside the suppressed parameters (see above).
- `/api/analyze` and `/api/playbook` have no authentication or rate limiting, and `/api/ingest` has none unless `INGEST_TOKEN` is set. On a public deployment with a server-side key, visitors can spend your free-tier quota.
- The Supabase policies are demo grade (see above).
- The containment commands are suggestions for an analyst to review. Nothing is executed by the app.

Future work (not implemented):

- Evaluate on public labeled log datasets and break down the 105 missed lines by cause.
- More formats (nginx, auth.log variants, Windows events), and syslog or Kafka streaming with sliding-window per-IP state in a shared store (webhook ingestion is implemented; continuous streaming is not).
- Sigma rule support and persistent SIEM integration.
- Per-user authentication, row-level security per user, and rate limiting.
- Forward alerts to a ticketing or chat system.
