# LogSentinel AI: Autonomous SOC Log Analyzer & Incident Responder

A web dashboard that reads Apache and SSH logs, flags attacks with a hybrid rule and anomaly engine, explains every verdict, and drafts a MITRE ATT&CK incident playbook for each flagged event.

Capstone project for the AICTE–EduSkills "AI in Cyber Security" Virtual Internship (June–August 2026), reviewed at Vasireddy Venkatadri Institute of Technology (VVIT).

Author: Shaik Mahammad Shariff
Repository: https://github.com/skmdshariff143-ai/logsentinel-ai

Live demo: TODO (no deployment URL exists yet; add it after the Vercel deploy below).
Screenshots: TODO (add images of the four dashboard tabs).

## Problem statement

A SOC analyst facing raw web and SSH logs has two bad options. Pure signature tools miss behavior that spans many lines, such as slow password guessing. Pure LLM tools are slow, cost money per line, give different answers on different runs, and can be steered by text an attacker puts into a log line.

LogSentinel AI splits the job. Deterministic code decides what is an attack. An LLM, if you configure one, only writes the response playbook for events that are already flagged. With no API key at all, a built-in offline MITRE playbook takes over, so the tool still works.

## Features

- Hybrid detection: a rule engine (signatures plus per-IP behavior) and a statistical anomaly engine score every line, then a fusion step combines them into a 0 to 100 risk score and a severity.
- Explainable scoring: every alert shows the rule IDs that matched, their confidence, the anomaly triggers, and the raw feature values (entropy, burst rate, error ratio, unique endpoint ratio, length z-score).
- MITRE ATT&CK playbooks: for a flagged event the server asks Gemini or Groq (free tiers) for a JSON playbook. If no key is set, the provider fails, or the output fails validation, it falls back to an offline playbook mapped to ATT&CK techniques.
- Four dashboard tabs: Threat Overview, Incident Triage & AI Playbooks, Model Evaluation, Scan History & Reports.
- Reports: PDF incident report (jsPDF) and CSV export of flagged events.
- History: scans are saved to Supabase if configured, otherwise to browser localStorage (last 20 scans, top 300 flagged events each).
- Three demo presets (Clean Apache, Web Attack Simulation, SSH Brute-Force) and drag-and-drop upload of `.log` or `.txt` files.
- Works with zero environment variables.

## Architecture

```mermaid
flowchart LR
  U["Upload or preset"] --> A["POST /api/analyze"]
  A --> P["Parser"]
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
```

The full design, with rule IDs, thresholds, formulas and a sequence diagram of the fallback path, is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Viva preparation notes are in [docs/VIVA_QA.md](docs/VIVA_QA.md).

## Benchmark

Measured by `npm run evaluate`, which writes `src/data/eval-metrics.json`. Dataset: 3,238 synthetic log lines (1,080 attack, 2,158 benign) in Apache and SSH formats. A line counts as detected when it is flagged as a threat, whether or not the category label matches.

| Metric | Hybrid |
|---|---|
| Precision | 1.0 |
| Recall | 0.9028 |
| F1 | 0.9489 |
| False positive rate | 0 |
| Accuracy | 0.9676 |
| Confusion matrix | TP 975, FP 0, TN 2158, FN 105 |

Latency (full parse and detect pipeline, mean and p95 of 20 runs after 3 warm-ups, on the author's machine): about 23.7 ms per 1,000 lines. The full 3,238-line run averages 76.7 ms, with p95 at 90.3 ms.

Recall per attack category:

| Category | Detected / lines | Recall |
|---|---|---|
| Path Traversal | 70 / 70 | 1.0 |
| Cross-Site Scripting | 90 / 90 | 1.0 |
| Credential Stuffing | 158 / 158 | 1.0 |
| Brute Force | 362 / 380 | 0.9526 |
| Command Injection | 59 / 70 | 0.8429 |
| Vulnerability Scanner | 153 / 192 | 0.7969 |
| SQL Injection | 83 / 120 | 0.6917 |

Ablation (which layer does the work):

| Mode | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| Hybrid | 1.0 | 0.9028 | 0.9489 | 0 |
| Rules only | 1.0 | 0.9028 | 0.9489 | 0 |
| Anomaly only | 1.0 | 0.0065 | 0.0129 | 0 |

### How to read these numbers

These figures come from a synthetic dataset, and the same author wrote the dataset generator (`scripts/eval-data.ts`) and the rules, so they share assumptions. Treat the results as a regression check, not as a claim about real traffic.

- The dataset includes variants that signature rules are expected to miss (slow-and-low scans and password guessing, blind boolean SQL injection, obfuscated payloads). The 105 missed lines have not been broken down by cause yet (TODO); SQL injection has the lowest recall.
- One precision guard was added after the first run: the SSH overall-failure rule now ignores IPs with many successful logins, because benign users sharing a NAT address had triggered false positives. The reported precision is the post-fix value.
- Hybrid equals rules-only on this data. The anomaly layer alone catches almost nothing (recall 0.0065), so it adds explainability and a capped Medium-severity safety net, with no measured lift here.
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
│   │   ├── layout.tsx, page.tsx, globals.css
│   ├── components/
│   │   ├── dashboard/         Dashboard, Header, InputBar, KpiRow, ApiKeyModal
│   │   ├── charts/            Threat Overview charts
│   │   ├── triage/            TriageTab, DetailDrawer
│   │   ├── eval/              EvalTab (reads eval-metrics.json)
│   │   └── history/           HistoryTab
│   ├── data/eval-metrics.json benchmark output
│   └── lib/
│       ├── detection/         parser, ruleEngine, anomalyEngine, fusion, types
│       ├── playbook/          offline MITRE playbooks, LLM client and command filter
│       ├── storage/           history.ts, schema.sql
│       ├── report/            pdf.ts, csv.ts
│       └── client/            browser helpers (api, apikey, theme)
├── .env.example
└── package.json
```

Tests live next to the code in `__tests__` folders under `src/lib/detection`, `src/lib/playbook` and `src/app/api`.

## Local setup

Requires Node.js 20.9 or newer (the minimum for Next.js 16) and npm.

```bash
npm install
npm run dev          # http://localhost:3000
npm test             # vitest
npm run evaluate     # re-runs the benchmark, rewrites src/data/eval-metrics.json
npx tsx scripts/generate-samples.ts   # regenerate the demo logs in public/samples
```

Test result at the time of writing: 8 test files, 182 tests passed (`npm test`, about 1.5 s).

Optional: copy `.env.example` to `.env.local` and fill in the values you want. Nothing is required to run.

## Free API keys

The app runs without any key. Keys only upgrade the playbook text from the built-in offline version to an LLM-written one.

1. Gemini: create a key in Google AI Studio (https://aistudio.google.com/apikey) and set `GEMINI_API_KEY`.
2. Groq: create a key at https://console.groq.com and set `GROQ_API_KEY`.
3. Optional model overrides: `GEMINI_MODEL` (default `gemini-2.5-flash`) and `GROQ_MODEL` (default `llama-3.3-70b-versatile`).
4. Alternatively, paste a key into the dashboard's API key dialog. It stays in that tab's sessionStorage and is sent only with playbook requests. Keys starting with `gsk_` are treated as Groq keys; any other pasted key is treated as Gemini.

Free-tier limits and model availability change over time, so check each provider's current terms. When a provider returns a rate-limit or auth error, the app shows the offline playbook and records the reason.

### Optional Supabase history

1. Create a free project at https://supabase.com.
2. Run `src/lib/storage/schema.sql` in the SQL editor. It creates a `scans` table with row level security enabled.
3. Set `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY`.

Warning: the policies in `schema.sql` are demo grade. They let anyone holding the anon key (which the browser can read) select, insert and delete every row, with no per-user check. Do not store real logs there until you add authentication and tighten the policies. Without these variables the app uses localStorage, and it also falls back to localStorage if a Supabase call fails.

## Deploy to Vercel

1. Push the repository to GitHub.
2. In Vercel, choose Add New Project and import the GitHub repository. The framework is detected as Next.js.
3. Under Environment Variables, add `GEMINI_API_KEY` or `GROQ_API_KEY` (optional).
4. Click Deploy.

With zero environment variables the deployment still works and serves the offline playbook. TODO: the deployment itself has not been performed or verified.

## Security notes

- LLM key handling: a key pasted in the UI lives only in sessionStorage and travels in the `x-llm-api-key` request header to `/api/playbook`. The route does not log or return it. Server-side keys come from environment variables.
- Command allowlist: model-written containment commands are kept only if the binary is `ufw`, `iptables`, `ip6tables`, `fail2ban-client`, `nginx`, or the exact `systemctl reload nginx`. Shell metacharacters, destructive verbs (flush, delete, allow, stop and similar) and any IP other than the validated one are rejected. If nothing survives, the offline commands are used.
- IP validation: the source IP must be a valid IPv4 or IPv6 literal, otherwise the placeholder `<ATTACKER_IP>` is used. It cannot reach a command or prompt in any other form.
- Prompt-injection handling: log fields go into the prompt inside a `<<<LOG_DATA ... LOG_DATA>>>` block that is labeled untrusted, control characters and the delimiters are stripped, and field lengths are capped. The model also never decides the verdict. Category and severity in the final playbook are overwritten with the values from the detection engine.
- Response validation: the model's JSON is schema-checked and length-capped before use.
- CSV formula-injection guard: cells starting with `=`, `+`, `-`, `@`, tab or carriage return get a leading single quote.
- Input limits: `/api/analyze` rejects bodies over 2,000,000 characters or 20,000 lines (HTTP 413); the UI rejects files over 2 MB and anything but `.log` or `.txt`.

## Limitations and future work

Limitations:

- The benchmark is synthetic and self-authored (see above). No real-world or public dataset such as a published honeypot log has been evaluated.
- Only Apache access logs and SSH auth logs are parsed. Other lines are marked unknown.
- Detection is per upload: there is no streaming, and per-IP behavior is computed only within the uploaded file.
- `/api/analyze` and `/api/playbook` have no authentication or rate limiting. On a public deployment with a server-side key, visitors can spend your free-tier quota.
- The Supabase policies are demo grade (see above).
- The containment commands are suggestions for an analyst to review. Nothing is executed by the app.

Future work (not implemented):

- Evaluate on public labeled log datasets and break down the 105 missed lines by cause.
- More formats (nginx, auth.log variants, Windows events) and a streaming ingest path.
- Per-user authentication, row-level security per user, and rate limiting.
- Export to a SIEM format and forward alerts to a ticketing or chat system.
