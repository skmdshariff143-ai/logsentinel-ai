# LogSentinel AI

An open-source SOC log analyzer and incident responder. It finds attacks in Apache, Nginx, SSH and JSON application logs with deterministic rules, scores them in milliseconds, and drafts a MITRE ATT&CK response playbook for each flagged event.

- Live app: https://logsentinel-ai.vercel.app/
- Repository: https://github.com/skmdshariff143-ai/logsentinel-ai

Built for developers, DevOps engineers and security analysts who need to triage raw logs without standing up a SIEM.

Maintained by Shaik Mahammad Shariff

## Why

Alert fatigue is the usual failure of log tooling: too many weak signals, no reason attached to any of them. LogSentinel AI takes a different split.

- Deterministic detection decides what is an attack. Rules and a statistical anomaly layer score every line in milliseconds (about 12 ms per 1,000 lines on the benchmark machine), give the same verdict on every run, and list the rule IDs and features behind each alert.
- An LLM is used only to write the response playbook for an event that is already flagged. Log text never changes a verdict.
- It works offline. With no API key, a built-in MITRE ATT&CK playbook is used, and the whole app runs with zero environment variables.

## Features

- Hybrid detection: a rule engine (signatures plus per-IP behavior) and an anomaly engine are fused into a 0 to 100 risk score and a severity.
- Explainable alerts: matched rule IDs, confidence, anomaly triggers and raw feature values (entropy, burst rate, error ratio, unique endpoint ratio, length z-score).
- Four log formats: Apache/Nginx combined, Linux sshd auth logs, and JSON lines from Vercel, Docker, Pino/Winston and AWS CloudWatch.
- Detections for SQL injection, XSS, path traversal, command injection, SSRF, JWT abuse, brute force, credential stuffing and vulnerability scanning.
- MITRE ATT&CK playbooks from Gemini or Groq, with an offline fallback.
- Defense exports: nginx deny list, ufw/iptables script and a Sigma rule generated from your scan.
- Custom detection rules that run only in your browser.
- Webhook ingestion at `POST /api/ingest` with a live feed tab.
- PDF incident report, CSV export and scan history.
- Everyday Threat Inspector: paste a suspicious link, email, text message or copy-pasted command and get a Safe, Suspicious or Dangerous verdict with plain-English reasons, offline.
- Six dashboard tabs: Threat Overview, Incident Triage and AI Playbooks, Model Evaluation, Scan History and Reports, Live Stream, Threat Inspector.

## Everyday Threat Inspector

The Threat Inspector tab is for people who are not security staff. Paste a suspicious URL, an email, SMS or chat message, or a command a web page told you to copy and run (the "ClickFix" trick), and check it before you trust it. The result is a verdict, the red flags behind it, and what to do next.

- Modes: Auto, URL, Message, Command. Auto picks the mode from the text.
- Four one-click examples: Safe Link, Fake Invoice Phishing Email, Credential-Harvesting URL, Malicious Copy-Paste Command (ClickFix).
- Deterministic offline heuristics. A URL is never fetched or resolved, and nothing you paste is opened or run.

What each mode checks:

| Mode | Main checks |
|---|---|
| URL | IP-address and encoded-IP hosts; punycode and mixed-script hosts; brand lookalikes (confusable-character skeleton plus bounded edit distance, with an allowlist of official domains); a decoy brand in the subdomain; risky TLDs; credential paths such as login and reset-MFA; link shorteners; `@` userinfo tricks; open redirects; non-http schemes; login pages on free hosting |
| Message | urgency and threats; payment, invoice, gift-card and wire-transfer pressure; delivery and customs-fee lures; callback phone-number lures; one-time-code and MFA requests; impersonation; attachment lures; From and Reply-To mismatch; every URL embedded in the text |
| Command | pipe-to-shell (Dangerous, or Suspicious when the host is a known vendor installer); encoded PowerShell, which is decoded and inspected again; hidden-window and bypass flags; mshta, certutil, bitsadmin, rundll32, regsvr32; destructive commands; persistence; Defender tampering; ClickFix lure text |

Result fields:

| Field | Meaning |
|---|---|
| `verdict` | `Safe`, `Suspicious` or `Dangerous`: a score of 70 or more is Dangerous, 30 to 69 is Suspicious, below 30 is Safe |
| `riskScore` | 0 to 100 |
| `threatCategory` | for example Credential Phishing URL, Invoice / Payment Fraud, ClickFix Malicious Command, or Benign |
| `redFlags` | list of `{title, evidence, plainEnglishWhy, severity}` |
| `whatToDoNow`, `howToPreventNextTime` | plain-language next steps |
| `latencyMs`, `engine` | processing time and `offline`, `gemini` or `groq` |

Safe means no known red flags were found. It is not a guarantee.

### API: `POST /api/inspect`

Body: `{"input": "...", "mode": "auto", "explainWithAI": false, "provider": "auto"}`. Only `input` is required (at most 20,000 characters; empty input returns 400, longer input 413). `mode` is `auto`, `url`, `message` or `command`. `provider` is `auto`, `gemini` or `groq`. An optional `x-llm-api-key` header is used only when `explainWithAI` is true.

```bash
curl -X POST https://logsentinel-ai.vercel.app/api/inspect   -H "Content-Type: application/json"   -d '{"input": "http://login.microsoftonline.com.secure-verify-account.top/reset-mfa?user=jane.doe%40example.com", "mode": "url"}'
```

The example URL is never contacted; it scores Dangerous (100) as a credential-phishing link.

### Optional AI explanations

Off by default for every check. The "Explain with AI" box appears only when a provider key is configured (a server key or a key pasted in the dashboard). When ticked, the pasted text (cut to 2,000 characters and delimited as untrusted data) is sent to Gemini or Groq. The model can only reword the plain-English text. The verdict, score, category and red flags always come from the local checks, and any provider error falls back to the offline explanation with a `fallbackReason`.

### Measured behavior

- Linear-time scanning: adversarial 20,000-character inputs took 1.5 ms or less locally.
- The four examples score Safe 0, Dangerous 100, Dangerous 85 and Dangerous 100. `login.microsoftonline.com` and `accounts.google.com` score Safe.
- Limits: the checks are heuristics with English-centric phrase lists, and there are no reputation or threat-intelligence lookups, by design. The registrable domain is found with a heuristic, not the full public suffix list. Some lures score only Suspicious (a CEO gift-card request scored 31), so verify through a channel you already trust even when the verdict is not Dangerous.

## Supported log formats

| Format | Example sources | Fields read |
|---|---|---|
| Apache/Nginx combined | Apache httpd, Nginx default `combined` format | client IP, timestamp, method, path, protocol, status, bytes, referrer, user agent |
| Linux sshd auth | `/var/log/auth.log`, `/var/log/secure` | event (failed password, invalid user, accepted, disconnect), username, IP, port |
| JSON lines | Vercel, Docker, Pino/Winston, AWS CloudWatch | see aliases below |

SSH lines carry no year, so the current year is assumed. Lines that match no format are marked `unknown` and are not flagged by the rules.

JSON field aliases read by the parser (matched case-sensitively on the event, and on nested `req`, `request`, `http`, `httpRequest` and `context` objects and their headers):

| Value | Accepted keys |
|---|---|
| Timestamp | `timestamp`, `time`, `@timestamp`, `ts`, `date` (ISO strings, epoch seconds or milliseconds) |
| Client IP | `ip`, `clientIp`, `client_ip`, `remoteAddr`, `remote_addr`, `remoteAddress`, `remoteIp`, `sourceIp`, `sourceIPAddress`, `x-forwarded-for` (first address; `::ffff:` prefix and port stripped) |
| Method | `method`, `requestMethod` |
| Path | `path`, `url`, `uri`, `originalUrl`, `requestUri`, `requestUrl` (full URLs are reduced to path and query) |
| Status | `status`, `statusCode`, `status_code`, also inside `res` or `response` |
| Bytes | `bytes`, `size`, `contentLength`, `content_length`, also inside `res` or `response` |
| User agent | `userAgent`, `user_agent`, `ua`, `user-agent` |
| User | `user`, `username`, `userId`, `email` (an object yields its email, username, name or id) |
| Message | `message`, `msg`, `error`, `err.message` |
| Level | `level` (Pino numeric levels 10 to 60 are mapped to names) |
| Wrapped lines | Docker `log` and CloudWatch `@message` are unwrapped and parsed as a line of their own (JSON or plain text), up to two levels deep |

## Detections

| Category | Example rule IDs | What they match | MITRE ATT&CK |
|---|---|---|---|
| SQL Injection | SQLI-001 to 008 | UNION SELECT, tautologies, time-based blind, schema enumeration, stacked queries | T1190 |
| Cross-Site Scripting | XSS-001 to 006 | script tags, `javascript:` URIs, event handlers, cookie access | T1190 |
| Path Traversal | PT-001 to 005 | `../`, sensitive unix and Windows files, null byte, `php://` and `file://` wrappers | T1190 |
| Command Injection | CMD-001 to 005 | shell metacharacters plus a command, backticks, `$(...)`, reverse shells, Shellshock, JNDI | T1190 (follow-on T1059) |
| SSRF | SSRF-001 to 004 | URL parameters pointing at cloud metadata hosts, loopback or private addresses, `gopher://` and `dict://`, decimal/hex/octal-encoded internal IPs | T1190 |
| JWT Abuse | JWT-001 to 003 | `alg: none` tokens, `kid` header with path traversal or SQL payload, repeated validation failures from one IP | T1550.001 |
| Brute Force | SSH-001, SSH-003, AUTH-001 | repeated failed SSH or JSON-API logins from one IP, success after failures | T1110.001 |
| Credential Stuffing | SSH-002, AUTH-002 | four or more distinct usernames failing from one IP | T1110.004 |
| Vulnerability Scanner | SCAN-001, SCAN-002 | scanner user agents (sqlmap, nikto, nuclei and others), bursts of failed requests to sensitive paths | T1595.002 |
| Anomalous Behavior | (anomaly engine) | entropy, burst, error ratio and enumeration signals with no rule match, capped at Medium | T1595 |

Rule confidence is the highest matching confidence plus 2 for each extra distinct rule, capped at 99. Severity bands on the fused risk are Critical at 85 and above, High at 65, Medium at 40, Low at 20.

## Quickstart

Requires Node.js 20.9 or newer and npm.

```bash
npm install
npm run dev          # http://localhost:3000
npm test             # vitest
npm run evaluate     # re-runs the benchmark and rewrites src/data/eval-metrics.json
npx tsx scripts/generate-samples.ts   # regenerates the demo logs in public/samples
```

No configuration is needed. Copy `.env.example` to `.env.local` only if you want LLM playbooks, Supabase or an ingest token.

## Demo presets

The input bar has four one-click presets, backed by files in `public/samples/`:

| Preset | File |
|---|---|
| Clean Apache | `clean-apache.log` |
| Web Attack Simulation | `web-attack-apache.log` |
| SSH Brute-Force | `ssh-bruteforce.log` |
| Cloud API (JSON) | `cloud-api-json.log` |

You can also drag and drop your own `.log` or `.txt` file (up to 2 MB).

## Webhook ingestion: `/api/ingest`

Send log lines from any shell, agent or webhook. The endpoint runs the same parser, rule engine, anomaly engine and fusion as the upload path and returns the scored events with the server-side processing time (`latencyMs`).

```bash
# one SQL injection line
curl -X POST https://logsentinel-ai.vercel.app/api/ingest \
  -H "Content-Type: application/json" \
  -d '{"logLine": "203.0.113.66 - - [28/Nov/2026:19:35:27 +0530] \"GET /products?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users-- HTTP/1.1\" 200 512 \"-\" \"sqlmap/1.8\""}'

# poll the feed: "latest" returns only the current cursor, then pass that number as since
curl "https://logsentinel-ai.vercel.app/api/ingest?since=latest"
```

```powershell
# a JSON-lines event (Pino style)
Invoke-RestMethod -Method Post -Uri 'https://logsentinel-ai.vercel.app/api/ingest' -ContentType 'application/json' -Body '{"logLine": ["{\"time\":\"2026-11-28T14:05:00Z\",\"req\":{\"method\":\"GET\",\"url\":\"/fetch?url=http://169.254.169.254/latest/meta-data/\",\"remoteAddress\":\"198.51.100.23\"},\"res\":{\"statusCode\":200}}"]}'

# read the feed
Invoke-RestMethod -Uri 'https://logsentinel-ai.vercel.app/api/ingest?since=latest'
```

Request rules:

- Body is `{"logLine": "one line"}` or `{"logLine": ["line one", "line two"]}`. `logLines` is accepted as an alias. JSON lines are accepted.
- At most 500 lines per request and 8,000 characters per line. Anything larger returns HTTP 413. Invalid JSON or a wrong type returns 400.
- Lines in one request are analysed together, so per-IP context holds inside the batch. Six failed SSH logins from one IP sent in one array are flagged as Brute Force. Sent as six separate requests, they are six unrelated lines.
- `GET /api/ingest?since=<seq>` returns events stored after that sequence number, with `limit` from 1 to 500 (default 100). `since=latest` returns only the current cursor.
- If `INGEST_TOKEN` is set, both POST and GET need the header `x-ingest-token: <token>` and return 401 otherwise. The token is compared in constant time. CORS is open so webhooks can call from anywhere.

### Storage

- Without Supabase, events go to an in-memory buffer of the last 500 events. This is reliable on a local `npm run dev` server. On a serverless host such as Vercel each instance has its own memory, so a POST and the next feed poll can land on different instances. Treat the live feed as best-effort in that mode. The scored result is always returned in the POST response.
- With Supabase, events are stored in the `ingest_events` table and the feed works across instances. Create a free project, run the SQL below in its SQL editor, then set `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY`. If a Supabase call fails, the route falls back to memory.

```sql
create table if not exists public.ingest_events (
  seq bigint generated always as identity primary key,
  received_at timestamptz not null default now(),
  source text not null,
  event jsonb not null
);

alter table public.ingest_events enable row level security;

create policy "ingest_events_select" on public.ingest_events for select using (true);
create policy "ingest_events_insert" on public.ingest_events for insert with check (true);
```

`src/lib/storage/schema.sql` also creates the `scans` table used for scan history. The policies in that file are demo grade: anyone holding the anon key can read and insert rows (and delete scans). Add per-user authentication and tighten them before storing real logs.

## Defense exports

After a scan, the triage tab can generate three artifacts from the findings:

| Export | File | Contents |
|---|---|---|
| Nginx deny list | `logsentinel-deny.conf` | one `deny <ip>;` line per source IP, with include instructions |
| Firewall script | bash | uses `ufw deny from` when ufw is installed, otherwise `iptables` or `ip6tables`; supports `--dry-run`, which prints the commands without running them; otherwise needs root |
| Sigma rule | `logsentinel-sigma.yml` | one rule for the most frequent detected category, with ATT&CK tags, references and indicator strings taken from the matched events |

Only source IPs from High and Critical events that pass strict IPv4/IPv6 validation are included. Private, loopback and link-local addresses are skipped. Nothing is executed by the app: read the output and try `--dry-run` first.

## Custom rules

Add your own regex rules from the Rules dialog. A rule has a target (path, user agent, message or raw line), a category, a severity and an optional case-insensitive flag. Matching events are re-scored with the same fusion step as built-in rules, and the summary and timeline update.

- Rules run in the browser only. They are saved in `localStorage` and are never sent to the server.
- Patterns are validated before use: at most 200 characters, no backreferences, no lookahead or lookbehind, no nested or adjacent unbounded quantifiers, a cap on quantifier counts, and a runtime timing probe on adversarial input (rejected if it takes over 5 ms).
- The dialog has a test box so you can try a pattern against sample text before saving.

## AI playbooks

For a flagged event the server asks an LLM for a JSON playbook (ATT&CK tactic and technique, a plain-English explanation, containment commands and long-term hardening steps). The model never decides the verdict: category and severity are overwritten with the engine's values.

- Providers: Gemini (`GEMINI_API_KEY`, default model `gemini-2.5-flash`) or Groq (`GROQ_API_KEY`, default `llama-3.3-70b-versatile`). Override models with `GEMINI_MODEL` and `GROQ_MODEL`.
- Without a key, on a timeout (12 s), a rate limit, an auth error or invalid output, the app uses the offline playbook. It maps every category to ATT&CK, for example T1190 for web attacks and SSRF, T1110.001 for brute force, T1110.004 for credential stuffing, T1550.001 for JWT abuse and T1595.002 for scanners.
- You can paste a key into the dashboard instead of setting an environment variable. It stays in that tab's sessionStorage and is sent only with playbook requests.

## Benchmark

Produced by `npm run evaluate`, which writes `src/data/eval-metrics.json` (generated 2026-11-28).

Dataset: 4,161 synthetic log lines (1,419 attack, 2,742 benign). That is 3,450 Apache and SSH lines plus 711 JSON lines (Vercel, Pino and CloudWatch styles). A line counts as detected when it is flagged as a threat, whether or not the category label matches.

| Metric | Hybrid |
|---|---|
| Precision | 1.0 |
| Recall | 0.9197 |
| F1 | 0.9581 |
| False positive rate | 0 |
| Accuracy | 0.9726 |
| Confusion matrix | TP 1305, FP 0, TN 2742, FN 114 |
| Latency per 1,000 lines | 11.94 ms |
| Full 4,161-line run | mean 49.70 ms, p95 57.34 ms |

Latency is the full parse and detect pipeline, mean and p95 of 20 runs after 3 warm-ups, on the author's machine.

Recall per category:

| Category | Detected / lines | Recall |
|---|---|---|
| Path Traversal | 75 / 75 | 1.0 |
| Cross-Site Scripting | 129 / 129 | 1.0 |
| Credential Stuffing | 229 / 229 | 1.0 |
| Brute Force | 398 / 416 | 0.9567 |
| SSRF | 47 / 50 | 0.94 |
| JWT Abuse | 74 / 80 | 0.925 |
| Command Injection | 71 / 82 | 0.8659 |
| Vulnerability Scanner | 153 / 192 | 0.7969 |
| SQL Injection | 129 / 166 | 0.7771 |

Ablation:

| Mode | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| Hybrid | 1.0 | 0.9197 | 0.9581 | 0 |
| Rules only | 1.0 | 0.9197 | 0.9581 | 0 |
| Anomaly only | 1.0 | 0.0063 | 0.0126 | 0 |

Caveats:

- The dataset is synthetic. It is generated by `scripts/eval-data.ts` and was written by the same author alongside the rules, so both share assumptions. Treat the numbers as a regression check, not a claim about real traffic. Expect real-world precision and recall to be lower.
- The JSON block was added after the SSRF, JWT and JSON rules were written, so its scores are optimistic. It deliberately includes attacks the rules cannot see (DNS names that resolve to internal hosts, forged JWTs with a normal header), which show up as missed recall.
- One general precision guard was added after the first run: the SSH overall-failure rule ignores IPs with many successful logins, because benign users behind a shared NAT address had triggered false positives. Reported precision is the post-fix value.
- Hybrid equals rules-only here. The anomaly layer alone catches almost nothing, so it adds explainability and a capped Medium-severity safety net with no measured lift on this data.
- The benign high-entropy hard negatives (OAuth callbacks, JWT query tokens, UUID paths, hashed assets) and the 32 attacks hidden in token parameters are all scored correctly, but the same held before the token-discount change, so they guard against regressions rather than show lift.

## Security notes

- Linear-time normalisation: benign-token stripping (JWTs, UUIDs, OAuth/session parameter values, hashed static assets) is single-pass character scanning with no regex backtracking. On 10,000-character adversarial payloads the stripping step took under 1 ms each in the repository's ReDoS tests (worst case 0.53 ms), and 40 adversarial lines of about 7,700 characters analyse in roughly 11 to 21 ms. The rule engine still reads the original path, so an attack hidden in a token parameter is matched.
- SSRF host classification is plain string and number code, not regex over untrusted text, and URL scans are capped per line.
- Input limits: `/api/analyze` rejects bodies over 2,000,000 characters or 20,000 lines (413); `/api/ingest` allows 500 lines and 8,000 characters per line; lines are cut at 8,000 characters before parsing; the UI accepts only `.log` or `.txt` files up to 2 MB.
- IP validation: a source IP must be a valid IPv4 or IPv6 literal before it reaches a command, an export or a prompt. Otherwise the placeholder `<ATTACKER_IP>` is used.
- Prompt-injection handling: log fields go into the prompt inside a labeled untrusted `<<<LOG_DATA ... LOG_DATA>>>` block, with control characters and the delimiters stripped and field lengths capped. The model's JSON is schema-checked and length-capped.
- Command allowlist: model-written containment commands are kept only if the binary is `ufw`, `iptables`, `ip6tables`, `fail2ban-client`, `nginx`, or the exact `systemctl reload nginx`. Shell metacharacters, destructive verbs and any IP other than the validated one are rejected; if nothing survives, the offline commands are used.
- CSV formula guard: cells starting with `=`, `+`, `-`, `@`, tab or carriage return get a leading single quote.
- Sigma output escapes values as single-quoted YAML scalars with control characters removed.
- A key pasted in the UI lives only in sessionStorage and is sent in the `x-llm-api-key` header to `/api/playbook`, which does not log or return it.

## Deploy to Vercel

1. Push the repository to GitHub.
2. In Vercel, choose Add New Project and import it. The framework is detected as Next.js.
3. Add any environment variables you want (all optional), then deploy.

| Variable | Purpose |
|---|---|
| `GEMINI_API_KEY` | Gemini playbooks |
| `GROQ_API_KEY` | Groq playbooks |
| `GEMINI_MODEL` | Gemini model override (default `gemini-2.5-flash`) |
| `GROQ_MODEL` | Groq model override (default `llama-3.3-70b-versatile`) |
| `NEXT_PUBLIC_SUPABASE_URL` | Supabase project URL for scan history and the shared ingest feed |
| `NEXT_PUBLIC_SUPABASE_ANON_KEY` | Supabase anon key (public value) |
| `INGEST_TOKEN` | Requires `x-ingest-token` on `/api/ingest` POST and GET |

With none set, the deployment still works and serves offline playbooks. On a public deployment with a server-side LLM key, `/api/analyze` and `/api/playbook` have no authentication or rate limiting, so visitors can spend your quota.

## Tech stack

Next.js 16 (App Router, Node runtime API routes), React 19, TypeScript, Tailwind CSS 4, Recharts, lucide-react, `@google/genai`, `groq-sdk`, `@supabase/supabase-js`, jsPDF with jspdf-autotable, Vitest, tsx.

## Project structure

```
logsentinel-ai/
├── docs/ARCHITECTURE.md       design, flow diagrams, formulas
├── public/samples/            demo logs (clean Apache, web attacks, SSH brute force, cloud API JSON)
├── scripts/
│   ├── eval-data.ts           labeled synthetic benchmark generator
│   ├── evaluate.ts            runs the benchmark, writes src/data/eval-metrics.json
│   ├── generate-samples.ts    writes the demo logs into public/samples
│   └── loggen.ts              shared log-line helpers and seeded RNG
├── src/
│   ├── app/api/               analyze, playbook, health, ingest, inspect routes
│   ├── components/            dashboard, charts, triage, rules, eval, live, history, inspector
│   ├── data/eval-metrics.json benchmark output
│   └── lib/
│       ├── detection/         parser, ruleEngine, anomalyEngine, fusion, types
│       ├── playbook/          offline MITRE playbooks, LLM client, command filter
│       ├── ingest/            ingest store (Supabase or memory)
│       ├── inspector/         Threat Inspector: url, message, command, scoring, explain, examples
│       ├── rules/             custom rules: types, validation, storage, scoring
│       ├── report/            pdf, csv, defense exports
│       ├── storage/           scan history, schema.sql
│       └── client/            browser helpers
├── .env.example
└── package.json
```

## Tests

```bash
npm test
```

Last run (`npx vitest run`): 27 test files, 531 tests passed in about 1 second. Tests sit next to the code in `__tests__` folders and as `*.test.ts` files. They cover the parsers, rules, fusion, ReDoS bounds, playbook fallback, API routes, defense exports, custom-rule validation and the Threat Inspector checks and API route.

## Limitations and roadmap

Limitations:

- The benchmark is synthetic and self-authored. No real-world labeled dataset has been evaluated.
- Per-IP behavior is computed within one upload or one ingest request. There is no sliding-window state across requests.
- Without Supabase, the ingest feed is best-effort on serverless hosts.
- Benign-token suppression removes the anomaly-only safety net for high-entropy payloads with no rule signature inside the suppressed parameters.
- `/api/analyze` and `/api/playbook` have no authentication or rate limiting; `/api/ingest` has none unless `INGEST_TOKEN` is set.
- Containment commands and exports are suggestions. Nothing is executed by the app.
- The Threat Inspector is heuristic: English-centric phrase lists, no reputation lookups, and a heuristic registrable-domain split. Safe is not a guarantee.

Roadmap (not implemented):

- Syslog and Kafka streaming with sliding-window per-IP state in a shared store.
- Sigma rule import.
- Authentication, per-user row-level security and rate limiting.
- Evaluation on real labeled log data.
- Threat Inspector: a labeled evaluation set of real phishing and ClickFix samples, more languages for the message phrase lists, and rate limiting on `/api/inspect`.
