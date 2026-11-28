# LogSentinel AI — Autonomous SOC Log Analyzer & Incident Responder

**Internship Review Report**

| Field | Details |
|---|---|
| Student Name | Shaik Mahammad Shariff |
| Student ID | STU682206ed51dc21747060461 |
| Institution | Vasireddy Venkatadri Institute of Technology (VVIT), Nambur |
| Program | IV B.Tech I Semester (R23 Curriculum) |
| Internship | AICTE–EduSkills "AI in Cyber Security" Virtual Internship (8 Weeks, June – August 2026) |
| Certificate ID | 43f3b5db5f949e5d183e |
| Project Title | LogSentinel AI — Autonomous SOC Log Analyzer & Incident Responder |
| Live Deployment | https://logsentinel-ai.vercel.app/ |
| Source Repository | https://github.com/skmdshariff143-ai/logsentinel-ai |

## Declaration

I, Shaik Mahammad Shariff, declare that this report describes the project carried out during the AICTE–EduSkills "AI in Cyber Security" Virtual Internship. The facts, figures and results stated here come from the project source code and from the benchmark output file `src/data/eval-metrics.json`. This report has not been submitted elsewhere for the award of any degree or diploma.

Signature: ____________    Date: ____________

<div style="page-break-after: always;"></div>

## Contents

1. Abstract
2. Internship Overview and Learning Outcomes
3. Problem Statement and Limitations of Existing Approaches
4. System Architecture and Methodology
5. Implementation Details
6. Experimental Evaluation and Results
7. Conclusion and Future Scope
8. References

<div style="page-break-after: always;"></div>

## 1. Abstract

Security operations centres receive far more alerts than analysts can read, and noisy tools train analysts to ignore them. LogSentinel AI is a web dashboard that reads Apache access logs and SSH authentication logs, flags attacks, explains each verdict, and drafts an incident playbook mapped to MITRE ATT&CK. A rule engine with 29 rule IDs plus per-IP behaviour rules decides what is an attack. A statistical anomaly engine scores entropy, burst rate, error ratio and payload length, and a fusion step combines both into a 0 to 100 risk score. An optional language model (Gemini or Groq) writes the playbook for flagged events only, with an offline fallback. A webhook endpoint, `POST /api/ingest`, scores live log lines through the same pipeline and feeds a Live Stream tab. Benign high-entropy tokens such as JWTs, UUIDs and OAuth parameters are discounted before anomaly scoring. On a synthetic benchmark of 3,450 lines, the system reached precision 1.0000, recall 0.9056, F1 0.9504 and a false positive rate of 0.0000. The benchmark was generated alongside the rules, so real-world results will be lower. The anomaly layer alone has recall 0.0063, so it adds explainability, not measured lift.

<div style="page-break-after: always;"></div>

## 2. Internship Overview and Learning Outcomes

The internship ran for eight weeks, June to August 2026, under the AICTE–EduSkills programme "AI in Cyber Security". The table maps the eight weeks to the themes the project draws on. It is a thematic mapping, not the official syllabus.

| Week | Theme | How it appears in the project |
|---|---|---|
| 1 | Cyber security fundamentals and the SOC role | Problem framing: alert volume and analyst workload |
| 2 | Common web and network attacks | Attack categories: SQL injection, XSS, path traversal, command injection, scanners, brute force, credential stuffing |
| 3 | Log analysis and threat detection | Apache and SSH parsers; signature rules |
| 4 | Machine learning and statistical methods in security | Anomaly engine: entropy, burst rate, error ratio, endpoint ratio, z-score |
| 5 | MITRE ATT&CK framework | Technique mapping in the offline playbooks (T1190, T1110.001, T1110.004, T1595.002, T1595) |
| 6 | Automated incident response | Containment commands and hardening steps per category |
| 7 | Securing AI-assisted tools | Prompt-injection defences, command allowlist, engine-owned verdict |
| 8 | Capstone: build, evaluate, present | Dashboard, benchmark, report and deployment |

Learning outcomes:

- Write detection rules for web and SSH attacks and measure them against labeled data.
- Compute and interpret statistical features such as Shannon entropy and z-scores.
- Map observed behaviour to MITRE ATT&CK tactics and techniques.
- Design an LLM integration where the model cannot change the security verdict.
- Report evaluation results with their limits stated.

<div style="page-break-after: always;"></div>

## 3. Problem Statement and Limitations of Existing Approaches

An analyst facing raw web and SSH logs has two poor options.

**Standalone regular-expression rules.** Signatures match known payloads well, but each line is judged alone. They miss behaviour that spans many lines or has no known signature: slow password guessing, enumeration spread over time, long random-looking payloads that no pattern anticipates. Attackers also change the encoding of a payload to slip past a fixed pattern.

**Standalone LLM analysis.** Sending raw log lines to a language model has four problems.

| Concern | Effect |
|---|---|
| Latency | A network call per line or batch; the playbook call in this project has a 12 second timeout |
| Cost | Per-token charges or free-tier quota spent on every benign line |
| Determinism | The same input can yield different verdicts on different runs |
| Prompt injection | Log text is attacker-controlled; if it sits inside the prompt that decides the verdict, an attacker can try to steer the answer |

LogSentinel AI splits the job. Deterministic code (rules, anomaly statistics, fusion) decides what is a threat. The model, if configured, only writes the response text for events already flagged.

<div style="page-break-after: always;"></div>

## 4. System Architecture and Methodology

### 4.1 Architecture

```mermaid
flowchart LR
  U("Upload or demo preset") --> A("POST /api/analyze")
  W("Webhook or live feed") --> I("POST /api/ingest")
  A --> P("Parser: Apache and SSH")
  I --> P
  P --> R("Layer 1: Rule engine")
  P --> N("Layer 2: Anomaly engine")
  R --> F("Risk fusion")
  N --> F
  F --> D("Dashboard")
  D -->|flagged event| L("POST /api/playbook")
  L --> M("Layer 3: Gemini, Groq or offline MITRE")
  M --> C("Command filter")
  C --> T("Triage panel")
  D --> H("History: Supabase or localStorage")
  H --> X("PDF and CSV reports")
  I --> S("Ingest store: Supabase or memory")
  S -->|"GET /api/ingest"| D
```

The rule engine and anomaly engine run on the server in the Node runtime. History and reports run in the browser. `/api/ingest` uses the same detection pipeline as `/api/analyze` and also stores the scored events so the Live Stream tab can read them back.

### 4.2 Parsing

`src/lib/detection/parser.ts` matches each non-empty line against two regular expressions.

- Apache combined log: IP, timestamp, request (method, path, protocol), status, bytes, referrer, user agent.
- SSH `sshd` syslog lines: event type (`failed_password`, `invalid_user`, `accepted`, `disconnect`, `other`), username, IP and port. SSH lines carry no year, so a reference year is passed in.

Other lines become format `unknown` and are never flagged by the rules. Each line is cut at 8,000 characters before parsing (see section 5.6).

### 4.3 Layer 1: signature rules

Web text (path and query, or user agent) is normalised first: `+` becomes a space, URL decoding is applied up to three times to catch double encoding, and the text is lowercased. Rule confidence is in parentheses.

| Rule IDs | Category | Coverage |
|---|---|---|
| SQLI-001 to SQLI-008 | SQL Injection | UNION SELECT (95), boolean tautology (90), time-based blind (93), schema enumeration (92), quote plus comment (80), stacked query (90), error and extraction functions (88), ORDER BY probing (75) |
| XSS-001 to XSS-006 | Cross-Site Scripting | script tag (95), javascript: URI (90), inline event handler (90), svg/iframe/object/embed (85), document.cookie and DOM access (88), alert/eval/fromCharCode (80) |
| PT-001 to PT-005 | Path Traversal | `../` (92), sensitive unix files (94), sensitive Windows files (92), null byte (85), php:// and file:// wrappers (88) |
| CMD-001 to CMD-005 | Command Injection | metacharacter plus command (95), backticks (90), `$(...)` and `${IFS}` (90), `&&` and `||` chains and reverse shells (92), Shellshock and JNDI (96) |
| SCAN-001 | Vulnerability Scanner | known scanner user agents such as sqlmap, nikto, nmap, gobuster, nuclei (95) |
| SCAN-002 | Vulnerability Scanner | an IP with 5 or more failed (4xx) requests to sensitive paths such as `.env`, `.git`, `wp-login`, `phpmyadmin`, `admin` (85) |
| SSH-001 | Brute Force | failed SSH logins from an IP that crossed an attack threshold (85) |
| SSH-002 | Credential Stuffing | same, and the IP tried 4 or more distinct usernames (88) |
| SSH-003 | Brute Force or Credential Stuffing | successful login after the threshold line: probable compromise (99) |

SSH rules use per-IP context built over the whole file. An IP is marked as attacking at the first failure where any of these holds:

- 5 failures inside a 60 second window;
- 10 or more failures in total, and failures exceed twice the number of accepted logins from that IP;
- 4 or more distinct usernames tried.

The second condition is the precision guard described in section 6.5.

The confidence of a line is the highest matching rule confidence plus 2 for each additional distinct rule, capped at 99. The top match decides the category.

### 4.4 Layer 2: statistical anomaly engine

The payload is the URL path for Apache and the username for SSH. Per-IP statistics are computed over the whole file (for `/api/ingest`, over the lines of one request). Shannon entropy of the payload is

H = −Σ p · log2 p

where p is the relative frequency of each character. Each signal adds points when its trigger holds. The sum is capped at 100.

| Feature | Definition | Trigger and points |
|---|---|---|
| Shannon entropy | H over payload characters | payload length 24 or more and H above 4.3 bits: clamp(H − 4.3, 0, 1) × 20 |
| Burst rate | maximum requests in any one minute from the IP | 30 or more: clamp((rate − 30) / 120, 0, 1) × 25 |
| Error ratio | errors / total events for the IP (HTTP status 400 or above, or failed SSH authentication) | IP has 10 or more events and ratio 0.4 or more: clamp((ratio − 0.4) / 0.5, 0, 1) × 30 |
| Unique endpoint ratio | distinct endpoints / total events for the IP | IP has 15 or more events and ratio above 0.7: clamp((ratio − 0.7) / 0.3, 0, 1) × 15 |
| Length z-score | (payload length − mean) / standard deviation over the file | z above 2: clamp((z − 2) / 4, 0, 1) × 15 |

Each fired trigger adds a readable string, such as "High URL entropy: 4.71 bits", that the dashboard shows to the analyst.

**Benign high-entropy discount.** Legitimate web traffic carries long random-looking values. Before entropy and the length z-score are computed, `discountBenignTokens` replaces these with a fixed placeholder: JWTs, UUIDs, the values of OAuth and session parameters (`code`, `state`, `token`, `access_token`, `id_token`, `refresh_token`, `nonce`, `session_state`, `sid`, `v`), paths under `/_next/static/`, and hashed static asset file names. This changes anomaly scoring only. The rule engine still reads the original path, so an attack placed inside one of these parameters is still matched by Layer 1. When a discount applies, the trigger "Benign high-entropy token discounted (...)" is added, and the anomaly result records which signals drove the score (`drivers`).

### 4.5 Risk fusion

From `src/lib/detection/fusion.ts`:

```
if rules matched:  risk = min(100, round(rule.confidence + 0.1 * anomaly.score))
else:              risk = min(cap, anomaly.score)
                   cap = 19 (UNCORROBORATED_CAP) if every driver is entropy or length
                   cap = 64 (ANOMALY_ONLY_CAP) otherwise

isThreat = risk >= 40
```

| Severity | Risk |
|---|---|
| Critical | 85 or more |
| High | 65 or more |
| Medium | 40 or more |
| Low | 20 or more |
| Benign | below 20 |

A line is a threat from Medium upward. The cap of 64 means anomaly evidence alone can never exceed Medium. When the anomaly score comes only from entropy and length, with no burst, error-ratio or enumeration corroboration, the cap is 19 and the line stays Benign. The trade-off is that this also removes the anomaly-only safety net for non-signature high-entropy payloads (for example encoded shellcode in an OAuth or session parameter), which now stay Benign unless a rule matches or the same IP shows burst or error behaviour. If no rule matched and the line is a threat, its category is "Anomalous Behavior". The function also has `rules` and `anomaly` modes, which the benchmark uses for the ablation.

### 4.6 Layer 3: playbook generation

For an event the analyst opens, `POST /api/playbook` builds a playbook.

- Provider selection in `auto` mode: a key pasted in the UI wins (a `gsk_` prefix means Groq, anything else Gemini), then `GEMINI_API_KEY`, then `GROQ_API_KEY`, then offline.
- Default models in `llm.ts`: `gemini-2.5-flash` (override with `GEMINI_MODEL`) and `llama-3.3-70b-versatile` (override with `GROQ_MODEL`). Calls use JSON output, temperature 0.2 and a 12 second timeout.
- The offline playbook (`offline.ts`) covers every category with fixed ATT&CK mappings: the four web attack categories map to T1190 Exploit Public-Facing Application (Initial Access); Brute Force to T1110.001; Credential Stuffing to T1110.004; Vulnerability Scanner to T1595.002 (Reconnaissance); Anomalous Behavior to T1595.
- Fallback: on a missing key, timeout, rate limit (429), rejected key, invalid JSON or failed validation, the offline playbook is returned with a `fallbackReason`.

Live Gemini or Groq calls happen only when a key is configured. The live deployment currently runs with no LLM keys and serves the offline MITRE playbook. At the time of writing, `/api/health` on the deployment returned `gemini:false` and `groq:false` under `providers`.

### 4.7 Prompt-injection and command-safety defences

- The model never decides the verdict. After the call, `attack_category` and `severity` are overwritten with the engine's values.
- Log fields go into the prompt inside a `<<<LOG_DATA ... LOG_DATA>>>` block labeled as untrusted. Control characters and runs of two or more angle brackets are stripped, and every field is length-capped.
- The source IP must be a valid IPv4 or IPv6 literal; otherwise the placeholder `<ATTACKER_IP>` is used.
- The model's JSON is schema-checked and length-capped.
- Command allowlist: containment commands are kept only if the binary is `ufw`, `iptables`, `ip6tables`, `fail2ban-client`, or the exact forms `nginx -t` and `systemctl reload nginx`, plus one fixed `echo "deny IP;" | sudo tee -a` line for an nginx file. Shell metacharacters, destructive verbs (such as flush, delete, allow, stop), and any IP other than the validated one are rejected. If nothing survives, the offline commands are used.
- Nothing is executed by the application. Commands are suggestions for an analyst to review.

Prompt-level delimiting is a mitigation, not a guarantee. The engine-owned verdict and the command filter are the controls that do not depend on the model behaving.

<div style="page-break-after: always;"></div>

## 5. Implementation Details

### 5.1 Technology stack

| Area | Technology (version from `package.json`) |
|---|---|
| Framework | Next.js 16.4.6 (App Router, API routes on the Node runtime), React 19.3.0 |
| Language | TypeScript 5 |
| Styling | Tailwind CSS 4.3.3 |
| Charts | Recharts `^3.11.2` |
| Icons | lucide-react `^1.83.0` |
| LLM clients | `@google/genai` `^3.6.1`, `groq-sdk` `^1.6.0` |
| Storage | `@supabase/supabase-js` `^2.119.2` (optional), browser localStorage |
| Reports | jsPDF `^4.2.1`, jspdf-autotable `^5.0.9` |
| Testing and scripts | Vitest `^5.1.2`, tsx `^4.23.15` |
| Runtime | Node.js 20.9 or newer |

### 5.2 Dashboard

The dashboard has five tabs.

| Tab | Content |
|---|---|
| Threat Overview | Severity distribution (pie), attack vs benign timeline (area), top attacking source IPs (bar), attack categories; KPI row |
| Incident Triage & AI Playbooks | Flagged events table and a detail drawer showing rule IDs, confidence, anomaly triggers, feature values and the playbook |
| Model Evaluation | Reads `src/data/eval-metrics.json` and shows the benchmark |
| Scan History & Reports | Saved scans, PDF and CSV download |
| Live Stream | Start/Pause Live Feed, live KPIs, 60 second timeline, live alert feed, copyable curl and PowerShell snippets (see 5.10) |

Input is a drag-and-drop `.log` or `.txt` file, or one of three demo presets: Clean Apache, Web Attack Simulation and SSH Brute-Force.

### 5.3 API routes

| Route | Method | Behaviour |
|---|---|---|
| `/api/analyze` | POST | Body `{ "text": string }`. Returns 400 for invalid JSON or a non-string `text`, and 413 above 2,000,000 characters or 20,000 lines. Runs `analyzeLogs`. |
| `/api/playbook` | POST | Validates `event` (category, severity, numeric risk score) and `provider` (`auto`, `gemini`, `groq`, `offline`); optional `x-llm-api-key` header. Fields are length-limited. |
| `/api/ingest` | POST, GET | POST scores log lines (see 5.10). GET returns the stored feed after a cursor. |
| `/api/health` | GET | Returns `status` and which provider keys are set, as booleans. Reads the environment at request time. |

The UI also rejects files over 2 MB and any extension other than `.log` or `.txt`.

### 5.4 Reports

- PDF (client-side, jsPDF with jspdf-autotable): executive summary, severity breakdown, attack categories, top source IPs, the top 100 flagged events by risk, and recommended containment for the top 5 IPs.
- CSV: the flagged events, with columns for line, timestamp, IP, severity, category, risk score, rule IDs, anomaly triggers, path, username and raw line. Cells starting with `=`, `+`, `-`, `@`, tab or carriage return get a leading single quote, which prevents spreadsheet formula injection.

### 5.5 Persistence

`src/lib/storage/history.ts` writes to a Supabase `scans` table when `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY` are set. Otherwise, or on any Supabase error, it uses localStorage under the key `logsentinel.history`. It keeps the last 20 scans and the top 300 flagged events of each scan. The same file defines an `ingest_events` table for the live feed (identity `seq`, `received_at`, `source`, `event` as jsonb) with insert and select policies for the anon key. The policies in `schema.sql` are demo grade and must be tightened before real logs are stored.

### 5.6 Engineering lesson: regular-expression denial of service

A SQL comment pattern could backtrack heavily on crafted input, which is a ReDoS risk when the input comes from attackers. Two fixes are in the code. The inline SQL comment inside the whitespace pattern used by SQLI-001 is written as a bounded, non-ambiguous pattern (`WS` in `ruleEngine.ts`). Each log line is also truncated to 8,000 characters (`MAX_LINE` in `parser.ts`) before any regular expression runs. The lesson: a detector that parses hostile text must itself be hardened against hostile text.

The lesson came up again with the benign-token discount. A new regex for hashed asset names was found quadratic in code review: long runs of `-` made failed matches grow with the square of the input. The fix uses bounded quantifiers (`{6,64}` for hashes, bounded JWT segments) and an extension prefilter, so the hash scan runs only when the path ends in an asset extension. Adversarial 40-line inputs now run in about 140 ms or less.

### 5.7 Deployment

The app is deployed on Vercel at https://logsentinel-ai.vercel.app/ and runs with no required environment variables. Optional variables are `GEMINI_API_KEY`, `GROQ_API_KEY`, `GEMINI_MODEL`, `GROQ_MODEL`, the two Supabase variables and `INGEST_TOKEN`.

### 5.8 Testing

Command run for this report: `timeout 120s npx vitest run`.

```
Test Files  14 passed (14)
     Tests  252 passed (252)
```

Test files sit in `__tests__` folders under `src/lib/detection`, `src/lib/playbook` and `src/app/api` (including the ingest route and the suppression and ReDoS tests), plus `*.test.ts` files beside the helpers in `src/lib/report` and `src/lib/client`.

### 5.9 Demo presets, measured

Running `analyzeLogs` on the three bundled demo logs gives:

| Preset file | Lines | Threats | Critical | High | Categories flagged |
|---|---|---|---|---|---|
| clean-apache | 200 | 0 | 0 | 0 | none |
| web-attack-apache | 250 | 90 | 87 | 3 | SQL Injection 22, Vulnerability Scanner 16, Command Injection 16, Cross-Site Scripting 20, Path Traversal 16 |
| ssh-bruteforce | 200 | 121 | 121 | 0 | Brute Force 71, Credential Stuffing 50 |

### 5.10 Real-time log stream and webhook ingestion

`POST /api/ingest` accepts `{"logLine": string | string[]}` (or `logLines`): at most 500 lines per request and 8,000 characters per line (HTTP 413 above that, 400 for bad JSON or types). It runs the same hybrid pipeline as `/api/analyze` and returns the scored events with `latencyMs`. Lines in one request are analysed together, so per-IP context is kept inside a batch: six failed SSH logins in one array are flagged as Brute Force. `GET /api/ingest?since=<seq|latest>` returns the stored feed after a cursor.

- Store: the Supabase table `ingest_events` when `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY` are set, otherwise an in-memory ring buffer of 500 events. A Supabase error falls back to memory.
- Serverless limit: memory is reliable on a local server but best-effort across Vercel serverless instances, because each instance has its own memory. Cross-terminal webhook delivery on the live site is therefore reliable only when Supabase is configured.
- Access: an optional `INGEST_TOKEN` makes the `x-ingest-token` header mandatory on POST and GET. CORS is open so webhooks can call the endpoint.
- Live Stream tab: Start/Pause Live Feed posts mixed Apache and SSH traffic at about 1 to 2 events per second, and a 2 second poll reads the feed back. Events that arrived through the webhook carry a Webhook badge. A "Fire test attack now" button and copyable curl and PowerShell snippets let the viewer send an attack from a terminal.
- Measured locally (POST `latencyMs`): a single SQL injection line scored Critical in 0.39 ms, and a 6-line SSH batch scored Critical Brute Force in 0.98 ms. Both curl requests appeared in the dashboard's live feed within one 2 second poll.

<div style="page-break-after: always;"></div>

## 6. Experimental Evaluation and Results

### 6.1 Setup

`npm run evaluate` runs `scripts/evaluate.ts`, which generates a labeled dataset with `scripts/eval-data.ts`, runs the detector, and writes `src/data/eval-metrics.json`. The dataset has 3,450 lines: 1,112 attack and 2,338 benign, in Apache and SSH formats. It includes about 212 benign high-entropy hard negatives (OAuth callbacks, JWT and UUID paths, hashed assets) and 32 attacks hidden in `state`, `token`, `nonce`, `sid`, `id_token` and `session_state` parameters. A line counts as detected when it is flagged as a threat, whether or not the category label matches. All numbers below come from that file.

**The benchmark is synthetic.** The dataset generator and the detection rules were written by the same author, so they share assumptions. The results work as a regression check, not as a claim about real traffic.

### 6.2 Overall metrics

| Metric | Hybrid |
|---|---|
| Precision | 1.0000 |
| Recall | 0.9056 |
| F1 | 0.9504 |
| False positive rate (FPR) | 0.0000 |
| Accuracy | 0.9696 |
| Avg latency | 47.8702 ms per full 3,450-line batch |
| p95 latency | 55.9612 ms per full 3,450-line batch |
| Latency per 1,000 lines | 13.8754 ms |

Latency is the full parse and detect pipeline on the author's machine: mean and p95 over 20 runs of the whole 3,450-line dataset, after 3 warm-up runs. It is about 13.88 ms per 1,000 lines; the increase over the previous run comes from the extra token normalisation. It is not a per-line figure.

### 6.3 Confusion matrix

| | Predicted threat | Predicted benign |
|---|---|---|
| Actual attack (1,112) | TP 1,007 | FN 105 |
| Actual benign (2,338) | FP 0 | TN 2,338 |

### 6.4 Per-category recall

| Category | Detected / lines | Recall |
|---|---|---|
| Path Traversal | 75 / 75 | 1.0000 |
| Cross-Site Scripting | 99 / 99 | 1.0000 |
| Credential Stuffing | 158 / 158 | 1.0000 |
| Brute Force | 362 / 380 | 0.9526 |
| Command Injection | 71 / 82 | 0.8659 |
| Vulnerability Scanner | 153 / 192 | 0.7969 |
| SQL Injection | 89 / 126 | 0.7063 |

### 6.5 Ablation

| Mode | Precision | Recall | F1 | FPR |
|---|---|---|---|---|
| Hybrid | 1.0000 | 0.9056 | 0.9504 | 0.0000 |
| Rules only | 1.0000 | 0.9056 | 0.9504 | 0.0000 |
| Anomaly only | 1.0000 | 0.0063 | 0.0125 | 0.0000 |

On this dataset the hybrid result equals the rules-only result. The anomaly layer alone detects almost nothing (recall 0.0063). It therefore contributes explainability (the triggers shown to the analyst) and a safety net capped at Medium severity, not measured lift.

### 6.6 False positives and false negatives

**False positives: none, after one fix.** The first benchmark run exposed false positives. Benign users who share a NAT address have many successful logins and a few failed ones, and the SSH overall-failure rule flagged them. One general precision guard was added: the rule now ignores IPs whose failures do not exceed twice their accepted logins. The reported precision is the value after this fix. This is a form of looking at test data, and it is stated here for that reason. The rules were otherwise written from general security knowledge and not tuned against individual evaluation lines.

**False negatives: 105 lines.** They come from the categories in the per-category table, and SQL injection has the lowest recall (0.7063). Per the `notes` field of the metrics file, the dataset includes variants that signature rules are expected to miss:

- slow-and-low scanning and password guessing, which stay under the per-IP thresholds;
- blind boolean SQL injection;
- obfuscated payloads.

The 105 lines have not been broken down individually by cause.

**High-entropy hard negatives and hidden attacks.** The 212 benign high-entropy lines produce no false positives, and all 32 attacks hidden inside token parameters are detected, because the rules read the original path. The previous engine scored the new benign lines identically, since a single request could not cross the threat threshold on entropy alone. The suppression therefore shows no metric change on this benchmark. It makes the verdicts easier to explain and guards against regressions; it is not measured lift.

**Edge cases.**

- Anomaly evidence alone is capped at risk 64, so it cannot reach High or Critical.
- Entropy contributes at most 20 points, below the threat threshold of 40, so it cannot flag a line alone. Known benign tokens are replaced before scoring, and entropy-or-length-only evidence is capped at 19 (Benign).
- A non-signature high-entropy payload inside a suppressed parameter, such as encoded shellcode, has lost the anomaly safety net.
- Per-IP behaviour is computed within one uploaded file or one ingest request only. There is no sliding window and no state between requests.
- Without Supabase, the ingest feed is a 500-event memory buffer that is best-effort on serverless hosts.
- Lines that are neither Apache nor SSH are marked unknown and are not flagged.

### 6.7 Threats to validity

- **Self-authored data.** The same author wrote the generator and the rules. Perfect precision is partly a product of shared assumptions.
- **Synthetic traffic.** Real traffic is messier. Expect real-world precision and recall to be lower than reported.
- **Tuning exposure.** One precision guard was added after seeing false positives on the benchmark.
- **No lift from suppression.** The added hard negatives did not change any metric, so they cannot show that the discount improves detection.
- **Label definition.** Recall counts any threat flag, even when the category label differs.
- **Single machine.** Latency was measured on one machine and depends on its hardware.
- **No public dataset.** No published labeled log dataset has been evaluated.

<div style="page-break-after: always;"></div>

## 7. Conclusion and Future Scope

LogSentinel AI shows that a SOC log analyzer can keep the verdict in deterministic code and use a language model only for response text. On a synthetic 3,450-line benchmark, it reached precision 1.0000, recall 0.9056 and F1 0.9504. The 105 missed lines concentrate in SQL injection, vulnerability scanning and command injection. The anomaly layer adds explainability but no measured lift. A webhook endpoint now scores live log lines through the same pipeline, with a Live Stream tab that shows them as they arrive; on the live site its cross-instance delivery is reliable only with Supabase configured. The application works with zero configuration, because the offline MITRE playbook replaces the model when no key is set.

Future scope:

- Syslog or Kafka streaming with sliding-window per-IP state in a shared store. Webhook ingestion is implemented; continuous streaming is not.
- Custom Sigma rule support, so analysts can add detections without changing code, and persistent SIEM integration.
- Authentication, per-user row-level security and rate limiting on the API routes. Today `/api/analyze` and `/api/playbook` have none, and `/api/ingest` is protected only when `INGEST_TOKEN` is set.
- Evaluation on real labeled log datasets and on logs written by an independent author, with a cause breakdown of the 105 missed lines.
- More log formats (nginx, other auth log variants, Windows events).

<div style="page-break-after: always;"></div>

## 8. References

1. MITRE ATT&CK: https://attack.mitre.org/
2. OWASP Top Ten: https://owasp.org/www-project-top-ten/
3. Sigma detection rules: https://github.com/SigmaHQ/sigma
4. Next.js documentation: https://nextjs.org/docs
