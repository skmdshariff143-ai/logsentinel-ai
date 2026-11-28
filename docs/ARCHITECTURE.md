# Architecture

LogSentinel AI is an open-source SOC log analyzer and incident responder. Its one rule: deterministic code decides what is a threat, and an LLM only helps write the response. Everything below comes from the source under `src/`.

## Data flow

```mermaid
flowchart TD
  subgraph Browser
    IN["Upload .log/.txt or demo preset"]
    DASH["Dashboard: Overview, Triage, Evaluation, History, Live Stream, Threat Inspector"]
    HOOK["Webhook or Live Stream generator"]
    CR["Custom rules (localStorage)"]
    TRI["Triage drawer: playbook panel"]
    DEF["Defense exports: nginx, ufw/iptables, Sigma"]
    HIST[("History: Supabase or localStorage")]
    REP["Reports: jsPDF and CSV"]
  end
  subgraph Server["Next.js API routes (Node runtime)"]
    AN["POST /api/analyze"]
    ING["POST and GET /api/ingest"]
    STO[("Ingest store: Supabase or memory")]
    PAR["Parser: Apache, SSH, JSON lines"]
    RUL["Rule engine"]
    ANO["Anomaly engine"]
    FUS["Fusion"]
    PB["POST /api/playbook"]
    LLM["Gemini or Groq"]
    OFF["Offline MITRE playbook"]
    FIL["Command filter"]
  end
  IN --> AN
  HOOK --> ING
  AN --> PAR
  ING --> PAR
  ING --> STO
  STO --> DASH
  PAR --> RUL
  PAR --> ANO
  RUL --> FUS
  ANO --> FUS
  FUS --> DASH
  CR -->|"re-score with fuse()"| DASH
  DASH --> DEF
  DASH -->|flagged event| PB
  PB --> LLM
  PB --> OFF
  LLM --> FIL
  OFF --> FIL
  FIL --> TRI
  DASH --> HIST
  HIST --> REP
```

In the code, the offline playbook's commands are built from a validated IP and are returned directly. The command filter runs only on model output. The diagram shows both paths ending at the triage panel for simplicity. Both entry points call the same `analyzeLogs` pipeline. `/api/ingest` additionally writes scored events to the ingest store, and the Live Stream tab reads them back with `GET /api/ingest`. Custom rules and defense exports run entirely in the browser on the results the server already returned.

## Playbook fallback sequence

```mermaid
sequenceDiagram
  participant UI as Triage drawer
  participant API as /api/playbook
  participant LLM as Gemini or Groq
  participant OFF as Offline playbook
  UI->>API: event fields, provider, optional x-llm-api-key
  API->>API: validate input, resolve provider and key
  alt no key, or provider set to offline
    API->>OFF: build from category
    OFF-->>API: playbook
    API-->>UI: engine offline, with fallbackReason if a key was missing
  else key available
    API->>LLM: prompt with LOG_DATA block, JSON mode, temperature 0.2, 12 s timeout
    alt timeout, 429, auth error, bad JSON, or failed validation
      LLM-->>API: error or invalid output
      API->>OFF: build from category
      OFF-->>API: playbook
      API-->>UI: engine offline, fallbackReason set
    else valid JSON
      LLM-->>API: playbook JSON
      API->>API: filter commands, overwrite category and severity
      API-->>UI: engine gemini or groq, with model name
    end
  end
```

## Layers

### 1. Parser (`src/lib/detection/parser.ts`)

Each non-empty line (cut at 8,000 characters) is routed by its first character and then matched against a format.

- JSON lines (line starts with `{`): fields are read through aliases such as `ip`, `clientIp`, `remoteAddr`, `sourceIPAddress`, `x-forwarded-for` for the address; `path`, `url`, `uri`, `originalUrl`, `requestUri` for the path; `status`, `statusCode`, `status_code` (also inside `res` or `response`); `userAgent`, `user_agent`, `ua`; `user`, `username`, `userId`, `email`; `message`, `msg`, `error`. The event itself plus nested `req`, `request`, `http`, `httpRequest`, `context` objects and their headers are searched in that order. Full URLs are reduced to path and query. Pino numeric levels map to names. Docker (`log`) and CloudWatch (`@message`) wrappers are unwrapped and parsed as a line of their own, up to two levels deep.
- Apache/Nginx combined log: IP, timestamp, request (method, path, protocol), status, bytes, referrer, user agent.
- SSH (`sshd`) syslog lines: event type is one of `failed_password`, `invalid_user`, `accepted`, `disconnect`, `other`, plus username, IP and port. SSH lines carry no year, so a reference year is supplied.

Anything else becomes format `unknown` with no IP and is never flagged by the rules.

### 2. Rule engine (`src/lib/detection/ruleEngine.ts`)

Web text (path and query string, user agent, or a JSON message) is normalized first: `+` becomes a space, URL decoding is applied up to 3 times to catch double encoding, then the text is lowercased. Signatures run on the normalized text.

| Rule IDs | Category | What they match | Confidence |
|---|---|---|---|
| SQLI-001 to 008 | SQL Injection | UNION SELECT (95), boolean tautology (90), time-based blind (93), schema enumeration (92), quote plus comment (80), stacked query (90), error/extraction functions (88), ORDER BY probing (75) | 75 to 95 |
| XSS-001 to 006 | Cross-Site Scripting | script tag (95), javascript: URI (90), inline event handler (90), svg/iframe/object/embed (85), document.cookie and similar (88), alert/eval/fromCharCode (80) | 80 to 95 |
| PT-001 to 005 | Path Traversal | `../` (92), sensitive unix files (94), sensitive Windows files (92), null byte (85), php://, file:// wrappers (88) | 85 to 94 |
| CMD-001 to 005 | Command Injection | metacharacter plus command (95), backticks (90), `$(...)` and `${IFS}` (90), `&&`/`||` chains and reverse shells (92), Shellshock and JNDI (96) | 90 to 96 |
| SSRF-001 | SSRF | URL parameter or URL pointing at a cloud metadata host (169.254.169.254, metadata.google.internal and similar) | 96 |
| SSRF-002 | SSRF | URL pointing at localhost, 0.0.0.0, `[::1]`, or a private IPv4 range (10/8, 172.16/12, 192.168/16, 169.254/16, 127/8) | 90 |
| SSRF-003 | SSRF | `gopher://` or `dict://` scheme (92), `file://` inside a URL-style parameter (90) | 90 to 92 |
| SSRF-004 | SSRF | internal address written as a decimal, hex or octal integer | 90 |
| JWT-001 | JWT Abuse | token whose decoded header has `alg: none` | 95 |
| JWT-002 | JWT Abuse | HS-signed token whose `kid` header carries path traversal or a SQL payload | 92 |
| JWT-003 | JWT Abuse | 5 or more token-validation failures (invalid signature, malformed, expired) from one IP inside 60 s | 85 |
| AUTH-001 | Brute Force | JSON/API logs: 5 or more failed logins from one IP inside 60 s | 85 |
| AUTH-002 | Credential Stuffing | JSON/API logs: 4 or more distinct usernames failing from one IP | 88 |
| SCAN-001 | Vulnerability Scanner | known scanner user agents such as sqlmap, nikto, nmap, gobuster, nuclei | 95 |
| SCAN-002 | Vulnerability Scanner | probing burst: an IP with 5 or more 4xx responses on sensitive paths (.env, .git, wp-login, phpmyadmin, admin and others), applied to each such failed request | 85 |
| SSH-001 | Brute Force | failed SSH logins from an IP that crossed a threshold | 85 |
| SSH-002 | Credential Stuffing | same, and the IP tried 4 or more distinct usernames | 88 |
| SSH-003 | Brute Force or Credential Stuffing | successful login after the threshold line: probable compromise | 99 |

For JSON logs the web signatures also run on the log message at 20 points lower confidence (log messages quote SQL and code far more often than requests do), using only the stronger signatures.

Web attacks (SQL injection, XSS, path traversal, command injection, SSRF) map to ATT&CK T1190; JWT abuse maps to T1550.001.

SSRF detection is plain string and number code. The scanner finds each `://` (up to 20 per line), reads the scheme and the host (stripping userinfo and port), and classifies the host: metadata names, loopback and private names, dotted IPv4, or integer, hex and octal forms. It also walks `&`-separated query pairs (up to 50) for URL-style parameters (`url`, `uri`, `target`, `dest`, `redirect`, `next`, `callback`, `feed`, `image`, `proxy`, `host`) that name a metadata host. No regular expression runs over the untrusted text for this.

JWT detection looks for `eyJ` in the path (or the raw line for JSON logs), takes up to 600 base64url characters, decodes the header and inspects `alg` and `kid`. At most 20 candidates per line are tried.

Behavioral rules use per-IP context built across the whole input:

- SSH: an IP is marked as attacking at the first failure where 5 failures fall inside 60 seconds, or 10 or more failures in total with failures exceeding twice the accepted logins (the guard for NAT-shared IPs with many good logins), or 4 or more distinct usernames were tried. Once marked, every failed or invalid-user line from it matches SSH-001 or SSH-002.
- JSON auth: failures are 401 responses, messages such as "invalid password", "login failed" or "authentication failed", and 403 on `/login`, `/auth`, `/signin` or `/oauth/token`. The overall-count guard applies here too: an IP with more than twice as many healthy requests as failures is not treated as an attacker.
- JSON JWT failures are counted separately from password failures.

Rule confidence for a line is the highest matching confidence plus 2 for each additional distinct rule, capped at 99. The top match decides the category.

### 3. Anomaly engine (`src/lib/detection/anomalyEngine.ts`)

The payload is the URL path for Apache and JSON logs and the username for SSH. Per-IP statistics are computed over the whole input (for `/api/ingest`, over the lines of one request). Each signal adds points when its trigger holds, and the total is capped at 100.

Before entropy and the length z-score are computed, `discountBenignTokens` replaces known benign tokens in the payload with the placeholder `<X>`. This is linear-time normalisation with no regular expressions: a single pass over the path, then over each query pair.

- The path is split on `/` and each segment is checked by character scanning. A JWT is three base64url segments with the first starting `eyJ` and bounded lengths. A UUID is the 8-4-4-4-12 hex form at word boundaries. The hash in the last segment of an asset file name (`.js`, `.css`, `.woff`, `.woff2`, `.map`, `.png`, `.svg`, `.jpg`, `.webp`) is found by scanning backwards from the last dot for a 6 to 64 character run after a `-` or `.`. Anything under `/_next/static/` is replaced as one block.
- Query pairs (the first 100) are checked the same way for JWT and UUID values, and the value is replaced when the parameter name is `code`, `state`, `token`, `access_token`, `id_token`, `refresh_token`, `nonce`, `session_state`, `sid` or `v`.

This affects anomaly scoring only. The rule engine still reads the original path, so an attack placed inside one of these parameters is still matched by the rules. The `AnomalyResult` carries a `drivers` list (`entropy`, `length`, `burst`, `errorRate`, `enumeration`) naming the signals that contributed, and a trigger "Benign high-entropy token discounted (...)" lists the token kinds when a discount applied. In the repository's ReDoS tests, 10,000-character adversarial payloads (dash runs, repeated `-eyJ`, `?&=` storms and similar) are stripped in under 1 ms each.

| Feature | Formula | Trigger and points |
|---|---|---|
| Shannon entropy | H = -sum(p * log2 p) over characters of the payload | payload length 24 or more and H above 4.3 bits: clamp(H - 4.3, 0, 1) * 20 |
| Burst rate | maximum requests in any one minute from the IP | 30 or more: clamp((rate - 30) / 120, 0, 1) * 25 |
| Error ratio | errors / total for the IP (HTTP status 400 or above, or failed SSH auth) | IP has 10 or more events and ratio 0.4 or more: clamp((ratio - 0.4) / 0.5, 0, 1) * 30 |
| Unique endpoint ratio | distinct endpoints / total for the IP | IP has 15 or more events and ratio above 0.7: clamp((ratio - 0.7) / 0.3, 0, 1) * 15 |
| Length z-score | (payload length - mean) / standard deviation over the input | z above 2: clamp((z - 2) / 4, 0, 1) * 15 |

Each fired trigger adds a human-readable string such as "High URL entropy: 4.71 bits" that the UI shows.

### 4. Fusion (`src/lib/detection/fusion.ts`)

```
if rules matched:   risk = min(100, round(rule.confidence + 0.1 * anomaly.score))
else:               risk = min(cap, anomaly.score)
                    cap = 19 (UNCORROBORATED_CAP) if every driver is entropy or length
                    cap = 64 (ANOMALY_ONLY_CAP)   otherwise

isThreat = risk >= 40
```

Severity on `risk`: Critical at 85 or more, High at 65, Medium at 40, Low at 20, otherwise Benign. A line is a threat from Medium upward. The 64 cap means anomaly evidence alone never rises above Medium. The 19 cap applies when the score comes only from entropy and length: with no burst, error-ratio or enumeration corroboration, the line stays Benign. The cost is that a non-signature high-entropy payload, for example encoded shellcode in an OAuth or session parameter, no longer reaches the Medium safety net unless the same IP also shows burst or error behavior. When no rule matched and the line is a threat, its category is "Anomalous Behavior". `fuse` also supports `rules` and `anomaly` modes, which the benchmark uses for the ablation.

### 5. Custom rules (`src/lib/rules/`, browser only)

Users add regex rules in the Rules dialog (`RulesModal`). Each rule has a target field (path, user agent, message or raw line), a category, a severity (Critical 95, High 80, Medium 60, Low 40 as rule confidence), and an enabled flag.

- Validation (`validate.ts`): 1 to 200 characters, must compile, no backreferences (numbered or named), no lookahead or lookbehind, no nested quantifiers or quantified alternation groups such as `(a+)+` or `(a|aa)*`, brace counts of at most 100, at most 10 quantifiers. A runtime timing probe then runs the pattern on `a` repeated 8, 32, 128, 512 and 5,000 times followed by `!`, and rejects it if any run takes over 5 ms.
- Storage (`storage.ts`): rules are saved in `localStorage` under `logsentinel.customRules`. Stored rules are re-validated on load. They are never sent to the server.
- Scoring (`apply.ts`): `applyCustomRules` tests each enabled rule against the field (cut at 8,000 characters) of events already returned by the server, appends a `CUSTOM-<id>` match, picks the highest-confidence match as the category and recomputes risk, severity and threat flag with `fuse()`. `applyToResult` then rebuilds the summary and re-counts the timeline buckets so charts follow the new flags.

### 6. Defense exports (`src/lib/report/defense.ts`, `DefenseExports.tsx`)

Generated in the browser from the current scan's events. Three outputs:

- Nginx deny list: one `deny <ip>;` line per IP, with instructions to save it under `conf.d` and include it.
- Firewall script: a bash script with `set -euo pipefail`, an `IPS` array, and a `--dry-run` flag that prints each command with a `[dry-run]` prefix. It uses `ufw deny from` when ufw exists, and otherwise `iptables` (or `ip6tables` for IPv6 addresses) with a check-before-insert. It requires root unless `--dry-run` is given.
- Sigma rule: one rule for the most frequent detected category, with ATT&CK tags and references, a `logsource` of `webserver` (or `linux/sshd` for brute force and stuffing), and detection tokens taken from what the matched events contained, split into `cs-uri-query` and `cs-uri-stem`. The level is the highest severity seen. The rule id is a deterministic UUID derived from category and date. Values are written as single-quoted YAML scalars with control characters removed.

Only source IPs from High and Critical events that pass a strict IPv4/IPv6 validator are included; the validator is the only gate between log text and generated shell or nginx output. Private, loopback and link-local addresses are skipped. The app never executes anything it generates.

### 7. Playbook generation (`src/lib/playbook/`)

- Provider choice (`auto`): a key pasted in the UI wins (`gsk_` prefix means Groq, anything else Gemini), then `GEMINI_API_KEY`, then `GROQ_API_KEY`, then offline.
- Offline playbooks (`offline.ts`) cover every category with fixed ATT&CK mappings: SQL injection, XSS, path traversal, command injection and SSRF map to T1190 (Initial Access), JWT abuse to T1550.001, brute force to T1110.001, credential stuffing to T1110.004, vulnerability scanner to T1595.002, and anomalous behavior to T1595.
- Model calls use JSON output with a response schema (Gemini) or JSON mode (Groq), temperature 0.2 and a 12 second timeout. Defaults are `gemini-2.5-flash` and `llama-3.3-70b-versatile`, overridable with `GEMINI_MODEL` and `GROQ_MODEL`.
- The reply is validated, then command filtering applies. Category and severity are replaced with the engine's values. If no command survives the filter, the offline commands are used.

### 8. Storage and reports

`history.ts` writes to the Supabase `scans` table when both public Supabase variables are set, and otherwise (or on any error) to localStorage under `logsentinel.history`. It keeps 20 scans and the top 300 flagged events per scan. PDF reports include summary tables, the top 100 flagged events and suggested containment for the top IPs. CSV export covers the flagged events with a formula-injection guard.

### 9. Live ingestion (`src/app/api/ingest/route.ts`, `src/lib/ingest/store.ts`)

```mermaid
sequenceDiagram
  participant C as curl, webhook or Live Stream generator
  participant API as POST /api/ingest
  participant ENG as analyzeLogs
  participant ST as Ingest store
  participant UI as Live Stream tab
  C->>API: {"logLine": string or string[]}, optional x-ingest-token
  API->>API: check token, validate JSON, limits (500 lines, 8,000 chars per line)
  API->>ENG: lines joined into one batch
  ENG-->>API: scored events
  API->>ST: push(events, source)
  API-->>C: events, latencyMs, stored
  loop every 2 s
    UI->>ST: GET /api/ingest?since=cursor
    ST-->>UI: new events after cursor
  end
```

- Input: `{"logLine": string | string[]}` (or `logLines`). Each string is split on newlines, blank lines are dropped, and more than 500 lines or any line over 8,000 characters returns 413. Bad JSON or wrong types return 400. JSON lines are parsed like any other format.
- Batch context: all lines of one request go through `analyzeLogs` together, so per-IP SSH, JSON auth and burst rules see the whole batch. Six failed SSH logins in one array are flagged as Brute Force.
- Auth and CORS: if `INGEST_TOKEN` is set, POST and GET need the `x-ingest-token` header, checked with a SHA-256 digest and `timingSafeEqual`. CORS allows any origin so webhooks can post from anywhere.
- Feed: `GET /api/ingest?since=<seq>&limit=<n>` returns events with a larger sequence number and the new cursor. `since=latest` returns the current cursor with no events, so a new client starts from now.
- Store: with `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY` set, events are inserted into `ingest_events` (identity `seq`, `received_at`, `source`, `event` as jsonb). Otherwise, or if Supabase errors, they go to an in-memory ring buffer of 500 events. Raw lines are cut at 2,000 characters before storage. The POST response reports which backend served it in `stored`.
- Serverless limit: the memory buffer lives in one process. On Vercel, a POST and the next poll can be served by different instances that do not share memory, so webhook events can be missed. The feed is reliable across instances only with Supabase configured. Locally, one dev server holds one buffer, so memory mode is reliable.
- Live Stream tab: a generator posts mixed Apache and SSH traffic (about 1 to 2 events per second, source `live-feed`) and a separate poller reads the feed every 2 s. Events with source `webhook` get a Webhook badge. The tab shows four KPIs, a 60 second timeline in 5 second buckets, and curl and PowerShell snippets.

## Everyday Threat Inspector (`src/lib/inspector/`, `src/app/api/inspect/route.ts`)

A second, independent pipeline for non-technical users. It checks one pasted URL, message or command and returns a verdict with plain-English reasons. It shares no code with the log pipeline.

```mermaid
flowchart TD
  IN["Pasted input (max 20,000 chars)"] --> DM["detectMode: auto, url, message or command"]
  DM --> URL["analyzeUrl"]
  DM --> MSG["analyzeMessage"]
  DM --> CMD["analyzeCommand"]
  URL --> SC["scoring: weighted flags to riskScore, verdict, category"]
  MSG --> SC
  CMD --> SC
  SC --> RES["InspectResult (engine offline)"]
  RES -->|"only if explainWithAI is true and a key exists"| EX["explain: Gemini or Groq rewrites wording"]
  EX --> OUT["Result with reworded text, or offline fallback on any error"]
  RES --> OUT
```

- Mode detection (`index.ts`): command-like text (known shell or Windows tools, pipe-to-shell, encoded PowerShell) is a command, a single whitespace-free token that looks like an address is a URL, and everything else is a message. A mode chosen in the UI or API skips detection.
- Analyzers return flags `{title, evidence, plainEnglishWhy, severity}` plus an internal threat category and optional weight. They never fetch or resolve a URL and never execute input. A thrown error yields no flags instead of a failure.
- Scoring (`scoring.ts`): flag weights (high 45, medium 17, low 6, or an explicit override) are sorted from largest to smallest and each is multiplied by 0.8 to the power of its position, summed and capped at 100. A score of 70 or more is Dangerous, 30 to 69 Suspicious, below 30 Safe. The category comes from the heaviest flag, with ties broken by a fixed priority list. The advice text for each category is fixed.
- Performance: scanning is linear-time. 20,000-character adversarial inputs measured 1.5 ms or less locally.
- Route (`POST /api/inspect`): validates the JSON body (400 for bad JSON, mode, provider or flag types; 413 above 20,000 characters), runs `inspect`, and calls the explainer only when `explainWithAI` is `true`. The optional `x-llm-api-key` header is forwarded only to the chosen provider and is never logged or returned.

AI boundary: the model never decides anything. `enhanceExplanation` sends the verdict and category as fixed values, the flag titles and evidence, and the pasted text cut to 2,000 characters inside an `<<<UNTRUSTED_INPUT ... UNTRUSTED_INPUT>>>` block with control characters and delimiter runs removed. The reply must be JSON that passes validation. It can replace only each flag's `plainEnglishWhy`, `whatToDoNow` and `howToPreventNextTime`. Verdict, score, category, flag list and evidence are copied from the offline result. With no key, a timeout (12 s), a 429, an auth error, bad JSON or failed validation, the offline result is returned with a `fallbackReason`.

Known limits: heuristic checks, English-centric phrase lists, no reputation or threat-intelligence lookups, and a heuristic registrable-domain split instead of the full public suffix list. Some lures score only Suspicious, so the advice always says to verify through a trusted channel.

## Why hybrid instead of a standalone LLM

| Concern | Rules + anomaly (decides) | LLM-only | Our choice |
|---|---|---|---|
| Latency | About 11.94 ms per 1,000 lines on the benchmark machine (the 4,161-line run averages 49.70 ms) | A network call per line or batch; the playbook call has a 12 s timeout | Detect locally, call an LLM only for flagged events the user opens |
| Cost | No per-line cost | Per-token cost or free-tier quota burned by every benign line | LLM used only for playbook text, and optional |
| Determinism | Same input gives the same verdict | Output can vary run to run | Verdict is deterministic; model temperature 0.2 applies only to playbook text |
| Offline use | Works with no network | Needs a provider | Offline MITRE playbook as fallback |
| Prompt injection | Log text never changes the verdict | Attacker-controlled log text sits inside the prompt that decides | Log text is delimited as untrusted data, and the model's category and severity are discarded |
| Explainability | Rule IDs, confidences and feature values are shown | A free-text justification that cannot be checked | Every alert cites rule IDs and anomaly triggers |

The anomaly layer is kept for explainability and as a safety net for unknown patterns, capped at Medium. On the current synthetic benchmark it contributes no measured lift (anomaly-only recall 0.0063; see the ablation in the README), so its value on real traffic is an open question. The benign-token suppression did not change any benchmark metric either, so it is a guard against regressions and a clearer explanation, not a measured gain.

## Known gaps

- No rate limiting on the API routes, and no authentication on `/api/analyze` and `/api/playbook`. `/api/ingest` is protected only if `INGEST_TOKEN` is set.
- Detection context (per-IP counts, z-score mean) is per upload or per ingest request only; there is no sliding window across requests.
- The ingest memory buffer is best-effort on serverless hosts, and the Supabase policies in `schema.sql` are demo grade (anon insert and select).
- Benign-token suppression removes the anomaly-only safety net for non-signature high-entropy payloads inside the suppressed parameters.
- DNS names that resolve to internal hosts and forged JWTs with a normal header are not detected.
- The benchmark is synthetic, so the numbers in `src/data/eval-metrics.json` are an upper bound on real performance.
