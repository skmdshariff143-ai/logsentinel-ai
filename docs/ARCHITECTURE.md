# Architecture

LogSentinel AI has one rule: deterministic code decides what is a threat, and an LLM only helps write the response. Everything below is taken from the source under `src/`.

## Data flow

```mermaid
flowchart TD
  subgraph Browser
    IN["Upload .log/.txt or demo preset"]
    DASH["Dashboard: Overview, Triage, Evaluation, History, Live Stream"]
    HOOK["Webhook or Live Stream generator"]
    TRI["Triage drawer: playbook panel"]
    HIST[("History: Supabase or localStorage")]
    REP["Reports: jsPDF and CSV"]
  end
  subgraph Server["Next.js API routes (Node runtime)"]
    AN["POST /api/analyze"]
    ING["POST and GET /api/ingest"]
    STO[("Ingest store: Supabase or memory")]
    PAR["Parser"]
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
  DASH -->|flagged event| PB
  PB --> LLM
  PB --> OFF
  LLM --> FIL
  OFF --> FIL
  FIL --> TRI
  DASH --> HIST
  HIST --> REP
```

In the code, the offline playbook's own commands are built from a validated IP and are returned directly. The command filter only runs on model output. The diagram shows both paths ending at the triage panel for simplicity. Both entry points call the same `analyzeLogs` pipeline. `/api/ingest` additionally writes the scored events to the ingest store, and the Live Stream tab reads them back with `GET /api/ingest`.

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

Each non-empty line is matched against two regular expressions.

- Apache combined log: IP, timestamp, request (method, path, protocol), status, bytes, referrer, user agent.
- SSH (`sshd`) syslog lines: event type is one of `failed_password`, `invalid_user`, `accepted`, `disconnect`, `other`, plus username, IP and port. SSH lines carry no year, so a reference year is supplied.

Anything else becomes format `unknown` with no IP, and is never flagged by the rules.

### 2. Rule engine (`src/lib/detection/ruleEngine.ts`)

Web text (path and query string, or user agent) is normalized first: `+` becomes a space, URL decoding is applied up to 3 times to catch double encoding, then lowercased. Signatures run on the normalized text.

| Rule IDs | Category | What they match | Confidence |
|---|---|---|---|
| SQLI-001 to 008 | SQL Injection | UNION SELECT (95), boolean tautology (90), time-based blind (93), schema enumeration (92), quote plus comment (80), stacked query (90), error/extraction functions (88), ORDER BY probing (75) | 75 to 95 |
| XSS-001 to 006 | Cross-Site Scripting | script tag (95), javascript: URI (90), inline event handler (90), svg/iframe/object/embed (85), document.cookie and similar (88), alert/eval/fromCharCode (80) | 80 to 95 |
| PT-001 to 005 | Path Traversal | `../` (92), sensitive unix files (94), sensitive Windows files (92), null byte (85), php://, file:// wrappers (88) | 85 to 94 |
| CMD-001 to 005 | Command Injection | metacharacter plus command (95), backticks (90), `$(...)` and `${IFS}` (90), `&&`/`||` chains and reverse shells (92), Shellshock and JNDI (96) | 90 to 96 |
| SCAN-001 | Vulnerability Scanner | known scanner user agents such as sqlmap, nikto, nmap, gobuster, nuclei (95) | 95 |
| SCAN-002 | Vulnerability Scanner | probing burst: an IP with 5 or more 4xx responses on sensitive paths (.env, .git, wp-login, phpmyadmin, admin and others), applied to each such failed request | 85 |
| SSH-001 | Brute Force | failed SSH logins from an IP that crossed a threshold | 85 |
| SSH-002 | Credential Stuffing | same, and the IP tried 4 or more distinct usernames | 88 |
| SSH-003 | Brute Force or Credential Stuffing | successful login after the threshold line: probable compromise | 99 |

SSH rules use per-IP context built across the whole file. An IP is marked as attacking at the first failure where any of these holds:

- 5 failures inside a 60 second window,
- 10 or more failures in total, and failures exceed twice the number of accepted logins from that IP (this is the precision guard for NAT-shared office IPs with many good logins),
- 4 or more distinct usernames tried.

Once an IP is marked, every failed or invalid-user line from it matches SSH-001 or SSH-002.

Rule confidence for a line is the highest matching confidence plus 2 for each additional distinct rule, capped at 99. Matches are sorted, and the top match decides the category.

### 3. Anomaly engine (`src/lib/detection/anomalyEngine.ts`)

The payload is the URL path for Apache and the username for SSH. Per-IP statistics are computed over the whole file (or, for `/api/ingest`, over the lines of one request). Each signal adds points when its trigger condition holds, and the total is capped at 100.

Before entropy and the length z-score are computed, `discountBenignTokens` replaces known benign tokens in the payload with the placeholder `<X>`:

| Token kind | What is replaced |
|---|---|
| JWT | `eyJ...` with three bounded base64url segments |
| UUID | the standard 8-4-4-4-12 hex form |
| OAuth/session param | the value of `code`, `state`, `token`, `access_token`, `id_token`, `refresh_token`, `nonce`, `session_state`, `sid` or `v` |
| static asset hash | everything under `/_next/static/`, and the hash segment of file names ending in `.js`, `.css`, `.woff`, `.woff2`, `.map`, `.png` or `.svg` |

This affects anomaly scoring only. The rule engine still reads the original path, so an attack placed inside one of these parameters is still matched by Layer 1. The scored `AnomalyResult` also carries a `drivers` list (`entropy`, `length`, `burst`, `errorRate`, `enumeration`) naming the signals that contributed, and a trigger "Benign high-entropy token discounted (...)" lists the token kinds when a discount applied.

Hardening: the token regexes use bounded quantifiers (for example `{6,64}` for asset hashes, bounded JWT segments) and the asset-hash scan runs only when the path ends in an asset extension. An earlier draft of the hash pattern was quadratic on long runs of `-`; code review caught it. Adversarial 40-line inputs now run in about 140 ms or less.

| Feature | Formula | Trigger and points |
|---|---|---|
| Shannon entropy | H = -sum(p * log2 p) over characters of the payload | payload length 24 or more and H above 4.3 bits: clamp(H - 4.3, 0, 1) * 20 |
| Burst rate | maximum requests in any one minute from the IP | 30 or more: clamp((rate - 30) / 120, 0, 1) * 25 |
| Error ratio | errors / total for the IP (HTTP status 400 or above, or failed SSH auth) | IP has 10 or more events and ratio 0.4 or more: clamp((ratio - 0.4) / 0.5, 0, 1) * 30 |
| Unique endpoint ratio | distinct endpoints / total for the IP | IP has 15 or more events and ratio above 0.7: clamp((ratio - 0.7) / 0.3, 0, 1) * 15 |
| Length z-score | (payload length - mean) / standard deviation over the file | z above 2: clamp((z - 2) / 4, 0, 1) * 15 |

Each fired trigger adds a human-readable string such as "High URL entropy: 4.71 bits" that is shown in the UI.

### 4. Fusion (`src/lib/detection/fusion.ts`)

```
if rules matched:   risk = min(100, round(rule.confidence + 0.1 * anomaly.score))
else:               risk = min(cap, anomaly.score)
                    cap = 19 (UNCORROBORATED_CAP) if every driver is entropy or length
                    cap = 64 (ANOMALY_ONLY_CAP)   otherwise

isThreat = risk >= 40
```

Severity thresholds on `risk`: Critical at 85 or more, High at 65 or more, Medium at 40 or more, Low at 20 or more, otherwise Benign. A line is a threat from Medium upward. The 64 cap means anomaly evidence alone can never rise above Medium. The 19 cap applies when the anomaly score comes only from entropy and/or length: with no burst, error-ratio or enumeration corroboration, such a line stays Benign (19 is below the Low threshold of 20). The cost is that a non-signature high-entropy payload, for example encoded shellcode in an OAuth or session parameter, no longer reaches the Medium safety net unless the same IP also shows burst or error behavior. When no rule matched and the line is a threat, its category is "Anomalous Behavior". The same function also supports `rules` and `anomaly` modes, which the benchmark uses for the ablation.

### 5. Playbook generation (`src/lib/playbook/`)

- Provider choice (`auto`): a key pasted in the UI wins (`gsk_` prefix means Groq, anything else Gemini), then `GEMINI_API_KEY`, then `GROQ_API_KEY`, then offline.
- Offline playbooks (`offline.ts`) cover every category, with fixed ATT&CK mappings: the four web attack categories map to T1190 (Initial Access), Brute Force to T1110.001, Credential Stuffing to T1110.004 (Credential Access), Vulnerability Scanner to T1595.002 (Reconnaissance), and Anomalous Behavior to T1595.
- Model calls use JSON output with a response schema (Gemini) or JSON mode (Groq), temperature 0.2, and a 12 second timeout. Defaults are `gemini-2.5-flash` and `llama-3.3-70b-versatile`.
- The reply is validated, then command filtering applies. Category and severity are replaced with the engine's values. If no command survives the filter, the offline commands are used.

### 6. Storage and reports

`history.ts` writes to the Supabase `scans` table when both public Supabase variables are set, and otherwise (or on any error) to localStorage under `logsentinel.history`. It keeps 20 scans and the top 300 flagged events per scan. PDF reports include summary tables, the top 100 flagged events and suggested containment for the top IPs. CSV export covers the flagged events with a formula-injection guard.

### 7. Live ingestion (`src/app/api/ingest/route.ts`, `src/lib/ingest/store.ts`)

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

- Input: `{"logLine": string | string[]}` (or `logLines`). Each string is split on newlines, blank lines are dropped, and more than 500 lines or any line over 8,000 characters returns 413. Bad JSON or wrong types return 400.
- Batch context: all lines of one request go through `analyzeLogs` together, so per-IP SSH and burst rules see the whole batch. Six failed SSH logins in one array are flagged as Brute Force.
- Auth and CORS: if `INGEST_TOKEN` is set, POST and GET need the `x-ingest-token` header, checked with a SHA-256 digest and `timingSafeEqual`. CORS allows any origin so webhooks can post from anywhere.
- Feed: `GET /api/ingest?since=<seq>&limit=<n>` returns events with a larger sequence number and the new cursor. `since=latest` returns the current cursor with no events, so a new client starts from now.
- Store: with `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_ANON_KEY` set, events are inserted into the `ingest_events` table (identity `seq`, `received_at`, `source`, `event` as jsonb). Otherwise, or if Supabase errors, they go to an in-memory ring buffer of 500 events. Raw lines are cut at 2,000 characters before storage. The POST response reports which backend served it in `stored`.
- Serverless limit: the memory buffer lives in one process. On Vercel, a POST and the next poll can be served by different instances that do not share memory, so webhook events can be missed. Cross-terminal delivery on the live site is reliable only with Supabase configured. Locally, one dev server holds one buffer, so memory mode is reliable.
- Live Stream tab: a generator posts mixed Apache and SSH traffic (about 1 to 2 events per second, source `live-feed`) and a separate poller reads the feed every 2 s. Events with source `webhook` get a Webhook badge in the alert feed. The tab shows four KPIs, a 60 second timeline in 5 second buckets, and curl and PowerShell snippets for a test SQL injection line and a 6-line SSH batch.
- Measured locally (POST `latencyMs`): a single SQL injection line scored Critical in 0.39 ms and a 6-line SSH batch scored Critical Brute Force in 0.98 ms. Both curl requests showed up in the live feed within one 2 s poll.

## Why hybrid instead of a standalone LLM

| Concern | Rules + anomaly (decides) | LLM-only | Our choice |
|---|---|---|---|
| Latency | Measured about 13.88 ms per 1,000 lines on the author's machine (3,450-line batch averages 47.87 ms) | A network call per line or batch; the playbook call has a 12 s timeout | Detect locally, call an LLM only for flagged events the user opens |
| Cost | No per-line cost | Per-token cost or free-tier quota burned by every benign line | LLM used only for playbook text, and optional |
| Determinism | Same input gives the same verdict | Output can vary run to run | Verdict is deterministic; model temperature 0.2 applies only to playbook text |
| Offline use | Works with no network | Needs a provider | Offline MITRE playbook as fallback |
| Prompt injection | Log text never changes the verdict | Attacker-controlled log text sits inside the prompt that decides | Log text is delimited as untrusted data, and the model's category and severity are discarded |
| Explainability | Rule IDs, confidences and feature values are shown | A free-text justification that cannot be checked | Every alert cites rule IDs and anomaly triggers |

The anomaly layer is kept for explainability and as a safety net for unknown patterns, capped at Medium. On the current synthetic benchmark it contributes no measured lift (anomaly-only recall 0.0063, see the ablation in the README), so its value on real traffic is an open question. The benign-token suppression did not change any benchmark metric either: the old engine scored the new benign lines identically, so it is a guard against regressions and a clearer explanation, not a measured gain.

## Known gaps

- No rate limiting on the API routes, and no authentication on `/api/analyze` and `/api/playbook`. `/api/ingest` is protected only if `INGEST_TOKEN` is set.
- Detection context (per-IP counts, z-score mean) is per upload or per ingest request only; there is no sliding window across requests.
- The ingest memory buffer is best-effort on serverless hosts, and the `ingest_events` Supabase policies are demo grade (anon insert and select).
- Benign-token suppression removes the anomaly-only safety net for non-signature high-entropy payloads inside the suppressed parameters.
- Benchmark is synthetic, so the numbers in `src/data/eval-metrics.json` are an upper bound on real performance.
