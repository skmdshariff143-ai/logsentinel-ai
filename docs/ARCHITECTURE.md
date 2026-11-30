# Architecture

LogSentinel AI has one rule: deterministic code decides what is a threat, and an LLM only writes optional advisory text (playbooks and parts of investigation briefs, see [AI_DATA_FLOW.md](AI_DATA_FLOW.md)). Everything below is taken from the source under `src/`.

## Data flow

```mermaid
flowchart TD
  subgraph Browser
    IN["Upload .log/.txt or demo preset"]
    DASH["Dashboard: Investigations, Compare, Shared Wi-Fi demo, Overview, Raw Events, Evaluation, History"]
    TRI["Triage drawer: playbook panel"]
    HIST[("History: Supabase or localStorage")]
    REP["Reports: jsPDF and CSV"]
  end
  subgraph Server["Next.js API routes (Node runtime)"]
    AN["POST /api/analyze"]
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
  AN --> PAR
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

In the code, the offline playbook's own commands are built from a validated IP and are returned directly. The command filter only runs on model output. The diagram shows both paths ending at the triage panel for simplicity.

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
    API->>LLM: prompt with LOG_DATA block, JSON mode, 12 s timeout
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

Each non-blank line is matched against the Apache and SSH regular expressions.

- Apache combined or common format: IP, timestamp, request (method, path, protocol), status, bytes, and referrer and user agent when present.
- SSH (`sshd`) syslog lines: event type is one of `failed_password`, `invalid_user`, `accepted`, `disconnect`, `other`, plus username, IP and port. SSH lines carry no year, so a reference year is supplied.

Anything else, including JSON lines, does not become an event. The import report counts it as skipped, with a reason. Line splitting and input limits are in `lines.ts`.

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
| SSH-003 | Brute Force or Credential Stuffing | successful login after the threshold line from the same source (source-level signal; account and time window are checked separately) | 99 |

SSH rules use per-IP context built across the whole file. An IP is marked as attacking at the first failure where any of these holds:

- 5 failures inside a 60 second window,
- 10 or more failures in total, and failures exceed twice the number of accepted logins from that IP (this is the precision guard for NAT-shared office IPs with many good logins),
- 4 or more distinct usernames tried.

Once an IP is marked, every failed or invalid-user line from it matches SSH-001 or SSH-002.

Rule confidence for a line is the highest matching confidence plus 2 for each additional distinct rule, capped at 99. Matches are sorted, and the top match decides the category.

### 3. Anomaly engine (`src/lib/detection/anomalyEngine.ts`)

The payload is the URL path for Apache and the username for SSH. Per-IP statistics are computed over the whole file. Each signal adds points when its trigger condition holds, and the total is capped at 100.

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
else:               risk = min(64, anomaly.score)

isThreat = risk >= 40
```

Severity thresholds on `risk`: Critical at 85 or more, High at 65 or more, Medium at 40 or more, Low at 20 or more, otherwise Benign. A line is a threat from Medium upward. The 64 cap means anomaly evidence alone can never rise above Medium. When no rule matched and the line is a threat, its category is "Anomalous Behavior". The same function also supports `rules` and `anomaly` modes, which the benchmark uses for the ablation.

### 5. Playbook generation (`src/lib/playbook/`)

- Provider choice (`auto`): an `x-llm-api-key` header wins (`gsk_` prefix means Groq, anything else Gemini), then `GEMINI_API_KEY`, then `GROQ_API_KEY`, then offline. The UI offers no way to enter a key.
- Offline playbooks (`offline.ts`) cover every category, with fixed ATT&CK mappings: the four web attack categories map to T1190 (Initial Access), Brute Force to T1110.001, Credential Stuffing to T1110.004 (Credential Access), Vulnerability Scanner to T1595.002 (Reconnaissance), and Anomalous Behavior to T1595.
- Model calls use JSON output with a response schema (Gemini) or JSON mode (Groq), temperature 0.2 (not sent to `gemini-4-*` models), and a 12 second timeout. Defaults are `gemini-4-hydrogen` and `llama-3.3-70b-versatile`.
- The reply is validated, then command filtering applies. Category and severity are replaced with the engine's values. If no command survives the filter, the offline commands are used.

### 6. Storage and reports

`history.ts` writes to the Supabase `scans` table when both public Supabase variables are set, and otherwise (or on any error) to localStorage under `logsentinel.history`. It keeps 20 scans and the top 300 flagged events per scan. PDF reports include summary tables, the top 100 flagged events and suggested containment for the top IPs. CSV export covers the flagged events with a formula-injection guard.

## Why hybrid instead of a standalone LLM

| Concern | Rules + anomaly (decides) | LLM-only | Our choice |
|---|---|---|---|
| Latency | About 10.9 ms per 1,000 lines in the committed `eval-metrics.json` | A network call per line or batch; the playbook call has a 12 s timeout | Detect locally, call an LLM only for flagged events the user opens |
| Cost | No per-line cost | Per-token cost or free-tier quota burned by every benign line | LLM used only for playbook and brief text, and optional |
| Determinism | Same input gives the same verdict | Output can vary run to run | Verdict is deterministic; model text does not change it |
| Offline use | Works with no network | Needs a provider | Offline MITRE playbook as fallback |
| Prompt injection | Log text never changes the verdict | Attacker-controlled log text sits inside the prompt that decides | Log text is delimited as untrusted data, and the model's category and severity are discarded |
| Explainability | Rule IDs, confidences and feature values are shown | A free-text justification that cannot be checked | Every alert cites rule IDs and anomaly triggers |

The anomaly layer is kept for explainability and as a safety net for unknown patterns, capped at Medium. On the current synthetic benchmark it contributes no measured lift (see the ablation in the README), so its value on real traffic is an open question.

## Known gaps

- No authentication. `/api/analyze`, `/api/brief`, `/api/playbook` and note saves are rate limited in memory per server instance; see [Request limits](../README.md#request-limits).
- Detection context (per-IP counts, z-score mean) is per upload only.
- Benchmark is synthetic, so the numbers in `src/data/eval-metrics.json` are an upper bound on real performance.
