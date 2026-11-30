# AI data flow

Two features can send log-derived data to a model provider. **No live provider call was exercised**: provider behaviour
below comes from reading the code and from tests that mock the SDKs.

This page covers these two paths only, not log analysis or storage. `/api/health` sends nothing to a provider: it
reports which keys are configured, not whether a provider is reachable.

## Paths

| | Investigation brief (`/api/brief`) | Playbook (`/api/playbook`) |
|---|---|---|
| Trigger | The "Generate Investigation Brief" button, when the UI reports a server key. Otherwise, and for "Local Summary", the brief is built in the browser with no request. | **Automatic** when a flagged event's detail drawer opens, and on Retry (unflagged events request nothing). Cached per provider and event. |
| Leaves the browser | A structured packet: case ID, title, priority, risk score, category, format, source IP, time window, duration, counts, account names (max 15), rules (ID, description, threshold, counts, event IDs), anomaly scores and triggers, baseline flag and note, valid, failure and success-after-failure event IDs, login links (max 3), up to 40 events (ID, timestamp, action, account, target path, rule IDs, risk score), dataset source label, synthetic flag. No raw log lines. | Category, severity, risk score, source IP, path, username, rule IDs, anomaly triggers, chosen provider. No raw log line. |
| Leaves the server | The same packet after server-side re-validation, without dataset source, synthetic flag and duration, plus the list of allowed metric tokens and a system instruction. | A prompt with category, severity, risk score, source IP (replaced by a placeholder if not a valid IP), path (300 chars), username (64), rule IDs (10), triggers (5), and a system instruction. With the offline engine nothing leaves the server. |
| Redaction | In the browser and again on the server. | Path, username and triggers in the browser; all text fields again when the prompt is built. |
| Credentials | `GEMINI_API_KEY` (server only). | `GEMINI_API_KEY` or `GROQ_API_KEY` (server only). The route also accepts an `x-llm-api-key` header, see below. |
| Model | `GEMINI_MODEL`, default `gemini-4-hydrogen`. | Same for Gemini; `GROQ_MODEL`, default `llama-3.3-70b-versatile`. Auto order: header key, Gemini env key, Groq env key, offline. |
| Timeout | 14 s | 12 s |
| Rate limit and body cap | 10 requests per 60 s per client IP, in memory per server instance. Body cap 262,144 bytes. | 10 per 60 s, counted separately; offline requests count too. Body cap 32,768 bytes. |
| Server-key budget | Shared by both routes: 30 provider calls per 60 s and 200 per rolling 24 h (`AI_MINUTE_LIMIT`, `AI_DAILY_LIMIT`; `0` blocks all server-key calls), in memory per server instance. One reservation allows at most one HTTP request. | Same shared budget. A caller-supplied key does not consume it and never falls back to a server key. |
| No key | Local summary with a reason. | Offline template. |
| Timeout, provider error, invalid reply | Local summary with a reason. | Offline template with a reason. |
| Over the rate limit | HTTP 429; the panel shows the error and offers a local summary. | HTTP 429; the drawer shows the server's message and Retry. |
| Budget used up | HTTP 200 local summary with the reason "AI request budget reached ..."; no provider call. | HTTP 200 offline playbook with the same kind of reason; no provider call. |

How the limits count, which client address they use and what they do not cap are described in the
[README](../README.md#request-limits).

## Redaction and its limits

`redactSensitiveText` (`src/lib/investigation/localSummary.ts`) replaces values after `=`, `:` or `%3D` for names
containing password, passwd, pwd, secret, token, api key, session or cookie (and the exact name `auth`), Bearer and
Basic credentials, and plain email addresses. It also removes control characters and prompt delimiters.

It does **not** catch secrets in path segments, under other parameter names, in JSON bodies, in percent-encoded names or
emails (`%40`), or a password typed into the username field. **Source IPs, account names and request paths are sent.**
Upload content is treated as untrusted: it is delimited in both prompts and the model is told to ignore instructions in
it. That lowers, but does not remove, the risk of prompt injection.

## What is validated: brief

Observed facts are always computed in code from the packet. Model-written observed facts are ignored. Each model-written
interpretation, missing-evidence item and next check (at most 8 per list) is dropped unless:

1. Every inline or listed event ID is in this packet (inline scan is case-insensitive).
2. Every account of the case that it names is the account of at least one cited event.
3. Every IPv4 address is the case source IP or appears, as a whole address, in the target of a cited event.
4. It has no wording for an authentication outcome, access or compromise (for example logged in, logon, signs in,
   authenticates, success, accepted, got in, gained, obtained, shell, session established, access, compromise, breach,
   exfiltrate, attacker, hacked, took over). The only exceptions are narrow single-sentence forms:
   "Verify/Check/Confirm/Determine whether <subject> was/is/has ...", "Logs do not show whether <subject> was ..." and
   "No <kind> telemetry/logs are present/available/included". "attacker" is always rejected.
5. If it uses failed-login wording, it names a case account, and every named account has a cited `failed_password` or
   `invalid_user` event. Missing-evidence items skip this rule.
6. It has no digits or spelled-out counts (one to twenty, dozens, hundreds) once event IDs, IPv4 addresses and the
   case's rule IDs are removed. Counts come from code only.
7. It has no history or baseline wording. A missing-evidence item may, if it states an absence.

Full-width characters, unicode dashes and invisible characters are folded before these checks. Missing-evidence items
and next checks have no citation list, so only IDs written in the text count. The code-generated items, including the
unavailable-baseline notice, are not filtered and are always present. The number of dropped statements is stored in
`citationCheck.strippedStatements`. If nothing passes, the whole local summary is shown with a reason.

The rules reject when in doubt, so some true statements are dropped (for example "HTTP 200", "access logs", or "root
cause" in a case with a `root` account).

In short: event IDs are checked against this case and some pattern filters remove counts, other accounts and outcome
claims; remaining AI text can still be wrong. **Not validated:** meaning, causality, intent, outcomes phrased with other
words, severity wording, times and dates, counts spelled in other ways, IPv6 addresses, domains, paths, and accounts
that are not in the case. AI text is labelled as not verified. The server checks against the packet the browser sent; it
does not recompute it from the original log.

## What is validated: playbook

The reply must match the JSON shape; lengths are capped; category and severity are overwritten with the detector's
values; containment commands are filtered to an allowlist that may reference only the event's IP (if none survive, the
template commands are used). **Not validated:** the explanation, MITRE tactic and technique, confidence score and
hardening advice. Review every command before running it. The drawer states whether the offline template or an AI
provider produced the playbook.

## Browser-supplied key

`ApiKeyModal.tsx` is not imported anywhere, so the UI offers no way to enter a key and the `x-llm-api-key` path is
unreachable from it. The client still forwards a key found in `sessionStorage`, and the route accepts the header from any
HTTP caller. Such a key goes only to the chosen provider.
