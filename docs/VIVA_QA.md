# Viva questions and answers

Answers use only what is in the code and in `src/data/eval-metrics.json`. Where something is a design proposal and not built, it says so.

## 1. How does AI help in cyber security here, and where does it stop?

Two kinds of automation are used. A statistical anomaly engine scores each line from numeric features, and an optional LLM (Gemini or Groq) writes the incident playbook. The detection verdict comes from deterministic rules plus the anomaly score, never from the LLM. That keeps the part that must be reliable testable (14 test files, 252 passing tests) and limits the LLM to drafting text an analyst reviews. Nothing the app suggests is executed automatically.

## 2. How does your anomaly detection work, and does it help?

Five per-line or per-IP features: Shannon entropy of the payload, peak requests per minute from the IP, the IP's error ratio, its unique-endpoint ratio, and a length z-score over the file. Each has a trigger threshold and a point weight (for example error ratio of 0.4 or more on an IP with at least 10 events, up to 30 points). The sum is capped at 100.

Honest answer on value: in the ablation, anomaly-only recall is 0.0063 (F1 0.0125) and hybrid equals rules-only (recall 0.9056, F1 0.9504). On this data the anomaly layer adds no measured lift. It adds explainability (the triggers are shown to the analyst) and a safety net: anomaly evidence alone is capped at risk 64, so it can reach Medium but never High or Critical. Entropy and length evidence on their own are capped even lower (see question 12).

## 3. How do you use MITRE ATT&CK?

Every category maps to a technique in the offline playbook: SQL injection, XSS, path traversal and command injection map to T1190 Exploit Public-Facing Application (Initial Access). Brute force maps to T1110.001 and credential stuffing to T1110.004 (Credential Access). Scanners map to T1595.002 (Reconnaissance), and generic anomalies to T1595. The playbook gives the tactic, technique ID and name, a plain-English explanation, containment commands and hardening steps. When an LLM writes the playbook, the category and severity are still overwritten with the engine's values, so ATT&CK labels for the event cannot be changed by log content. The mapping is coarse: all four web attack categories share T1190, and the command injection text only mentions follow-on T1059 in prose.

## 4. Precision versus recall: what trade-off did you make, and why does it matter in a SOC?

Alert fatigue is the reason precision matters: every false positive costs analyst time, and a noisy tool gets ignored. The design leans toward precision. Rule confidences are high, the threat threshold is 40, and anomaly-only alerts are capped at Medium. On the benchmark: precision 1.0, recall 0.9056, FPR 0, with 105 false negatives and no false positives (1,007 TP, 2,338 TN).

The cost shows up as misses: SQL injection recall is 0.7063, vulnerability scanner 0.7969, command injection 0.8659. A missed attack is usually worse than a noisy alert, so on real data I would tune the threshold toward recall for High-impact categories and accept more Medium alerts. I have not run that experiment.

## 5. What is Shannon entropy and why use it?

Entropy of a string is H = -sum(p * log2 p) over its characters, where p is each character's frequency. Repetitive text has low entropy, random or encoded text (base64, long hex, obfuscated payloads) has high entropy. The engine flags payloads of at least 24 characters with H above 4.3 bits, adding up to 20 points (at 5.3 bits or more). Because 20 points is below the threat threshold of 40, entropy cannot flag a line by itself. It only contributes together with other signals. Its weakness is that legitimate long tokens, such as session IDs, JWTs and OAuth codes in URLs, also have high entropy. The engine now replaces known benign tokens with a placeholder before computing entropy, and caps entropy-only evidence at Benign (question 12).

## 6. Why hybrid instead of just an LLM?

Latency (about 13.88 ms per 1,000 lines locally versus network calls and a 12 s timeout), cost (no per-line quota use), determinism (same file, same verdict), offline operation, prompt-injection exposure (log text never decides the verdict), and explainability (rule IDs and triggers can be checked). The LLM is used where it is strong: turning an already-flagged event into readable remediation text. The EvalTab in the app makes the same argument; the numbers behind it are the measured latency and the ablation above.

## 7. How did you evaluate it, and what are the limits of a synthetic benchmark?

`npm run evaluate` generates 3,450 labeled lines (1,112 attack, 2,338 benign; Apache and SSH) with `scripts/eval-data.ts`, runs the detector in hybrid, rules and anomaly modes, and writes precision, recall, F1, FPR, accuracy, a confusion matrix, per-category recall and latency (mean and p95 of 20 runs after 3 warm-ups) to `src/data/eval-metrics.json`.

The limits, which are also recorded in the file's `notes`:

- The dataset and the rules were written by the same person, so they share assumptions. The perfect precision is partly a product of that.
- Rules were not tuned against individual eval lines, but one precision guard was added after the first run exposed false positives (benign users sharing a NAT address in the SSH overall-failure rule). The reported precision is post-fix, and I say so openly because it is a form of looking at the test data.
- Recall is per line as "flagged as a threat", regardless of whether the category label matches.
- Real traffic is messier, so expect lower real-world precision and recall. Latency was measured on one machine.
- The newest block of the dataset (about 212 benign high-entropy lines and 32 attacks hidden in token parameters) did not change any metric, because the old engine scored the benign lines the same way. It guards against regressions; it is not evidence of lift.

A stronger evaluation would use public labeled datasets and an independent author for the attack generator. That is listed as future work.

## 8. What are the LLM risks, and how is prompt injection mitigated?

Risks: an attacker controls log text, and that text goes into a prompt. They could try to override instructions, steer the verdict, or get a dangerous command into the playbook. The model can also return malformed or hallucinated output.

Mitigations in the code:

- The LLM never decides whether an event is a threat, so injected text cannot hide an attack. Category and severity are overwritten with the engine's values.
- Log fields are placed in a `<<<LOG_DATA ... LOG_DATA>>>` block described as untrusted. Control characters and the delimiter strings are stripped from the data, and each field is length-capped.
- The source IP is validated as an IP literal or replaced with `<ATTACKER_IP>`.
- Output is JSON-schema constrained, then validated and length-capped.
- Containment commands pass an allowlist (`ufw`, `iptables`, `ip6tables`, `fail2ban-client`, `nginx`, `systemctl reload nginx`). They are rejected if they contain shell metacharacters, destructive verbs or any other IP. If none survive, the offline commands are used.

Prompt-level delimiting is a mitigation, not a guarantee. The command filter and the engine-owned verdict are the controls that do not depend on the model behaving.

## 9. What happens when the free tier fails or there is no internet?

`/api/playbook` has a 12 second timeout. On a timeout, a 429 or quota error, a rejected key, empty or invalid JSON, or a failed validation, it returns the offline playbook and a `fallbackReason` that the UI shows as a tooltip on the engine badge. With no key configured it goes straight to offline. Detection itself uses no network. Provider keys can come from environment variables or from the user's session (sessionStorage and a request header). The UI also caches playbooks per event and provider, and history falls back from Supabase to localStorage. The one dependency I cannot remove offline is the browser loading the app from the server.

## 10. How would this scale to production or a SIEM?

Webhook ingestion (`POST /api/ingest`) is built; the rest of this answer is a design proposal. Current limits: per-upload analysis capped at 2 MB or 20,000 lines, ingest requests capped at 500 lines, per-IP state held only for one upload or one ingest request, rate limiting absent, authentication limited to the optional `INGEST_TOKEN`, and two log formats.

Path to production:

- Ingest logs through a shipper (for example Filebeat, syslog forwarding or Kafka) into a queue, and run the detector as a streaming service with sliding-window per-IP state in a shared store such as Redis, instead of per-request batches.
- Add parsers for more formats and Sigma rule support, and map output to a standard schema so alerts can go to a SIEM as events, with persistent storage behind it.
- Add authentication, per-user row-level security and rate limiting on the API routes, and move provider keys to a secrets manager.
- Validate on public labeled datasets and on a replay of real traffic, and track precision per rule so noisy rules can be tuned or disabled.
- Keep the LLM out of the hot path: call it asynchronously for high-severity events only.

## 11. How does live ingestion work on serverless, and what are its limits?

`POST /api/ingest` takes `{"logLine": string | string[]}` (or `logLines`), with at most 500 lines per request and 8,000 characters per line. It runs the same parser, rules, anomaly engine and fusion as `/api/analyze` and returns the scored events with `latencyMs`. Lines in one request are analysed as one batch, so six failed SSH logins in one array are flagged as Brute Force, while six separate single-line requests are not, because there is no state between requests. Locally, a single SQL injection line scored Critical in 0.39 ms and a 6-line SSH batch scored Critical Brute Force in 0.98 ms.

The dashboard's Live Stream tab polls `GET /api/ingest?since=<seq>` every 2 seconds. Events are stored in a Supabase `ingest_events` table when the two `NEXT_PUBLIC_SUPABASE_*` variables are set, otherwise in an in-memory ring buffer of 500 events.

The limit is the memory mode. Each Vercel serverless instance has its own memory, so a webhook POST and the dashboard's next poll can hit different instances and the event never shows up. Locally, one server holds one buffer, so it is reliable. On the live site, cross-terminal webhook delivery is reliable only with Supabase configured; without it, it is best-effort. The scored response to the POST itself is unaffected. Other limits: an optional `INGEST_TOKEN` (header `x-ingest-token`) is the only access control, CORS is open on purpose for webhooks, there is no rate limiting, and the Supabase policies for `ingest_events` are demo grade. A production design would use a queue and a shared store (see question 10).

## 12. How do you suppress false positives from high-entropy tokens, and what does it cost?

Long random-looking values are normal in web traffic: JWTs, UUIDs, OAuth `code` and `state` parameters, hashed static assets under `/_next/static/` or `?v=`. Before the anomaly engine computes entropy and the length z-score, it replaces these with a placeholder. Layer 1 rules still see the original path, so an attack hidden in a parameter such as `state=` is still caught; all 32 such hidden attacks in the benchmark are detected. Fusion adds a second guard: if the anomaly score comes only from entropy and length, it is capped at `UNCORROBORATED_CAP = 19`, which is Benign. Burst rate or error-ratio corroboration keeps the 64 cap. Discounted alerts show "Benign high-entropy token discounted (...)".

Honest limits. First, no metric moved: the old engine scored the new benign lines identically, because one request could not reach the threat threshold on entropy alone, so this improves explainability and guards against regressions rather than giving measured lift. Second, the trade-off: it removes the anomaly-only safety net for non-signature high-entropy payloads, for example encoded shellcode in such a parameter, which now stays Benign unless a rule matches or the IP shows burst or error behavior. Third, an engineering lesson: the first version of the new regex was quadratic on long runs of `-`. Review caught it, and it now uses bounded quantifiers (`{6,64}`, bounded JWT segments) and an extension prefilter. Adversarial 40-line inputs run in about 140 ms or less.
