# Viva questions and answers

Answers use only what is in the code and in `src/data/eval-metrics.json`. Where something is a design proposal and not built, it says so.

## 1. How does AI help in cyber security here, and where does it stop?

Two kinds of automation are used. A statistical anomaly engine scores each line from numeric features, and an optional LLM (Gemini or Groq) writes the incident playbook. The detection verdict comes from deterministic rules plus the anomaly score, never from the LLM. That keeps the part that must be reliable testable (182 passing tests) and limits the LLM to drafting text an analyst reviews. Nothing the app suggests is executed automatically.

## 2. How does your anomaly detection work, and does it help?

Five per-line or per-IP features: Shannon entropy of the payload, peak requests per minute from the IP, the IP's error ratio, its unique-endpoint ratio, and a length z-score over the file. Each has a trigger threshold and a point weight (for example error ratio of 0.4 or more on an IP with at least 10 events, up to 30 points). The sum is capped at 100.

Honest answer on value: in the ablation, anomaly-only recall is 0.0065 (F1 0.0129) and hybrid equals rules-only (recall 0.9028, F1 0.9489). On this data the anomaly layer adds no measured lift. It adds explainability (the triggers are shown to the analyst) and a safety net: anomaly evidence alone is capped at risk 64, so it can reach Medium but never High or Critical.

## 3. How do you use MITRE ATT&CK?

Every category maps to a technique in the offline playbook: SQL injection, XSS, path traversal and command injection map to T1190 Exploit Public-Facing Application (Initial Access). Brute force maps to T1110.001 and credential stuffing to T1110.004 (Credential Access). Scanners map to T1595.002 (Reconnaissance), and generic anomalies to T1595. The playbook gives the tactic, technique ID and name, a plain-English explanation, containment commands and hardening steps. When an LLM writes the playbook, the category and severity are still overwritten with the engine's values, so ATT&CK labels for the event cannot be changed by log content. The mapping is coarse: all four web attack categories share T1190, and the command injection text only mentions follow-on T1059 in prose.

## 4. Precision versus recall: what trade-off did you make, and why does it matter in a SOC?

Alert fatigue is the reason precision matters: every false positive costs analyst time, and a noisy tool gets ignored. The design leans toward precision. Rule confidences are high, the threat threshold is 40, and anomaly-only alerts are capped at Medium. On the benchmark: precision 1.0, recall 0.9028, FPR 0, with 105 false negatives and no false positives (975 TP, 2158 TN).

The cost shows up as misses: SQL injection recall is 0.6917, vulnerability scanner 0.7969, command injection 0.8429. A missed attack is usually worse than a noisy alert, so on real data I would tune the threshold toward recall for High-impact categories and accept more Medium alerts. I have not run that experiment.

## 5. What is Shannon entropy and why use it?

Entropy of a string is H = -sum(p * log2 p) over its characters, where p is each character's frequency. Repetitive text has low entropy, random or encoded text (base64, long hex, obfuscated payloads) has high entropy. The engine flags payloads of at least 24 characters with H above 4.3 bits, adding up to 20 points (at 5.3 bits or more). Because 20 points is below the threat threshold of 40, entropy cannot flag a line by itself. It only contributes together with other signals. Its weakness is that legitimate long tokens, such as session IDs in URLs, also have high entropy.

## 6. Why hybrid instead of just an LLM?

Latency (about 23.7 ms per 1,000 lines locally versus network calls and a 12 s timeout), cost (no per-line quota use), determinism (same file, same verdict), offline operation, prompt-injection exposure (log text never decides the verdict), and explainability (rule IDs and triggers can be checked). The LLM is used where it is strong: turning an already-flagged event into readable remediation text. The EvalTab in the app makes the same argument; the numbers behind it are the measured latency and the ablation above.

## 7. How did you evaluate it, and what are the limits of a synthetic benchmark?

`npm run evaluate` generates 3,238 labeled lines (1,080 attack, 2,158 benign; Apache and SSH) with `scripts/eval-data.ts`, runs the detector in hybrid, rules and anomaly modes, and writes precision, recall, F1, FPR, accuracy, a confusion matrix, per-category recall and latency (mean and p95 of 20 runs after 3 warm-ups) to `src/data/eval-metrics.json`.

The limits, which are also recorded in the file's `notes`:

- The dataset and the rules were written by the same person, so they share assumptions. The perfect precision is partly a product of that.
- Rules were not tuned against individual eval lines, but one precision guard was added after the first run exposed false positives (benign users sharing a NAT address in the SSH overall-failure rule). The reported precision is post-fix, and I say so openly because it is a form of looking at the test data.
- Recall is per line as "flagged as a threat", regardless of whether the category label matches.
- Real traffic is messier, so expect lower real-world precision and recall. Latency was measured on one machine.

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

This is a design proposal; none of it is built. Current limits: per-upload batch analysis capped at 2 MB or 20,000 lines, per-IP state held only in memory for that request, no authentication or rate limiting, and two log formats.

Path to production:

- Ingest logs through a shipper (for example Filebeat or syslog forwarding) into a queue, and run the detector as a streaming service with sliding-window per-IP state in a shared store such as Redis.
- Add parsers for more formats, and map output to a standard schema so alerts can go to a SIEM as events.
- Add authentication, per-user row-level security and rate limiting on the API routes, and move provider keys to a secrets manager.
- Validate on public labeled datasets and on a replay of real traffic, and track precision per rule so noisy rules can be tuned or disabled.
- Keep the LLM out of the hot path: call it asynchronously for high-severity events only.
