# LogSentinel AI: Presentation Slides (10 slides)

## Slide 1: Title

**LogSentinel AI — Autonomous SOC Log Analyzer & Incident Responder**

- Shaik Mahammad Shariff, Student ID STU682206ed51dc21747060461
- Vasireddy Venkatadri Institute of Technology (VVIT), Nambur
- IV B.Tech I Semester (R23 Curriculum)
- AICTE–EduSkills "AI in Cyber Security" Virtual Internship, June – August 2026
- Certificate ID 43f3b5db5f949e5d183e | https://logsentinel-ai.vercel.app/

Visual: Dark title slide with the dashboard's Threat Overview screenshot faded behind the title. QR code linking to https://logsentinel-ai.vercel.app/ (bottom-right corner), with the URL printed under it.

Speaker notes (30 s): Good morning. I am Shaik Mahammad Shariff from VVIT, Nambur, presenting my capstone from the AICTE–EduSkills AI in Cyber Security virtual internship, which ran for eight weeks from June to August 2026. The project is LogSentinel AI, a web tool that reads server logs, flags attacks, explains each decision and drafts a MITRE ATT&CK response. It is live on Vercel, and the QR code in the corner opens it. The source is on GitHub.

## Slide 2: Problem, SOC alert fatigue

- Analysts face more alerts than they can read; noisy tools get ignored
- Regex-only rules judge one line at a time and miss slow, behavioral attacks
- LLM-only analysis is slow, costs per call and can give different answers per run
- Log text is attacker-controlled, so it can carry prompt injection
- Goal: fewer, explainable alerts with a safe response draft

Visual: Left side, a pile of alert icons collapsing into a single analyst. Right side, a two-row comparison: "Regex only" with a missed slow attack, "LLM only" with a clock and a cost tag.

Speaker notes (30 s): A security operations centre drowns in alerts, and every false alarm costs analyst time until the tool gets ignored. Regular expressions are fast but judge one line at a time, so they miss slow behaviour spread over many lines. Language models can reason, but sending raw logs to them is slow, costs money, varies between runs, and exposes the verdict to prompt injection, because attackers write the log text. We needed a design that avoids both weaknesses.

## Slide 3: Solution, a 3-layer hybrid defense

- Layer 1: signature rules (29 rule IDs) plus per-IP SSH and scanner behavior
- Layer 2: statistical anomaly engine (entropy, burst rate, error ratio, more)
- Layer 3: LLM playbook writer, only for flagged events
- Deterministic code decides the verdict; the model never does
- Offline MITRE playbook when no key is set

Visual: Three stacked horizontal bands labeled Layer 1, 2, 3. The first two are solid (deterministic); Layer 3 has a dashed border and an "optional" tag.

Speaker notes (30 s): LogSentinel splits the work into three layers. Layer one is a rule engine with twenty-nine rule IDs covering SQL injection, cross-site scripting, path traversal, command injection, scanners and SSH attacks. Layer two is a statistical anomaly engine that scores entropy, burst rate and error ratio. Layer three is an optional language model that writes the response playbook, but only for events already flagged. Deterministic code owns the verdict. If no key is set, an offline MITRE playbook takes over.

## Slide 4: Architecture

- Input: upload `.log` or `.txt`, a demo preset, or `POST /api/ingest` (webhook, up to 500 lines)
- Parser reads Apache and SSH formats
- Rules and Anomaly engines run in parallel
- Risk Fusion gives a 0 to 100 score and a severity
- Playbook and command filter feed triage; stored ingest events feed the Live Stream tab

Visual: The report's Mermaid flowchart redrawn left to right as five blocks: Input (two arrows in: Upload and Webhook), Parser, Rules + Anomaly (two stacked boxes), Risk Fusion, MITRE Playbook. A small store box (Supabase or memory) hangs under Input and feeds the Live Stream tab. Highlight Risk Fusion as the focal block.

Speaker notes (30 s): Data flows left to right. Logs enter two ways: a file upload or preset through the analyze route, or a POST to the ingest endpoint, which any terminal or webhook can call. The parser turns each line into a structured record. The rule and anomaly engines both score every line, and risk fusion combines them into a score from zero to one hundred and a severity. Ingest events are stored for the Live Stream tab. Flagged events go to the playbook step.

## Slide 5: Detection engine deep dive

- Signatures: SQLI, XSS, PT, CMD, SCAN, SSH rule families with confidence 75 to 99
- Shannon entropy H = −Σ p·log2 p; flagged above 4.3 bits on payloads of 24+ characters, after JWTs, UUIDs, OAuth params and hashed assets are discounted
- Burst rate: 30 or more requests per minute; entropy or length alone is capped at 19 (Benign)
- SSH attack: 5 failures in 60 s, 10+ failures, or 4+ usernames
- Fusion: risk = min(100, round(rule confidence + 0.1 × anomaly score)); threat at 40 or more

Visual: Left, a small table of rule families. Right, a bar chart of entropy for a normal path versus a random-looking path, with the 4.3 bit threshold line.

Speaker notes (30 s): Signatures catch known payloads, with confidence between seventy-five and ninety-nine. The anomaly layer adds statistics. Shannon entropy measures how random a payload looks, so above 4.3 bits on a long path it earns points. Known harmless tokens, such as JWTs, UUIDs and OAuth parameters, are replaced first, and entropy alone is capped at Benign; the trade-off is a weaker safety net for unsigned high-entropy payloads. Fusion adds a tenth of the anomaly score to rule confidence; forty or more is a threat.

## Slide 6: Explainable AI and MITRE ATT&CK remediation

- Every alert lists matched rule IDs, confidence and anomaly triggers
- Anomaly-only evidence is capped at risk 64 (Medium); discounted tokens show a trigger
- Categories map to ATT&CK: T1190, T1110.001, T1110.004, T1595.002, T1595
- Playbook: tactic, technique, explanation, containment commands, hardening steps
- Live deployment has no LLM keys, so it serves the Offline MITRE playbook

Visual: Screenshot of the detail drawer showing rule IDs and triggers, next to a table mapping each attack category to its ATT&CK technique ID.

Speaker notes (30 s): Every alert is explainable. The drawer shows which rules matched, their confidence, and the anomaly triggers with raw feature values. Each category maps to an ATT&CK technique, for example T1190 for web attacks and T1110.001 for password guessing. The playbook gives the tactic, a plain explanation, containment commands and hardening steps. Live Gemini or Groq calls run only when a key is configured. The current deployment has none, so it serves the offline playbook, as the health endpoint confirms.

## Slide 7: Live demo walkthrough

- Clean Apache: 200 lines, 0 threats
- Web Attack: 250 lines, 90 threats (87 Critical, 3 High; SQLi 22, XSS 20, scanner 16, command injection 16, traversal 16)
- SSH Brute-Force: 200 lines, 121 threats, all Critical (Brute Force 71, Credential Stuffing 50)
- Live Stream: curl a SQLi line (Critical, 0.39 ms) and a 6-line SSH batch (Critical Brute Force, 0.98 ms) into `/api/ingest`
- Open a flagged event and read its playbook; export the PDF report

Visual: Five-step strip of dashboard screenshots: Clean Apache, Web Attack, SSH Brute-Force, Live Stream with the Webhook badge on two alerts, PDF download, each with its threat count or latency as a caption.

Speaker notes (30 s): For the demo I load Clean Apache first: two hundred lines, zero threats. Web Attack Simulation flags ninety of two hundred fifty, mostly Critical, and SSH Brute-Force flags one hundred twenty-one of two hundred. Then the Live Stream tab: I curl a SQL injection line and a six-line SSH batch into the ingest endpoint, and both appear in the live feed within one two-second poll. I open an event for its rule IDs and playbook, then export the PDF report.

## Slide 8: Benchmark results

- Dataset: 3,450 lines (1,112 attack / 2,338 benign), Apache + SSH, incl. ~212 benign high-entropy lines and 32 hidden attacks (all detected)
- Precision 1.0000, Recall 0.9056, F1 0.9504, FPR 0.0000
- TP 1,007, FP 0, TN 2,338, FN 105
- Latency 47.87 ms avg, 55.96 ms p95 per full 3,450-line batch (about 13.88 ms per 1,000 lines)
- Caveat: synthetic data written with the rules; hybrid equals rules-only; anomaly-only recall 0.0063; suppression shows no measured lift

Visual: Metric cards for the five headline numbers, a 2×2 confusion matrix, and a per-category recall bar chart where SQL Injection (0.7063) is highlighted as the lowest.

Speaker notes (30 s): On 3,450 synthetic lines, precision is one, recall 0.9056, F1 0.9504, with 105 missed attacks. The set includes about 212 benign high-entropy lines and 32 attacks hidden in token parameters, all detected. Latency averages 47.87 milliseconds for the whole batch, about 13.88 per thousand lines. The caveat: I generated this data with the rules, so real traffic will score lower. Hybrid equals rules-only, anomaly-only recall is 0.0063, and the suppression shows no measured lift. SQL injection recall is lowest at 0.7063.

## Slide 9: Tech stack, zero-cost deployment, engineering highlights

- Next.js 16.4.6, React 19.3.0, TypeScript, Tailwind CSS 4.3.3, Recharts
- Vercel deployment; works with zero environment variables
- ReDoS fixes: bounded SQL comment pattern, 8,000-character line cap, and a quadratic token regex caught in review, now bounded with a prefilter
- Command allowlist: ufw, iptables, ip6tables, fail2ban-client, nginx; validated IP only
- Limits: 2 MB and 20,000 lines per upload, 500 lines per ingest request; 252 passing tests

Visual: Logo row (Next.js, React, TypeScript, Tailwind, Vercel, Supabase optional) above a three-item "Engineering highlights" panel: ReDoS fix, allowlist, offline fallback.

Speaker notes (30 s): The stack is Next.js 16, React 19, TypeScript, Tailwind and Recharts, deployed on Vercel at no cost with no required environment variables. Engineering lessons: a detector that reads hostile text must resist it. I bounded a SQL comment pattern and capped lines at eight thousand characters. In review I found my new token regex was quadratic on long dash runs, so I bounded it and added a prefilter. Model commands pass an allowlist. Two hundred fifty-two tests pass.

## Slide 10: Conclusion, takeaways, viva-ready

- Deterministic verdict plus optional LLM text gives auditable, injection-resistant alerts
- Honest results: strong on synthetic data, expect lower on real traffic
- Next: syslog or Kafka streaming, Sigma rules, persistent SIEM integration, rate limiting
- Real labeled datasets and an independent attack generator
- Viva prep: docs/review/VIVA_QA.md

Visual: Closing slide with three takeaway icons (shield, scale, roadmap arrow) and the live URL QR code again, bottom-right corner, plus the text "Questions".

Speaker notes (30 s): To conclude: keeping the verdict in deterministic code and using the model only for response text makes alerts explainable and resistant to prompt injection. The results are strong on synthetic data, and I expect lower numbers on real traffic. Webhook ingestion works today, but on serverless it needs Supabase to be reliable. Next are syslog or Kafka streaming, Sigma rules, SIEM integration, rate limiting and real labeled data. Viva notes with twelve questions are in docs slash VIVA underscore QA dot md. Thank you.
