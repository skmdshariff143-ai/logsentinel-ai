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

- Input: upload `.log` or `.txt`, or a demo preset
- Parser reads Apache and SSH formats
- Rules and Anomaly engines run in parallel
- Risk Fusion gives a 0 to 100 score and a severity
- MITRE Playbook, then a command filter, then the triage panel

Visual: The report's Mermaid flowchart redrawn left to right as five blocks: Input, Parser, Rules + Anomaly (two stacked boxes), Risk Fusion, MITRE Playbook. Highlight Risk Fusion as the focal block.

Speaker notes (30 s): Data flows left to right. The user uploads a log file or picks a preset. The parser turns each line into a structured record, recognising Apache access logs and SSH authentication logs. The rule engine and the anomaly engine both score every line. Risk fusion combines them into a score from zero to one hundred and a severity. Flagged events go to the playbook step, where output passes a command filter before it reaches the analyst's triage panel.

## Slide 5: Detection engine deep dive

- Signatures: SQLI, XSS, PT, CMD, SCAN, SSH rule families with confidence 75 to 99
- Shannon entropy H = −Σ p·log2 p; flagged above 4.3 bits on payloads of 24+ characters
- Burst rate: 30 or more requests per minute from one IP
- SSH attack: 5 failures in 60 s, 10+ failures, or 4+ usernames
- Fusion: risk = min(100, round(rule confidence + 0.1 × anomaly score)); threat at 40 or more

Visual: Left, a small table of rule families. Right, a bar chart of entropy for a normal path versus a random-looking path, with the 4.3 bit threshold line.

Speaker notes (30 s): Signatures catch known payloads, with confidence between seventy-five and ninety-nine. The anomaly layer adds statistics. Shannon entropy measures how random a payload looks; above 4.3 bits on a long path it earns points. Burst rate counts requests per minute from one address. For SSH, five failures in sixty seconds, ten total failures, or four different usernames mark an attacker. Fusion adds a tenth of the anomaly score to the rule confidence, and forty or more is a threat.

## Slide 6: Explainable AI and MITRE ATT&CK remediation

- Every alert lists matched rule IDs, confidence and anomaly triggers
- Anomaly-only evidence is capped at risk 64, so never above Medium
- Categories map to ATT&CK: T1190, T1110.001, T1110.004, T1595.002, T1595
- Playbook: tactic, technique, explanation, containment commands, hardening steps
- Live deployment has no LLM keys, so it serves the Offline MITRE playbook

Visual: Screenshot of the detail drawer showing rule IDs and triggers, next to a table mapping each attack category to its ATT&CK technique ID.

Speaker notes (30 s): Every alert is explainable. The drawer shows which rules matched, their confidence, and the anomaly triggers with raw feature values. Each category maps to an ATT&CK technique, for example T1190 for web attacks and T1110.001 for password guessing. The playbook gives the tactic, a plain explanation, containment commands and hardening steps. Live Gemini or Groq calls run only when a key is configured. The current deployment has none, so it serves the offline playbook, as the health endpoint confirms.

## Slide 7: Live demo walkthrough

- Clean Apache: 200 lines, 0 threats
- Web Attack: 250 lines, 90 threats (87 Critical, 3 High; SQLi 22, XSS 20, scanner 16, command injection 16, traversal 16)
- SSH Brute-Force: 200 lines, 121 threats, all Critical (Brute Force 71, Credential Stuffing 50)
- Open a flagged event and read its playbook
- Export the PDF report

Visual: Four-step strip of dashboard screenshots: Clean Apache, Web Attack, SSH Brute-Force, PDF download, each with its threat count as a caption.

Speaker notes (30 s): For the demo I load Clean Apache first: two hundred lines, zero threats, so there is no false alarm. Next, Web Attack Simulation: two hundred fifty lines, ninety flagged, mostly Critical, across five categories. Then SSH Brute-Force: one hundred twenty-one of two hundred lines flagged as brute force or credential stuffing. I open an event to show its rule IDs and playbook, then export the PDF incident report from the history tab.

## Slide 8: Benchmark results

- Dataset: 3,238 lines (1,080 attack / 2,158 benign), Apache + SSH
- Precision 1.0000, Recall 0.9028, F1 0.9489, FPR 0.0000
- TP 975, FP 0, TN 2,158, FN 105
- Latency 36.6 ms avg, 44.0 ms p95 per full 3,238-line batch (about 11.3 ms per 1,000 lines)
- Caveat: synthetic data written with the rules; hybrid equals rules-only; anomaly-only recall 0.0065

Visual: Metric cards for the five headline numbers, a 2×2 confusion matrix, and a per-category recall bar chart where SQL Injection (0.6917) is highlighted as the lowest.

Speaker notes (30 s): On 3,238 synthetic lines, precision is one, recall 0.9028, F1 0.9489, with 105 missed attacks. Latency averages 36.6 milliseconds for the whole batch, about 11.3 per thousand lines. Be clear about the caveat: I generated this data alongside the rules, so real traffic will score lower. Hybrid equals rules-only here, and anomaly-only recall is 0.0065, so that layer adds explainability and a Medium safety net, not measured lift. SQL injection recall is lowest at 0.6917.

## Slide 9: Tech stack, zero-cost deployment, engineering highlights

- Next.js 16.4.6, React 19.3.0, TypeScript, Tailwind CSS 4.3.3, Recharts
- Vercel deployment; works with zero environment variables
- ReDoS fix: bounded SQL comment pattern and an 8,000-character line cap
- Command allowlist: ufw, iptables, ip6tables, fail2ban-client, nginx; validated IP only
- Limits: 2 MB and 20,000 lines per upload; offline fallback; 201 passing tests

Visual: Logo row (Next.js, React, TypeScript, Tailwind, Vercel, Supabase optional) above a three-item "Engineering highlights" panel: ReDoS fix, allowlist, offline fallback.

Speaker notes (30 s): The stack is Next.js 16, React 19, TypeScript, Tailwind and Recharts, deployed on Vercel at no cost, and it needs no environment variables. Engineering lessons: a detector that reads hostile text must resist it, so I bounded a SQL comment pattern and capped lines at eight thousand characters to prevent regex denial of service. Model commands pass an allowlist. Uploads are limited to two megabytes and twenty thousand lines. Two hundred one tests pass.

## Slide 10: Conclusion, takeaways, viva-ready

- Deterministic verdict plus optional LLM text gives auditable, injection-resistant alerts
- Honest results: strong on synthetic data, expect lower on real traffic
- Next: SIEM webhooks, syslog streaming, Sigma rules, auth and rate limiting
- Real labeled datasets and an independent attack generator
- Viva prep: docs/VIVA_QA.md

Visual: Closing slide with three takeaway icons (shield, scale, roadmap arrow) and the live URL QR code again, bottom-right corner, plus the text "Questions".

Speaker notes (30 s): To conclude: keeping the verdict in deterministic code and using the model only for response text makes alerts explainable and resistant to prompt injection. The results are strong on synthetic data, and I expect lower numbers on real traffic. Next steps are SIEM webhooks, syslog streaming, Sigma rule support, authentication, rate limiting and evaluation on real labeled data. Viva preparation notes with ten questions are in docs slash VIVA underscore QA dot md. Thank you; I am happy to take questions.
