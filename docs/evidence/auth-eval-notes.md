# Auth Investigations: what the evaluation shows

Source: `npm run evaluate:auth` on `data/eval/auth-eval.jsonl` (seed 7301, dataset version 1, 1,802 events, 14 days of history then 7 queue days). Numbers below are copied from `docs/evidence/auth-eval-result.json`. Two consecutive runs gave identical numbers (only the metadata date differs). Thresholds and formulas were fixed before the dataset was generated and were not changed after seeing results.

## Result

| metric (flagged = Medium or High) | rules only | rules + anomaly |
|---|---|---|
| genuine scenarios in a day's top 3 (of 16) | 8 | 7 |
| precision@3 | 0.381 | 0.3333 |
| benign scenarios flagged (of 24) | 13 | 15 |
| TP / FP / FN | 11 / 13 / 5 | 13 / 15 / 3 |
| precision | 0.4583 | 0.4643 |
| recall | 0.6875 | 0.8125 |

The anomaly layer adds no measurable value on this dataset. Recall rose from 0.6875 to 0.8125 and precision moved from 0.4583 to 0.4643, but ranking got worse (8 to 7 genuine in the top 3, precision@3 0.381 to 0.3333) and 2 more benign scenarios were flagged. Of the 14 incidents whose rank or label changed, 6 changed for the better and 8 for the worse.

Separately, the rules miss 3 of 16 malicious scenarios outright (S14 and S31 sprays and S21 brute force that stay just outside the 10-minute window); no scoring layer can recover those.

## Why the anomaly layer does not help (observed)

1. **New attacker sources have no history.** 5 of 28 queue incidents got `insufficient-history` and use rules only: the 3 spray-without-success and 2 slow-spray incidents, each from a source with 0 earlier events. Anomaly scoring cannot help the attack type that matters most here.
2. **Genuine sprays with a linked login are scored on the victim's login hour only.** Their scores were 22.4, 0 and 0, which gave adjustments of -8, -15 and -15, so these three genuine incidents had their priority lowered by 8, 15 and 15 points (S13 fell from rank 1 to rank 3 on its day). Those logins happened at 12:xx or 13:xx UTC, inside the victims' normal hours (z between 0 and 1.012).
3. **Benign bursts look just as unusual as attacks.** All 15 benign incidents were assessed and scored between 71.3 and 88.3. A user who has never had a failure burst (failure-count baseline mean 0 to 0.014 per 10 minutes for the forgot-password, holiday-return and stale-credential users) gets z of 5.0 to 8.0 on their first burst. Brute-force incidents scored 99.1 to 99.9, so the layer does separate those, but only brute force.
4. **The service account is not recognized as routine.** `svc-backup` had 295 to 350 earlier events, yet its per-10-minute failure baseline was mean 0.056 to 0.072 with std 0.618 to 0.725, giving z of 6.9 to 7.9 and scores of 82.3 to 86.3. Its bursts are daily but each occupies only 1 of 144 daily 10-minute buckets, so a bucket-level mean and std cannot see the pattern.
5. **The office NAT rush scores 71.3 to 77.7.** The NAT source baseline for distinct failing accounts was mean 0.004 to 0.009 with std 0.116 to 0.188, so 5 to 6 accounts gave z of about 5 to 6.

## What this does not show

- The dataset is synthetic and small (40 scenarios, 28 queue incidents); these are not production error rates.
- The benign hard cases were chosen to stress the rules (login success after repeated failures), so the 13 rules-only false positives reflect that design, not an expected real-world rate.
- Each queue-day scenario had its own attacker source, which maximizes the cold-start effect in point 1.
- Isolation Forest was not evaluated; see `docs/DECISIONS.md`.
