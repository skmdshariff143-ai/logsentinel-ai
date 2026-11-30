# Incident-level correlation evaluation

This evaluation checks one question: when an SSH login succeeds after failed attempts, does LogSentinel relate the right failures to the right login, and refuse to relate unrelated ones? It is separate from the line-level benchmark (`npm run evaluate`), which is untouched.

## Method

- Input: 11 small sshd syslog files in `data/eval-incidents/` (`C1.log` ... `C10.log`, one per case so cases cannot interfere). They are written deterministically by `scripts/incident-fixtures.ts`; no randomness is used. Regenerate with `npx tsx scripts/gen-incident-data.ts`.
- Ground truth: `data/eval-incidents/ground-truth.json`, written from the intent of each scenario (who failed, who logged in, when), with expected event IDs (`EVT-` plus the line number). It is not produced by running the detector.
- Run: `npm run evaluate:incidents` runs the normal pipeline (`analyzeLogs`, then `buildInvestigations`, then each case's `loginLinks`), compares observed relationships with the truth and writes `docs/evidence/incident-eval-result.json` (no timestamps; two runs are byte-identical).
- Scoring per expected relationship (a success line and the account and source it belongs to):
  - TP: expected linked, observed linked with exactly the expected failure and success event IDs.
  - FP: observed linked where truth is not-linked or uncertain, with wrong events, or a link nobody expected.
  - FN: expected linked, observed not linked or uncertain.
  - Correct non-link / correct uncertain: observed status equals the expected status.
  - Status mismatch: neither linked nor the expected status (for example uncertain expected, not-linked observed). No false link is made.
- Old baseline: the previous source-level rule, taken as "the accepted login carries an `SSH-003` rule match". It names no account, no window and no failure events, so it is scored on the success line only, with the same truth and the same scorer.
- Review-worthy check (C6): an incident case for the source must exist, contain the expected rule (`SSH-002`), and have no linked login.
- Window (15 minutes, inclusive) and minimum failures (2) were fixed in the detector before these cases were written. Nothing was tuned against these results.
- A first scorer run showed one false positive on C4 because the scorer compared failure IDs in line order, while the detector lists them in timestamp order. That was a scorer bug (fixed to compare as a set), not a detector change.

## Cases

| Case | Scenario | Expected |
|---|---|---|
| C1 | alice: 5 failures, success 30s after the first and 22s after the last, same IP | linked |
| C2 | Shared Wi-Fi: alice fails 5 times, bob succeeds 5 min after the first failure and 4m 52s after the last, same IP | not-linked |
| C3 | carol: 5 failures, success 30 min later | not-linked |
| C4 | dave: lines out of order in the file, timestamps valid | linked |
| C5a | erin: failures have unreadable timestamps, then success | uncertain |
| C5b | frank: failures have empty usernames, then frank succeeds | uncertain |
| C6 | One IP tries 6 usernames, never succeeds | no link; incident must be raised |
| C7 | gina: success exactly 15:00 after the first failure | linked (window is inclusive) |
| C8 | hank: one typo, then success | not-linked (below 2 failures) |
| C9 | grace: two IPs fail 5 times each, only the second logs in | linked, second IP failures only |
| C10 | ivan: success 15:05 after the first failure | not-linked |

## Results

Counts on 11 synthetic scenarios.

| Rule | TP | FP | FN | Correct non-link | Correct uncertain | Status mismatch |
|---|---|---|---|---|---|---|
| New (same account, same source, window) | 4 | 0 | 0 | 4 | 2 | 0 |
| Old (SSH-003, source level) | 3 | 3 | 1 | 1 | 0 | 2 |

Review-worthy incident raised for C6: 1 of 1 (rule SSH-002, no linked login).

Old behaviour by case: it falsely linked C2, C3 and C10 (it flags any login after a source crossed the failure threshold), missed C4 (the success line comes before the last failure line in the file, and the old rule uses line order), and had no way to say "uncertain" for C5a and C5b.

## One difficult case: C2, shared Wi-Fi

Two students share one public IP. alice mistypes her password five times, and five minutes later bob logs in correctly. A rule that only looks at the IP sees "failures, then a success from the same address" and reports a possible compromise of an account that was never attacked. The new rule only relates failures to a login when they belong to the same account, so the five failures stay with alice, bob's login is reported as not linked, and the output says why.

## Limitations

- Synthetic and small: 11 files, 10 relationships plus one review check. The numbers show the logic behaves as designed on these cases, not how it performs on real traffic.
- Written by the same author as the detector, so the cases share its assumptions (for example that the window is inclusive and that two failures are "repeated").
- No AI or LLM is involved anywhere in this evaluation, so no AI improvement is claimed. The change measured is a rule change.
- Uncertain cases are scored on status and success event only; failure IDs are scored only for expected links.
- The old baseline gives no failure evidence, so it cannot be scored on event IDs; its TP means only that it flagged the right login.
