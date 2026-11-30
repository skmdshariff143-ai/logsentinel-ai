# Decisions

## 2026-11-29: Auth Investigations anomaly layer is a statistical baseline, not an Isolation Forest

**Decision.** The anomaly layer (`src/lib/investigate/baseline.ts`) fits per-entity mean and standard deviation over `windowMs`-wide buckets of strictly earlier events and reports z-scores and a monotonic 0..100 unusualness index. No Isolation Forest or other learned model was added.

**Why.**
- The score has to be explainable per feature ("6 distinct accounts failed from X in 10 min; earlier this source averaged 0.0 per 10 min"). A mean/std z-score maps directly onto that sentence; an Isolation Forest path length does not.
- The held-out data does not support a learned model. The evaluation set (`data/eval/auth-eval.jsonl`, seed 7301) has 40 labeled scenarios and 28 queue-day incidents (13 malicious, 15 benign) over 7 queue days, and a 14-day history of 2,016 ten-minute windows per entity (about 1,440 of them on weekdays). That is too few labeled incidents to fit hyperparameters or compare models without overfitting, and the held-out set is also the only one available.
- The observed weakness of the current layer is not model capacity. It is cold start for new attacker sources (5 of 28 incidents had insufficient history) and burst-level features that cannot tell a first benign burst from an attack (benign incidents scored 71.3 to 88.3). A different model over the same features would face the same limits. See `docs/evidence/auth-eval-notes.md`.

**Consequence.** The index is described as "unusualness relative to this entity's earlier activity, not a probability of compromise". Revisit only with substantially more labeled incidents and features that capture routine periodic behavior (for example hour-of-day profiles for failures).
