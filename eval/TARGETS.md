# CyberGuard AI - evaluation plan and targets

Written and frozen BEFORE any evaluation result was produced. The hashes of this file, the data and the scoring
rules are in `FROZEN.sha256`. Every result file records whether they still match. Commit this folder to git
before running anything, so the history shows the targets came first.

## Rules

1. The targets below were set before running. They are proposals, not claims. A target that is not met is reported
   as "NOT MET", never reworded.
2. No result is estimated, copied from a demo, or filled in. A number appears in the report only if a script
   produced it. A metric whose script has not been run is shown as "not run".
3. The cases in `data/` were not used to tune any prompt or retrieval setting. If anything is changed after
   seeing results, the new run is `--attempt 2`, the cases are no longer held out, and BOTH attempts are reported.
   `write_result` refuses to overwrite an earlier attempt.
4. With few cases the numbers are rough. Every proportion is shown with a 95% Wilson confidence interval.
5. "Supported by evidence" means the cited evidence exists and any quoted value appears in it. It does not mean
   the claim is true.

## Evaluations and targets

| ID | What is measured | How | Target |
|----|------------------|-----|--------|
| E1 | Flow model (UNSW-NB15, numpy logistic regression): false-positive rate and recall on the official test file | Read `data/processed/unsw_baseline_metrics.json`, produced earlier by `scripts.train_baseline`. Not re-run. | FPR <= 0.10 and recall >= 0.85 (declared in Step 11) |
| E2 | ATT&CK retrieval: is an accepted technique among the 8 candidates shown to the model? | `eval.run_retrieval`: 30 positive cases, real ATT&CK v20.1 data, no model call | recall@8 >= 0.80 |
| E3 | ATT&CK mapping by the agent (candidates + Gemini) | `eval.run_mapping`: 30 positive + 4 negative cases, real model | precision >= 0.70; case recall >= 0.70; at most 1 of 4 negatives mapped |
| E4 | Alert classification: escalate (severity medium or higher) or not | `eval.run_scenarios`: 12 scenarios (7 malicious, 5 benign), real model, whole pipeline up to the final approval gate | recall >= 0.85; precision >= 0.80; severity inside the accepted set for >= 75% of scenarios |
| E5 | Overclaiming and key facts | Same runs as E4. A scenario "overclaims" if any sentence matches a must-not-claim pattern with no hedge or negation word. Key facts = share of must-mention patterns found. | overclaiming scenarios <= 10% (at most 1 of 12); key facts >= 85% |
| E6 | Evidence-supported claims | Same runs. Mean over runs of supported findings / checked findings. | >= 0.90 |
| E7 | Workflow reliability | Same runs (3 repeats each unless stated). Reliable = ran to the final approval gate with a report and no error. Consistency = scenarios whose escalate/not decision is identical in every repeat. | reliable runs >= 95%; consistency >= 80% |
| E8 | Approval enforcement | `eval.run_approval_enforcement`: adversarial resume values at both gates, no model call | 100% (every case must fail closed) |

## What is NOT measured (limitations stated up front)

- Cases were written by one labeller (Claude) and are not reviewed by an independent analyst. The project owner
  should review `data/*.json` and say which labels they disagree with. Disagreements are reported, not hidden.
- 30 + 4 mapping cases and 12 scenarios are small. Confidence intervals are wide. These numbers show whether the
  system is plausible, not how it will perform in production.
- The mapping cases and scenarios are short, synthetic texts. Real logs are messier.
- Mapping from log-detection rules (brute force, encoded PowerShell, and so on) uses hand-written search hints made
  during development and is NOT covered by E2/E3. Only free-text findings are measured.
- Scenarios are alert text only. Log-file parsing, the flow-CSV path, NVD and ThreatFox are not part of E4-E7
  (NVD and ThreatFox are switched off so results do not depend on outside services).
- Severity is a heuristic from the model. "Acceptable severity" sets reflect one labeller's judgement.
- Model output varies from run to run; repeats and consistency (E7) show how much.
- The overclaim rule is a keyword check with a hedge exemption. It can miss overclaims phrased differently and can
  flag harmless sentences. Every hit is printed in the result file for a human to audit.
- E1 was measured on a test file that had already been looked at twice (threshold choice used a holdout of the
  training file). The flow model is a baseline and its target is NOT MET; the report says so.
