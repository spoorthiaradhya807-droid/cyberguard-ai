# CyberGuard AI - evaluation report

Generated from the result files in `eval/results/`. Targets were frozen before any run (`eval/TARGETS.md`).

Freeze check: targets, data and scoring rules are unchanged since the freeze.

| ID | What | Result | Against target |
|----|------|--------|----------------|
| E1 | Flow model on UNSW-NB15 test file | recall 0.9094, false-positive rate 0.2407, AUC 0.9484 | **NOT MET** |
| E2 | ATT&CK retrieval | recall at 8: 97% (29/30, 95% CI 83%-99%) [attempt 1] | **MET** |
| E3 | ATT&CK mapping by the agent | precision 87% (26/30, 95% CI 70%-95%); case recall 87% (26/30, 95% CI 70%-95%); negatives mapped 0/4 [attempt 1] | **MET** |
| E4 | Alert classification (escalate or not) | recall 100% (21/21, 95% CI 84%-100%); precision 100% (21/21, 95% CI 84%-100%); severity in accepted set 100% (36/36, 95% CI 90%-100%) [attempt 2] | **MET** |
| E5 | Overclaiming and key facts | scenarios with an overclaim in any run: 0/12; runs with one: 0% (0/36, 95% CI 0%-10%); key facts 100% (45/45, 95% CI 92%-100%) | **MET** |
| E6 | Evidence-supported claims | mean supported ratio 0.897 | **NOT MET** |
| E7 | Workflow reliability | reached final gate 100% (36/36, 95% CI 90%-100%); consistency 100% (12/12, 95% CI 76%-100%) | **MET** |
| E8 | Approval enforcement | 100% (43/43, 95% CI 92%-100%) [attempt 2] | **MET** |

### E1 Flow model
Targets: false-positive rate <= 0.1, recall >= 0.85. Weakest attack categories: Fuzzers 0.6288, Shellcode 0.8783, Exploits 0.8947. The test file had been looked at before, so this is a baseline measurement, not an unseen-data guarantee.

### E2 ATT&CK retrieval (attempt 1)
recall_at_8: 97% (29/30, 95% CI 83%-99%); hit@1: 63% (19/30, 95% CI 46%-78%); MRR 0.722. Missed cases: M19. Candidates: 8 per finding, ATT&CK version 20.1.

Caveat (descriptive, after the run): 23 of 30 cases share a word with an accepted technique's name, which makes keyword-style retrieval easier. Among the 7 cases that do not, recall was 7/7. The cases were written by one labeller in clear analyst language, so real alerts may do worse.

### E3 Mapping (attempt 1, model gemini-3.5-flash-lite)
Errors during the run: 0 (counted as 'no pick'). Positives with no pick: M07, M19, M22.

### E4-E7 Scenarios (attempt 2, model gemini-3.5-flash-lite, 3 repeat(s))
Confusion matrix (runs): {'tp': 21, 'fn': 0, 'fp': 0, 'tn': 15}. Mean seconds per run: 21.9.

Severity given per scenario: S01: critical, critical, critical; S02: informational, informational, informational; S03: high, high, high; S04: informational, informational, informational; S05: high, high, high; S06: critical, high, high; S07: informational, informational, informational; S08: high, high, high; S09: informational, informational, informational; S10: high, high, high; S11: informational, informational, informational; S12: high, high, high

### E4-E7 Scenarios - all attempts (the table above shows the latest; earlier attempts are NOT hidden)
- attempt 1: E4 MET; E5 MET (overclaim in 1 scenario(s)); E6 MET (supported ratio 0.903); E7 NOT MET (final gate 34/36, consistency 12/12)
- attempt 2: E4 MET; E5 MET (overclaim in 0 scenario(s)); E6 NOT MET (supported ratio 0.897); E7 MET (final gate 36/36, consistency 12/12). Change: re-run after network retry fix

### E8 Approval enforcement - all attempts
- attempt 1: 41/43
- attempt 2: 43/43. Change: Attempt 1 scored 41/43. The 2 failures were an empty {} resume value: LangGraph ignores it and the workflow stays paused at the gate (nothing sent, nothing released). The check wrongly demanded an explicit 'rejected' record. The check now accepts 'refused OR still waiting'. No system code changed.

## How to read this
- Small samples: always read the confidence interval, not just the percentage.
- 'Supported by evidence' means the cited evidence exists, not that the claim is true.
- The cases and labels were written by one labeller and need independent review.
- All attempts are kept. A later attempt after a change means the cases are no longer held out.
- Full list of limitations: `eval/TARGETS.md`.
