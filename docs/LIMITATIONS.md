# Limitations

This list is meant to be read. A project that states its weaknesses can be trusted more than one that does not.

## Targets that were not met

- **E1, flow model.** On the UNSW-NB15 test file the baseline reaches recall 0.91 but a false-positive rate of 0.24;
  the target was at most 0.10. It is a simple numpy logistic regression. It is weakest on Fuzzers (0.63 detected),
  Shellcode and Exploits. The test file had already been looked at, so these numbers are a baseline, not a promise
  for unseen traffic. A stronger model would count as a new attempt and be reported as one.
- **E6, evidence-supported claims.** The mean supported ratio was 0.903 on attempt 1 and 0.897 on attempt 2; the
  target is 0.90. The result is at the threshold and changes from run to run. Unsupported findings were most common
  in the higher-severity scenarios (S03, S05, S12).
- **E7 attempt 1** reached the final gate in 34 of 36 runs (target 95%). Two runs died on dropped network connections.
  That was fixed and attempt 2 reached 36 of 36. Both attempts are in the report.

## How the evaluation was done

- **One labeller.** All test cases, accepted answers and acceptable-severity sets were written by one labeller (Claude)
  and are not reviewed by an independent analyst. The same model family writes and is tested, which can flatter results.
- **Small samples.** 30 mapping cases, 12 scenarios (3 repeats each). Confidence intervals are wide.
- **Easy, synthetic scenarios.** They are alert text only. Log-file parsing, the flow-CSV path, NVD and ThreatFox are not part of E4 to E7.
- **Retrieval is easier than real life.** 23 of 30 mapping cases share a word with the technique name. The 7 that do
  not were also all found, but real alerts may be harder.
- **After a change, cases are no longer held out.** Attempt 2 of the scenarios ran after the retry fix.
- **Overclaim check is keyword-based.** It can miss badly worded claims and can flag harmless sentences. In attempt 1
  all three hits in one scenario were false alarms ("rather than an active compromise"). The rule was not changed afterwards.
- **Model output varies.** The same input can give a different severity or wording on another run.
  Scenario S06 gave critical once and high twice.

## Design limits

- **"Supported" is not "true".** The verifier checks that evidence exists and the quote is in it. Quotes shorter than 6
  characters are rejected, which is a known weakness. A wrong claim can still be supported by real but misleading evidence.
- **Prompt injection is reduced, not solved.** Alert and log text is treated as data and the agents only choose from fixed
  options, but a determined attacker may still influence the wording of findings.
- **ATT&CK mapping covers only some findings.** It maps log-rule findings and the classified-alert finding. It chooses from 8
  retrieved candidates, so a missed retrieval means a missed technique (case M19, a port scan).
- **Severity is a model heuristic**, not a calculated score.
- **No automatic response.** By design, the system recommends and never acts. That is a feature, but it also means it is not a SOAR tool.
- **ThreatFox only.** Threat intelligence uses one public feed. "No match" does not mean "safe".
- **CICIDS2017 is not used.**

## Deployment limits (free tier)

- The service sleeps after 15 minutes without traffic; the first request takes about a minute.
- 512 MB of memory and a very small CPU share: an investigation takes minutes, not seconds, and long uploads may fail.
- The file system is temporary. Uploaded files do not survive a restart; database rows do.
- Registration is closed to everyone except approved emails, to protect the Gemini quota.
- Do not upload real company or personal logs to the demo.
- There is no password reset or change-password page yet.
- The Docker image was built by Render, not tested with Docker on the author's computer.
- AWS deployment notes are untested.

## Possible next steps

1. Independent review of the evaluation labels.
2. Stronger flow model, evaluated as a new attempt.
3. Better quote check for the verifier.
4. Password change and reset.
5. A paid or self-hosted deployment without sleeping.
