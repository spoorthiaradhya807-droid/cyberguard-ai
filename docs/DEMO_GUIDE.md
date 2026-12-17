# Demo guide

## Two-line pitch

> CyberGuard AI is a system of seven cooperating AI agents that investigate a security alert from start to finish:
> triage, log analysis, threat intelligence, CVE research and MITRE ATT&CK mapping.
> A human approves every step that leaves the system, and every finding is checked against its evidence before the report is produced.

Even shorter: "It turns a raw security alert into an evidence-checked investigation report, and nothing risky happens
without a human approving it."

## Before the demo

1. Open https://cyberguard-ui.onrender.com **2 minutes before** you present. The free service sleeps and the first load takes about a minute.
2. Log in beforehand. If sir will log in himself, use a shared demo account or add his email to `REGISTRATION_ALLOWED_EMAILS`
   (Render, cyberguard-api, Environment, comma separated, lowercase, no spaces).
3. Keep `data/samples/sample_alert.txt` open in VS Code so you can paste it.
4. Keep a finished investigation in history in case the live run is slow.
5. Have a local copy running as a backup (`python -m uvicorn app.main:app --port 8001` and `python -m streamlit run ui/app.py`).
6. Do not show keys, the `.env` file, or the Render environment page on screen. Use the eye icon off on password boxes.

## Five-minute script

**1. The problem (30 s).** Security analysts get many alerts. Each one needs log reading, threat lookups, CVE checks and a
write-up. Fully automatic AI is risky in security, so this system does the investigation and leaves the decisions to a human.

**2. Start an investigation (45 s).** New investigation. Title `Suspicious PowerShell and brute force`, paste the sample alert,
optionally attach `data/samples/auth.log`. Click Start.

**3. While it runs (60 s).** Show the architecture diagram from [ARCHITECTURE.md](ARCHITECTURE.md): the supervisor sends the
work to six specialists and every one reports back. Point out that text inside logs is treated as data, never as instructions.

**4. Approval gate (45 s).** When it pauses, show the approval panel. If the threat-intelligence gate appears, show that it lists
exactly what would be sent and what would not. Approve. Say: "Anything other than an explicit approve counts as refusal."
(ThreatFox runs only if a key is configured; on the demo it may be skipped.)

**5. The result (60 s).** Show severity and confidence, the findings table with evidence ids, the ATT&CK techniques
(for example T1059.001 PowerShell, T1110 Brute Force, T1571 Non-Standard Port), the timeline, and which findings are
"supported" by evidence. Approve the final report and download the Markdown or JSON.

**6. History and dashboard (30 s).** Show My investigations with filters and the Dashboard with ATT&CK counts.

**7. Evaluation (45 s).** Open `eval/results/EVAL_REPORT.md`. Say: "Targets were written before any test. Six of eight were met.
Two were not: the flow model, and the evidence-supported ratio that sits at 0.897 against 0.90. Attempt 1 of the reliability test
also failed; I fixed the cause and kept both results in the report."

## Likely questions

| Question | Short answer |
|---|---|
| Why seven agents instead of one? | Each has one job and its own checks, which makes errors easier to find. The supervisor controls order and stops runaway loops. |
| What stops the AI doing something harmful? | It cannot act. It only recommends. Sending an indicator to an outside service needs an explicit analyst approval, and unclear answers count as refusal. |
| What if the log contains instructions for the AI? | It is treated as data. Agents choose only from fixed options, and the verifier checks findings against evidence. It reduces the risk, it does not remove it. |
| Is the data real? | Yes: UNSW-NB15, MITRE ATT&CK v20.1, NVD and ThreatFox. The test scenarios are synthetic alerts written for the evaluation. |
| How do you know it works? | Eight measured targets, set in advance, with confidence intervals. Two were not met and the report says so. |
| What does "supported" mean? | The cited evidence exists and the quote is in it. It does not prove the claim is true. |
| Why is the flow model weak? | It is a simple baseline (false-positive rate 0.24 against a 0.10 target). The agents work without relying on it. A stronger model is future work. |
| Why does it sleep / take long online? | Free hosting: sleeps after 15 minutes, 512 MB memory. |
| What would you improve? | Independent review of labels, a stronger flow model, a better quote check, password reset, hosting that does not sleep. |

## If something goes wrong

- **Login or register error:** the API may still be waking. Wait a minute and try again.
- **Investigation seems stuck:** reload and open My investigations. It continues in the background.
- **Model rate-limit error:** wait a minute and rerun, or show the finished investigation from history.
- **Site down:** use the local backup.
