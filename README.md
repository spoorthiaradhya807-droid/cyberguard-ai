# CyberGuard AI

**Multi-Agent Cybersecurity Investigation and Threat Analysis System**

CyberGuard AI takes a security alert (and optionally a log file or a network-flow CSV) and runs a team of seven
cooperating AI agents that investigate it, map it to MITRE ATT&CK, research related CVEs, check every finding against
its evidence, and write a report. **A human approves every step that leaves the system.** Nothing is sent to an
outside service, and no action is taken, without an analyst's approval.

Live demo (free hosting, may take about a minute to wake up): https://cyberguard-ui.onrender.com
Registration is restricted to approved emails. See [docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md).

## What it does

| Feature | Where |
|---|---|
| Register / log in (Argon2 password hashes, JWT tokens, login rate limit) | `app/api/auth.py`, `app/core/` |
| Upload a log file or a UNSW-NB15-style flow CSV | `app/api/uploads.py`, `app/tools/` |
| Dataset analysis with a trained baseline model | `app/ml/`, `app/tools/flow_analysis.py` |
| Alert classification and severity | `app/agents/triage.py` |
| Multi-agent investigation (supervisor + 6 specialists) | `app/agents/` |
| Threat-intelligence enrichment (ThreatFox, only after approval) | `app/agents/threat_intel.py` |
| CVE research (NVD) | `app/agents/vulnerability_research.py` |
| MITRE ATT&CK mapping (retrieval over real ATT&CK data) | `app/agents/attack_mapping.py`, `app/rag/` |
| Timeline and evidence list | `app/agents/log_investigation.py` |
| Evidence verification and confidence score | `app/agents/verification.py` |
| Approval screens (two gates) | `ui/app.py`, `app/agents/approval.py` |
| Downloadable report (Markdown and JSON) | `ui/app.py` |
| Investigation history with filters, and a dashboard | `ui/app.py`, `app/api/dashboard.py` |
| Evaluation with targets set in advance | `eval/` |

## The seven agents

1. **Supervisor** decides which specialist runs next and when to stop (hub-and-spoke LangGraph graph).
2. **Alert Triage** classifies the alert, gives a preliminary severity and lists suspicious indicators.
3. **Log Investigation** explains the detections found in a log or flow file and builds the timeline.
4. **ATT&CK Mapping** maps findings to techniques, choosing only from candidates retrieved from the real ATT&CK data.
5. **Vulnerability Research** looks up CVEs in the NVD database.
6. **Threat Intelligence** looks up public IPs, domains and hashes in ThreatFox, **after the analyst approves the exact list**.
7. **Verification and Reporting** checks each finding against its cited evidence, scores confidence and writes the report.

Details and a diagram: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Human in the loop

There are two approval gates, both built with LangGraph `interrupt()`:

- **Threat-intelligence gate**: before any indicator is sent to ThreatFox. It shows exactly what would be sent and what
  would not. Only approved indicators leave the system.
- **Final report gate**: the analyst reviews the report and recommended actions and approves or rejects it.

Anything other than an explicit "approve" counts as a refusal (fail closed). Recommended response actions in the report
are recommendations only. The system never blocks an IP, disables an account or isolates a host by itself.

## Data sources (all real, public)

- **UNSW-NB15** network flows: train and evaluate the flow model.
- **MITRE ATT&CK** (Enterprise v20.1, STIX): technique knowledge for retrieval and mapping.
- **NVD**: CVE details.
- **ThreatFox (abuse.ch)**: indicators of compromise.
- CICIDS2017 is not used (deferred).

## Technology

Python 3.13, Gemini (via LangChain), LangGraph, FastAPI, SQLAlchemy with PostgreSQL (Neon), Streamlit, ChromaDB,
Docker, Render, GitHub.

## Evaluation (targets were written down before any run)

Full report: [eval/results/EVAL_REPORT.md](eval/results/EVAL_REPORT.md). Summary of the final state:

| ID | What | Result | Target |
|---|---|---|---|
| E1 | Flow model on UNSW-NB15 test file | recall 0.91, false-positive rate 0.24 | **NOT MET** (FPR must be at most 0.10) |
| E2 | ATT&CK retrieval, recall at 8 | 29/30 (97%) | MET |
| E3 | ATT&CK mapping by the agent | precision 26/30, recall 26/30, negatives mapped 0/4 | MET |
| E4 | Alert classification | recall 21/21, precision 21/21 | MET |
| E5 | Overclaiming and key facts | 0 overclaims in 36 runs, key facts 45/45 | MET |
| E6 | Evidence-supported claims | mean ratio 0.897 (attempt 2); 0.903 (attempt 1) | **NOT MET** on the latest attempt (needs 0.90) |
| E7 | Workflow reliability | 36/36 runs reached the final gate (attempt 2); attempt 1 was 34/36 | MET on attempt 2; attempt 1 was NOT MET |
| E8 | Approval enforcement | 43/43 (attempt 2); attempt 1 was 41/43 | MET on attempt 2 |

How to read this honestly:

- Every attempt is kept. E7 attempt 1 failed because dropped network connections were not retried. That was fixed in
  `app/llm.py`, and attempt 2 was run afterwards. After a change, the cases are no longer held out.
- E8 attempt 1 failed because the check was too strict, not because the system was unsafe. The system code was not changed.
- E6 sits right at its threshold: one attempt just above, one just below.
- The test cases were written by one labeller and have not been reviewed independently. Samples are small, so read the
  confidence intervals in the report.
- "Supported by evidence" means the cited evidence exists and the quote appears in it. It does **not** mean the claim is true.

More: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Run it on your computer (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
copy .env.example .env        # then fill in the values (never commit .env)
python -m scripts.generate_secret   # use the output as JWT_SECRET_KEY
python -m scripts.download_attack
python -m scripts.build_attack_index
python -m scripts.check_gemini
python -m scripts.check_db
```

Start the API and the interface in two terminals (port 8001, no `--reload` on Windows):

```powershell
python -m uvicorn app.main:app --port 8001
python -m streamlit run ui/app.py
```

Open http://localhost:8501. Set `CYBERGUARD_API_URL` if the API runs elsewhere.
Sample inputs are in `data/samples/`: `sample_alert.txt`, `vuln_alert.txt`, `auth.log`.

### Settings (`.env`)

| Name | Purpose |
|---|---|
| `GOOGLE_API_KEY`, `GEMINI_MODEL`, `GEMINI_FALLBACK_MODEL` | Gemini access and model choice |
| `DATABASE_URL` | PostgreSQL, must start with `postgresql+psycopg://` |
| `JWT_SECRET_KEY` | Signs login tokens |
| `NVD_API_KEY`, `NVD_ENABLED` | Optional, faster CVE lookups, or turn them off |
| `THREATFOX_AUTH_KEY`, `THREATFOX_ENABLED` | Optional. Without a key the Threat Intelligence agent is skipped |
| `REGISTRATION_ENABLED`, `REGISTRATION_ALLOWED_EMAILS` | Who may create an account (production) |

### Tests and evaluation

```powershell
python -m pytest -q                       # 180 tests, no real model or network calls needed
python -m eval.run_retrieval              # E2
python -m eval.run_mapping                # E3 (uses Gemini)
python -m eval.run_scenarios --attempt N  # E4-E7 (uses Gemini, about 16 minutes)
python -m eval.run_approval_enforcement   # E8
python -m eval.make_report
```

Result files are never overwritten. Read [eval/README.md](eval/README.md) before running anything.

## Deploy

Docker image, Render blueprint (`render.yaml`) and Neon database: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
Secrets go only in the Render dashboard.

## Security notes

- Text inside alerts and logs is treated as data, never as instructions.
- Passwords are hashed with Argon2. Investigations are owner-only (other users get 404).
- API docs and detailed health output are switched off in production.
- Do not upload real company logs to the free demo deployment.
- Never commit `.env`, API keys or the database URL.

## Project layout

```
app/        API, agents, tools, ATT&CK retrieval, database
ui/         Streamlit interface (talks only to the API)
eval/       evaluation: targets, data, runners, results, report
scripts/    setup, checks, model training, start script for containers
tests/      automated tests
docs/       architecture, deployment, limitations, demo guide
data/       samples (committed), raw and processed data (not committed, except the small flow model)
```
