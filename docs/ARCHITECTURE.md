# Architecture

## System overview

```mermaid
flowchart LR
    U[Analyst in browser] -->|https| UI[Streamlit UI<br/>cyberguard-ui]
    UI -->|REST + JWT| API[FastAPI API<br/>cyberguard-api]
    API --> DB[(PostgreSQL<br/>Neon)]
    API --> G[LangGraph investigation graph]
    G --> LLM[Gemini]
    G --> RAG[(ChromaDB<br/>ATT&CK index)]
    G -. only after approval .-> TF[ThreatFox]
    G --> NVD[NVD]
    API --> ML[Flow model<br/>UNSW-NB15 baseline]
```

The UI never touches the database or the agents. It only calls the API. Both services run from one Docker image;
`SERVICE_ROLE` decides which one starts.

## Investigation graph (hub and spoke)

```mermaid
flowchart TD
    S((Supervisor))
    S --> T[Alert Triage]
    S --> L[Log Investigation]
    S --> M[ATT&CK Mapping]
    S --> V[Vulnerability Research]
    S --> I[Threat Intelligence]
    S --> R[Verification and Reporting]
    T --> S
    L --> S
    M --> S
    V --> S
    I --> S
    I -. pauses for .-> G1[GATE 1: analyst approves indicators]
    R --> S
    S --> H[Human approval<br/>GATE 2: final report]
    H --> F[Finalize]
    F --> E((End))
```

Every specialist reports back to the supervisor. The supervisor (Gemini with structured output) makes a plan and picks the
next agent, but only from agents whose prerequisites are finished (`requires` in `app/agents/registry.py`) and with a
step limit, so it cannot loop forever. The verification agent always runs last, then the graph pauses at the final
approval gate.

## What each agent reads and writes

| Agent | Needs first | Output added to the shared state |
|---|---|---|
| Alert Triage | nothing | classification, preliminary severity, indicators, first findings |
| Log Investigation | triage | explained detections, timeline, evidence entries |
| ATT&CK Mapping | log investigation | technique per finding, chosen from 8 retrieved candidates |
| Vulnerability Research | ATT&CK mapping | CVE details from NVD, if a CVE or software is named |
| Threat Intelligence | ATT&CK mapping | ThreatFox matches for approved indicators only |
| Verification and Reporting | all others | supported or unsupported per finding, confidence, report |

State is a typed dictionary (`app/agents/state.py`). Evidence entries have ids (E1, E2, ...) and every finding cites them.

## Human-approval gates

1. **Gate `threat_intel_lookup`**: raised inside the Threat Intelligence agent. The analyst sees the exact indicator
   list that would be sent to `threatfox-api.abuse.ch` and the list that is excluded. Reject or any unclear answer
   means nothing is sent.
2. **Gate `final_report`**: raised by the human-approval node after verification. The analyst approves or rejects the report.

The graph state is saved by a PostgreSQL checkpointer in production (in-memory in tests), so a paused investigation
survives a restart and can be resumed from the UI. A resume value that is not an explicit approval is a refusal.

## Verification rule

A finding is marked **supported** when it cites evidence that exists and its quoted text appears in that evidence.
This is a deterministic check, not another model opinion. Supported means "traceable", not "true".

## ATT&CK retrieval

1. `scripts.download_attack` fetches the Enterprise ATT&CK STIX file.
2. `scripts.build_attack_index` builds hashed TF-IDF vectors and stores them in ChromaDB (706 techniques in v20.1).
3. For each finding the mapping agent retrieves 8 candidates and the model may only pick from those, or pick none.

## Data model

Tables: `users`, `uploaded_files`, `investigations` (status, severity, confidence, JSON result, report), `approvals`.
Investigations are owner-only; another user's id returns 404.

## API summary

| Method and path | Purpose |
|---|---|
| `POST /auth/register`, `POST /auth/login`, `GET /auth/me` | accounts and tokens |
| `POST /uploads` | upload one log or flow file |
| `POST /investigations` | start an investigation (runs in the background, returns 202) |
| `GET /investigations`, `GET /investigations/{id}` | history and detail |
| `POST /investigations/{id}/approval` | answer a gate |
| `GET /dashboard/stats` | counts for the dashboard |
| `GET /health` | liveness check |

## Deployment

```
Browser -> cyberguard-ui (Streamlit) -> cyberguard-api (FastAPI) -> Neon PostgreSQL
                                              |-> Gemini, NVD, ThreatFox (outbound)
```

See [DEPLOYMENT.md](DEPLOYMENT.md).
