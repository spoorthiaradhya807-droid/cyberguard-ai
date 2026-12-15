# CyberGuard AI

Multi-Agent Cybersecurity Investigation and Threat Analysis System
(LangGraph supervisor + 7 cooperating agents, human-in-the-loop approval).

Status: Step 14 - Docker image, Render blueprint, production hardening. See docs/DEPLOYMENT.md.

## Setup (Windows PowerShell)
```
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env      # then put your Gemini key in .env
python -m scripts.check_langgraph
python -m scripts.check_gemini
uvicorn app.main:app --reload
```

## Run the interface (Step 12A)

Terminal 1 (API, port 8001, no --reload):

    python -m uvicorn app.main:app --port 8001

Terminal 2 (UI):

    python -m streamlit run ui/app.py

Open http://localhost:8501. Set `CYBERGUARD_API_URL` if the API is elsewhere.
