# CyberGuard AI

Multi-Agent Cybersecurity Investigation and Threat Analysis System
(LangGraph supervisor + 7 cooperating agents, human-in-the-loop approval).

Status: Step 11 - dataset analysis (upload a flow CSV, scored by the UNSW-NB15 baseline).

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
