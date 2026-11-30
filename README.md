# CyberGuard AI

Multi-Agent Cybersecurity Investigation and Threat Analysis System
(LangGraph supervisor + 7 cooperating agents, human-in-the-loop approval).

Status: Step 1 - environment and smoke tests.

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
