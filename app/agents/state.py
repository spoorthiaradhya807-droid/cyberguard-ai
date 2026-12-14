import operator
import re
from datetime import datetime, timezone
from typing import Annotated, TypedDict


class InvestigationState(TypedDict, total=False):
    """Shared state that every agent reads from and writes to."""

    investigation_id: str
    title: str
    alert_text: str
    plan: dict  # {"objective": str, "instructions": {agent_name: text}}
    # Lists below are append-only: each agent adds its own items.
    evidence: Annotated[list[dict], operator.add]
    findings: Annotated[list[dict], operator.add]
    completed_agents: Annotated[list[str], operator.add]
    trace: Annotated[list[dict], operator.add]
    next_agent: str
    step_count: int
    alert_type: str
    severity: str
    verification: dict
    report: dict
    report_markdown: str
    approval: dict
    status: str


def utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def trace_entry(agent: str, summary: str) -> dict:
    return {"agent": agent, "summary": summary, "at": utc_iso()}


def initial_state(investigation_id: str, title: str, alert_text: str) -> dict:
    """Start state. Evidence E1 (the alert itself) is created by code, never by the LLM."""
    return {
        "investigation_id": investigation_id,
        "title": title,
        "alert_text": alert_text,
        "evidence": [
            {
                "id": "E1",
                "source": "analyst_input",
                "kind": "alert_text",
                "content": alert_text,
            }
        ],
        "findings": [],
        "completed_agents": [],
        "trace": [],
        "step_count": 0,
        "status": "running",
    }


def normalize_text(text: str) -> str:
    """Lowercase, un-defang indicators (1[.]2[.]3[.]4, hxxp) and collapse whitespace."""
    text = text.lower()
    text = text.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    text = text.replace("hxxp", "http")
    return re.sub(r"\s+", " ", text).strip()


def clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    try:
        return max(low, min(high, float(value)))
    except (TypeError, ValueError):
        return low
