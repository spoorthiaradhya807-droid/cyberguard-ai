from collections.abc import Callable
from dataclasses import dataclass, field

from app.agents.log_investigation import make_log_investigation_node
from app.agents.triage import make_triage_node
from app.agents.verification import make_verification_node


@dataclass
class WorkerSpec:
    node: Callable
    description: str
    stage: str = "analysis"  # "analysis" agents run first; the "final" agent runs last
    requires: tuple[str, ...] = field(default_factory=tuple)


def default_workers(llm) -> dict[str, WorkerSpec]:
    """Specialist agents available in this build. More are added in later steps."""
    return {
        "alert_triage": WorkerSpec(
            node=make_triage_node(llm),
            description="Classifies the alert, assigns preliminary severity, lists suspicious indicators.",
        ),
        "log_investigation": WorkerSpec(
            node=make_log_investigation_node(llm),
            description="Explains and prioritises the detections found in an uploaded log file, builds the timeline.",
            requires=("alert_triage",),
        ),
        "verification_reporting": WorkerSpec(
            node=make_verification_node(llm),
            description="Checks every finding against evidence, scores confidence, writes the report.",
            stage="final",
        ),
    }
