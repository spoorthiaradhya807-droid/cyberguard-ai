from collections.abc import Callable
from dataclasses import dataclass, field

from app.agents.attack_mapping import make_attack_mapping_node
from app.agents.log_investigation import make_log_investigation_node
from app.agents.threat_intel import make_threat_intel_node
from app.agents.triage import make_triage_node
from app.agents.vulnerability_research import make_vulnerability_research_node
from app.agents.verification import make_verification_node


@dataclass
class WorkerSpec:
    node: Callable
    description: str
    stage: str = "analysis"  # "analysis" agents run first; the "final" agent runs last
    requires: tuple[str, ...] = field(default_factory=tuple)


def default_workers(llm, attack_store_provider=None, nvd_provider=None, threatfox_provider=None) -> dict[str, WorkerSpec]:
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
        "attack_mapping": WorkerSpec(
            node=make_attack_mapping_node(llm, attack_store_provider),
            description="Maps findings to MITRE ATT&CK techniques using retrieved candidates from the real ATT&CK data.",
            requires=("log_investigation",),
        ),
        "vulnerability_research": WorkerSpec(
            node=make_vulnerability_research_node(llm, nvd_provider),
            description="Looks up CVEs named in the alert, or affecting software the analyst listed, in the NVD database.",
            requires=("attack_mapping",),
        ),
        "threat_intel": WorkerSpec(
            node=make_threat_intel_node(llm, threatfox_provider),
            description="Looks up suspicious public IPs, domains and hashes in ThreatFox, after an analyst approves sending them.",
            requires=("vulnerability_research",),
        ),
        "verification_reporting": WorkerSpec(
            node=make_verification_node(llm),
            description="Checks every finding against evidence, scores confidence, writes the report.",
            stage="final",
        ),
    }
