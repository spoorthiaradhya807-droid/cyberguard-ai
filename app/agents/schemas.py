from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["informational", "low", "medium", "high", "critical"]
IndicatorType = Literal[
    "ip", "domain", "url", "file_hash", "user", "host", "process",
    "command_line", "file_path", "port", "event_id", "other",
]


class AgentTask(BaseModel):
    agent: str
    instruction: str


class SupervisorPlan(BaseModel):
    objective: str = Field(description="One or two sentences: what must be established")
    tasks: list[AgentTask] = Field(description="One short instruction per specialist agent")


class SupervisorChoice(BaseModel):
    next_agent: str = Field(description="Exactly one name from the allowed list")
    reason: str


class Indicator(BaseModel):
    type: IndicatorType
    role: Literal["suspicious", "affected_asset"] = Field(
        default="suspicious",
        description="suspicious = attacker-side or malicious (attacker IP, malicious process, command). "
        "affected_asset = the victim host or user account that was targeted",
    )
    value: str = Field(description="Copied EXACTLY as written in the alert text")
    reason: str
    confidence: float = Field(description="0.0 to 1.0")


class TriageResult(BaseModel):
    alert_type: str = Field(description="Short category, e.g. 'Brute-force logon followed by success'")
    severity: Severity
    severity_rationale: str
    summary: str
    confidence: float = Field(description="0.0 to 1.0")
    indicators: list[Indicator]


class ReportDraft(BaseModel):
    executive_summary: str
    analysis: str
    recommended_actions: list[str]
    limitations: str


class LogFindingItem(BaseModel):
    claim: str = Field(description="One factual statement supported by the detections")
    detection_ids: list[str] = Field(description="Detection IDs such as D1 that support the claim")
    quote: str | None = Field(
        default=None, description="Optional value copied EXACTLY from the detection evidence text"
    )
    confidence: float = Field(description="0.0 to 1.0")


class LogInvestigationResult(BaseModel):
    assessment: str = Field(description="Two or three sentences on what the detections show together")
    findings: list[LogFindingItem]


class AttackMappingItem(BaseModel):
    finding_id: str = Field(description="The finding ID, such as F4")
    technique_id: str = Field(description="One technique ID from that finding's candidate list")
    rationale: str = Field(description="One sentence tying the finding's own words to the technique")
    confidence: float = Field(description="0.0 to 1.0")


class AttackMappingResult(BaseModel):
    mappings: list[AttackMappingItem]


class VulnAssessmentItem(BaseModel):
    cve_id: str = Field(description="A CVE id from the provided list, copied exactly")
    relevance: Literal["likely_related", "possibly_related", "unclear"]
    rationale: str = Field(description="One sentence that points to words in the CVE description or the findings")
    confidence: float = Field(description="0.0 to 1.0")


class VulnAssessmentResult(BaseModel):
    assessments: list[VulnAssessmentItem]


class TIAssessmentItem(BaseModel):
    value: str = Field(description="The indicator value from the list, copied exactly")
    relation: Literal["consistent", "inconsistent", "unclear"] = Field(
        description="Whether the ThreatFox match fits the behaviour described in the findings"
    )
    rationale: str = Field(description="One sentence that points to words in the match or the findings")
    confidence: float = Field(description="0.0 to 1.0")


class TIAssessmentResult(BaseModel):
    assessments: list[TIAssessmentItem]
