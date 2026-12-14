from langchain_core.runnables import RunnableLambda

from app.agents.schemas import (
    AgentTask, AttackMappingResult, Indicator, LogFindingItem, LogInvestigationResult, ReportDraft, SupervisorChoice,
    SupervisorPlan, TIAssessmentResult, TriageResult, VulnAssessmentResult,
)

SAMPLE_ALERT = (
    "2026-11-29T02:14:07Z host=WS-FIN-07 user=jdoe EventID=4625 failed logon x48 "
    "from 203.0.113.45. 02:22:10Z winword.exe spawned powershell.exe -nop -w hidden -enc SQBFAFgA. "
    "02:22:44Z outbound connection to 198.51.100.23:4444"
)


def default_plan():
    return SupervisorPlan(
        objective="Establish whether this is a compromise.",
        tasks=[AgentTask(agent="alert_triage", instruction="Classify and list indicators.")],
    )


def default_triage():
    return TriageResult(
        alert_type="Brute force followed by encoded PowerShell",
        severity="high",
        severity_rationale="Many failed logons then a hidden encoded PowerShell launched by Word.",
        summary="Likely compromise of jdoe.",
        confidence=0.8,
        indicators=[
            Indicator(type="ip", value="203.0.113.45", reason="source of failed logons", confidence=0.9),
            Indicator(type="command_line", value="powershell.exe -nop -w hidden -enc SQBFAFgA",
                      reason="encoded hidden PowerShell", confidence=0.9),
            # Hallucinated on purpose: this value is NOT in the alert text.
            Indicator(type="ip", value="192.0.2.99", reason="made-up address", confidence=0.7),
        ],
    )


def default_report():
    return ReportDraft(
        executive_summary="Likely credential attack followed by code execution [F2][F3].",
        analysis="Failed logons came from one address [F2]. Encoded PowerShell ran afterwards [F3].",
        recommended_actions=["Isolate WS-FIN-07 after analyst review", "Reset jdoe credentials"],
        limitations="Only the supplied alert text was analysed.",
    )


def default_log_result():
    return LogInvestigationResult(
        assessment="Failed logons, then a success, then Office launching PowerShell.",
        findings=[
            LogFindingItem(
                claim="The successful logon followed the failed attempts from the same address, "
                "and an Office process later started PowerShell.",
                detection_ids=["D1", "D2"], quote="203.0.113.45", confidence=0.8,
            ),
            # Invalid on purpose: D99 does not exist, so code must drop it.
            LogFindingItem(claim="Made-up claim", detection_ids=["D99"], confidence=0.9),
        ],
    )


class FakeLLM:
    """Stands in for Gemini. Returns prepared structured answers and records the calls."""

    def __init__(self, plan=None, triage=None, report=None, choice=None, error=None, log_result=None,
                 mapping=None, vuln=None, ti=None):
        self.outputs = {
            SupervisorPlan: plan or default_plan(),
            TriageResult: triage or default_triage(),
            ReportDraft: report or default_report(),
            SupervisorChoice: choice or SupervisorChoice(next_agent="vulnerability_research", reason="default"),
            LogInvestigationResult: log_result or default_log_result(),
            AttackMappingResult: mapping or AttackMappingResult(mappings=[]),
            VulnAssessmentResult: vuln or VulnAssessmentResult(assessments=[]),
            TIAssessmentResult: ti or TIAssessmentResult(assessments=[]),
        }
        self.error = error
        self.calls: list[str] = []
        self.messages: dict[str, list] = {}  # the last messages sent for each schema

    def with_structured_output(self, schema, **kwargs):
        def run(_messages):
            self.calls.append(schema.__name__)
            self.messages[schema.__name__] = _messages
            if self.error:
                raise self.error
            output = self.outputs[schema]
            if output is None:
                raise AssertionError(f"No fake output prepared for {schema.__name__}")
            return output

        return RunnableLambda(run)
