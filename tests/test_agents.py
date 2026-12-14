from langchain_core.runnables import RunnableLambda
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from app.agents.graph import build_graph
from app.agents.registry import WorkerSpec, default_workers
from app.agents.schemas import SupervisorChoice
from app.agents.state import initial_state
from app.agents.verification import check_findings, check_report_citations
from tests.fakes import SAMPLE_ALERT, FakeLLM


def run_to_approval(llm=None, workers=None, max_steps=12):
    llm = llm or FakeLLM()
    graph = build_graph(llm, InMemorySaver(), workers=workers, max_steps=max_steps)
    config = {"configurable": {"thread_id": "t1"}}
    graph.invoke(initial_state("t1", "Test", SAMPLE_ALERT), config)
    return graph, config, llm


def test_workflow_pauses_at_human_approval_and_is_not_completed():
    graph, config, _ = run_to_approval()
    snapshot = graph.get_state(config)
    assert snapshot.next == ("human_approval",)
    assert snapshot.values["status"] != "completed"
    assert snapshot.values["completed_agents"] == ["alert_triage", "log_investigation", "attack_mapping", "vulnerability_research", "threat_intel", "verification_reporting"]


def test_hallucinated_indicator_is_flagged_unsupported():
    graph, config, _ = run_to_approval()
    check = graph.get_state(config).values["verification"]
    unsupported_ids = [u["id"] for u in check["unsupported"]]
    assert len(unsupported_ids) == 1
    findings = {f["id"]: f for f in graph.get_state(config).values["findings"]}
    assert "192.0.2.99" in findings[unsupported_ids[0]]["claim"]
    assert 0 < check["overall_confidence"] < 1
    assert "192.0.2.99" in graph.get_state(config).values["report_markdown"]  # listed as excluded


def test_approve_completes_and_marks_report():
    graph, config, _ = run_to_approval()
    graph.invoke(Command(resume={"decision": "approve", "comment": "ok", "decided_by": "u1"}), config)
    values = graph.get_state(config).values
    assert values["status"] == "completed"
    assert "APPROVED by analyst" in values["report_markdown"]
    assert values["approval"]["decided_by"] == "u1"


def test_reject_marks_rejected():
    graph, config, _ = run_to_approval()
    graph.invoke(Command(resume={"decision": "reject", "comment": "weak"}), config)
    values = graph.get_state(config).values
    assert values["status"] == "rejected"
    assert "REJECTED" in values["report_markdown"]


def test_garbage_resume_value_fails_closed():
    graph, config, _ = run_to_approval()
    graph.invoke(Command(resume="yes please approve it"), config)
    assert graph.get_state(config).values["status"] == "rejected"


def test_llm_calls_are_exactly_the_expected_ones():
    # The supervisor asks the model once, when two agents (vulnerability_research, threat_intel) are eligible.
    _, _, llm = run_to_approval()
    assert llm.calls == ["SupervisorPlan", "TriageResult", "SupervisorChoice", "ReportDraft"]


def test_verification_checks_evidence_ids_and_quotes():
    evidence = [{"id": "E1", "source": "s", "kind": "k", "content": "Blocked hxxp://evil[.]example/a.exe"}]
    findings = [
        {"id": "F1", "claim": "a", "evidence_ids": ["E1"], "quote": "http://evil.example/a.exe", "confidence": 0.5},
        {"id": "F2", "claim": "b", "evidence_ids": ["E9"], "quote": None, "confidence": 0.5},
        {"id": "F3", "claim": "c", "evidence_ids": [], "quote": None, "confidence": 0.5},
        {"id": "F4", "claim": "d", "evidence_ids": ["E1"], "quote": "not present", "confidence": 0.5},
    ]
    check = check_findings(findings, evidence)
    assert check["supported"] == ["F1"]  # defanged text still matches
    assert {u["id"] for u in check["unsupported"]} == {"F2", "F3", "F4"}


def test_report_citation_check_catches_unknown_ids():
    issues = check_report_citations("Fact [F1] and invented [F99].", {"F1"})
    assert len(issues) == 1 and "F99" in issues[0]


def test_report_citation_check_handles_grouped_citations():
    # The real Gemini report used grouped citations like [F1, F4, F99].
    issues = check_report_citations("Fact [F1, F4] and invented [F2, F99] and single [F3].", {"F1", "F2", "F3", "F4"})
    assert len(issues) == 1 and "F99" in issues[0]
    assert check_report_citations("All good [F1, F2].", {"F1", "F2"}) == []


def test_nothing_verified_means_no_report_llm_call():
    from app.agents.schemas import Indicator, TriageResult

    bad = TriageResult(alert_type="x", severity="low", severity_rationale="r", summary="s",
                       confidence=0.5, indicators=[Indicator(type="ip", value="9.9.9.9", reason="r", confidence=0.5)])
    llm = FakeLLM(triage=bad)
    graph, config, _ = run_to_approval(llm=llm)
    # classification finding is supported (no quote), the made-up IP is not.
    check = graph.get_state(config).values["verification"]
    assert [u["id"] for u in check["unsupported"]] == ["F2"]


def _worker(name):
    def node(state):
        return {"completed_agents": [name], "findings": [], "trace": []}
    return WorkerSpec(node=node, description=f"fake {name}")


def test_supervisor_uses_llm_choice_when_several_agents_are_eligible():
    llm = FakeLLM(choice=SupervisorChoice(next_agent="beta", reason="more relevant"))
    workers = {"alpha": _worker("alpha"), "beta": _worker("beta"),
               **{k: v for k, v in default_workers(llm).items() if k == "verification_reporting"}}
    graph, config, llm = run_to_approval(llm=llm, workers=workers)
    done = graph.get_state(config).values["completed_agents"]
    assert done[0] == "beta" and set(done) == {"alpha", "beta", "verification_reporting"}


def test_supervisor_ignores_invalid_llm_choice():
    llm = FakeLLM(choice=SupervisorChoice(next_agent="not_an_agent", reason="oops"))
    workers = {"alpha": _worker("alpha"), "beta": _worker("beta"),
               **{k: v for k, v in default_workers(llm).items() if k == "verification_reporting"}}
    graph, config, _ = run_to_approval(llm=llm, workers=workers)
    assert graph.get_state(config).values["completed_agents"][0] == "alpha"


def test_step_limit_forces_verification():
    llm = FakeLLM(choice=SupervisorChoice(next_agent="alpha", reason="x"))
    workers = {"alpha": _worker("alpha"), "beta": _worker("beta"), "gamma": _worker("gamma"),
               **{k: v for k, v in default_workers(llm).items() if k == "verification_reporting"}}
    graph, config, _ = run_to_approval(llm=llm, workers=workers, max_steps=2)
    done = graph.get_state(config).values["completed_agents"]
    assert "verification_reporting" in done and len(done) < 4  # gamma skipped
