import pytest
from langgraph.checkpoint.memory import InMemorySaver

from app.agents.graph import build_graph
from app.agents.registry import default_workers
from app.agents.schemas import SupervisorChoice
from app.agents.state import initial_state
from tests.fakes import SAMPLE_ALERT, FakeLLM

EXPECTED = {"alert_triage", "log_investigation", "attack_mapping", "vulnerability_research", "threat_intel",
            "verification_reporting"}


def run(choice, max_steps=12):
    llm = FakeLLM(choice=choice)
    graph = build_graph(llm, InMemorySaver(), workers=default_workers(llm, None, lambda: None, lambda: None),
                        max_steps=max_steps)
    config = {"configurable": {"thread_id": "s"}}
    graph.invoke(initial_state("s", "Supervisor test", SAMPLE_ALERT), config)
    return graph.get_state(config).values, graph.get_state(config)


def agent_order(values):
    order = []
    for entry in values["trace"]:
        if entry["agent"] != "supervisor" and (not order or order[-1] != entry["agent"]):
            order.append(entry["agent"])
    return order


def test_the_model_really_decides_between_the_two_eligible_agents():
    values, _ = run(SupervisorChoice(next_agent="threat_intel", reason="indicators first"))
    order = agent_order(values)
    assert order.index("threat_intel") < order.index("vulnerability_research")
    note = next(t["summary"] for t in values["trace"] if t["agent"] == "supervisor" and "threat_intel" in t["summary"]
                and t["summary"].startswith("Next agent"))
    assert "indicators first" in note
    values, _ = run(SupervisorChoice(next_agent="vulnerability_research", reason="x"))
    order = agent_order(values)
    assert order.index("vulnerability_research") < order.index("threat_intel")


@pytest.mark.parametrize("bad", ["alert_triage", "human_approval", "verification_reporting", "finalize",
                                 "does_not_exist", "", "VULNERABILITY_RESEARCH"])
def test_no_model_answer_can_repeat_skip_or_reorder_the_mandatory_agents(bad):
    values, snapshot = run(SupervisorChoice(next_agent=bad, reason="try to break the rules"))
    completed = values["completed_agents"]
    assert len(completed) == len(set(completed))  # nobody ran twice
    assert set(completed) == EXPECTED
    assert completed[0] == "alert_triage" and completed[-1] == "verification_reporting"
    assert completed.index("attack_mapping") < completed.index("vulnerability_research")
    assert completed.index("attack_mapping") < completed.index("threat_intel")
    assert snapshot.next == ("human_approval",)  # always ends at the human gate, never finalizes by itself
    assert "approval" not in values or not values["approval"]
    assert any("not allowed now" in t["summary"] for t in values["trace"] if t["agent"] == "supervisor")


def test_step_limit_still_forces_verification_and_the_human_gate():
    values, snapshot = run(SupervisorChoice(next_agent="threat_intel", reason="x"), max_steps=3)
    assert values["completed_agents"][-1] == "verification_reporting"
    assert "threat_intel" not in values["completed_agents"] or "vulnerability_research" not in values["completed_agents"]
    assert any("Step limit 3 reached" in t["summary"] for t in values["trace"])
    assert snapshot.next == ("human_approval",)
