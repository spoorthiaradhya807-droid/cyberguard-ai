from langgraph.checkpoint.memory import InMemorySaver

from app.agents.graph import build_graph
from app.agents.schemas import TriageResult
from app.agents.state import initial_state
from app.config import get_settings
from app.tools.log_analysis import analyze_log_bytes
from tests.fakes import SAMPLE_ALERT, FakeLLM, default_triage
from tests.test_investigations_api import make_user

SAMPLE_BYTES = open("data/samples/sample_alert.txt", "rb").read()


def run_with_logs(llm):
    graph = build_graph(llm, InMemorySaver())
    config = {"configurable": {"thread_id": "t1"}}
    analysis = analyze_log_bytes(SAMPLE_BYTES, "sample_alert.txt")
    graph.invoke(initial_state("t1", "Test", SAMPLE_ALERT, analysis), config)
    return graph.get_state(config).values


def test_log_agent_adds_rule_findings_and_drops_invalid_citations():
    values = run_with_logs(FakeLLM())
    mine = [f for f in values["findings"] if f["agent"] == "log_investigation"]
    assert len(mine) == len(values["detections"]) + 1  # one per detection + one valid correlation
    assert all(f["evidence_ids"] for f in mine)
    assert not any("Made-up" in f["claim"] for f in mine)
    assert values["timeline"] and values["log_summary"]["detections"] >= 5
    assert not values["verification"]["unsupported"] or all(
        u["id"] not in {f["id"] for f in mine if f["quote"] is None} for u in values["verification"]["unsupported"]
    )


def test_severity_floor_cannot_be_lowered_by_the_model():
    low = default_triage().model_copy(update={"severity": "informational"})
    values = run_with_logs(FakeLLM(triage=low))
    assert values["severity"] == "critical"


def test_no_upload_means_agent_skips_without_calling_model():
    llm = FakeLLM()
    graph = build_graph(llm, InMemorySaver())
    config = {"configurable": {"thread_id": "t2"}}
    graph.invoke(initial_state("t2", "Test", SAMPLE_ALERT), config)
    assert "LogInvestigationResult" not in llm.calls


def upload(client, headers, name="sample_alert.txt", data=SAMPLE_BYTES):
    return client.post("/uploads", files={"file": (name, data)}, headers=headers)


def test_upload_requires_auth_and_validates(client, tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "upload_dir", str(tmp_path))
    assert client.post("/uploads", files={"file": ("a.log", b"x")}).status_code == 401
    headers = make_user(client)
    assert upload(client, headers, "evil.exe", b"MZ").status_code == 415
    assert upload(client, headers, "empty.log", b"  ").status_code == 400
    assert upload(client, headers, "bin.log", b"ab\x00cd").status_code == 415
    monkeypatch.setattr(get_settings(), "max_upload_bytes", 10)
    assert upload(client, headers, "big.log", b"x" * 50).status_code == 413


def test_upload_then_investigate_with_logs(client, tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "upload_dir", str(tmp_path))
    headers = make_user(client)
    created = upload(client, headers, "../../etc/passwd.txt")
    assert created.status_code == 201
    body = created.json()
    assert len(body["sha256"]) == 64 and "/" not in body["original_name"] and ".." not in body["original_name"]
    assert all(str(tmp_path) in str(p) for p in tmp_path.rglob("*.txt"))

    res = client.post("/investigations", json={"title": "With logs", "alert_text": SAMPLE_ALERT,
                                              "upload_id": body["id"]}, headers=headers)
    assert res.status_code == 202
    detail = client.get(f"/investigations/{res.json()['id']}", headers=headers).json()
    assert detail["status"] == "awaiting_approval" and detail["upload_id"] == body["id"]
    assert detail["severity"] == "critical"
    assert detail["result"]["timeline"] and detail["result"]["detections"]


def test_cannot_use_someone_elses_upload(client, tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "upload_dir", str(tmp_path))
    owner = make_user(client)
    other = make_user(client, "other@example.com")
    upload_id = upload(client, owner).json()["id"]
    res = client.post("/investigations", json={"title": "x", "alert_text": SAMPLE_ALERT,
                                              "upload_id": upload_id}, headers=other)
    assert res.status_code == 404


def test_model_confidence_is_capped_and_short_quotes_do_not_count():
    from app.agents.schemas import Indicator
    triage = default_triage().model_copy(update={"indicators": [
        Indicator(type="process", value="Word", reason="office app", confidence=0.99)]})
    values = run_with_logs(FakeLLM(triage=triage))
    assert max(f["confidence"] for f in values["findings"]) <= 0.9
    # a one-word quote matches almost anything, so it must not count as proof
    bad = {u["id"]: u["reason"] for u in values["verification"]["unsupported"]}
    assert any("too short" in reason for reason in bad.values())


def test_triage_prompt_includes_log_detections():
    llm = FakeLLM()
    seen = []
    original = llm.with_structured_output

    def spy(schema, **kw):
        runnable = original(schema, **kw)
        if schema is TriageResult:
            from langchain_core.runnables import RunnableLambda
            return RunnableLambda(lambda msgs: (seen.append(msgs[1].content), runnable.invoke(msgs))[1])
        return runnable

    llm.with_structured_output = spy
    run_with_logs(llm)
    assert "<log_detections>" in seen[0] and "winword.exe launched powershell.exe" in seen[0]