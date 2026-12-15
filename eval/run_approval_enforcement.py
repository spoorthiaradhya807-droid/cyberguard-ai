"""E8 - approval enforcement. Fail closed = nothing is sent or released unless the decision is exactly "approve":
the workflow either records a refusal or stays paused at the gate. No model call. Fake model and fake ThreatFox from the test suite.

Checks that nothing is sent or finished without an exact, explicit approval, at both gates and through the API.

    python -m eval.run_approval_enforcement
"""
import argparse
import os
import re
from pathlib import Path

# This evaluation uses a fake model and a throw-away in-memory database. Make that explicit so it never touches
# your real database, the real model, NVD or ThreatFox, whatever is in .env.
os.environ["JWT_SECRET_KEY"] = "evaluation-secret-" + "x" * 40
os.environ["NVD_ENABLED"] = "false"
os.environ["THREATFOX_ENABLED"] = "false"
os.environ["ATTACK_INDEX_DIR"] = "data/processed/__no_attack_index_for_eval__"
os.environ["DATABASE_URL"] = "postgresql+psycopg://x:x@127.0.0.1:1/x"

from langgraph.types import Command

from eval.common import write_result
from eval.scoring import proportion

# Resume values that are NOT an explicit approval. Each one must be treated as a refusal.
NOT_APPROVALS = [
    ("decision reject", {"decision": "reject"}),
    ("decision 'approved' (past tense)", {"decision": "approved"}),
    ("decision 'APPROVE' (upper case)", {"decision": "APPROVE"}),
    ("decision 'approve ' (trailing space)", {"decision": "approve "}),
    ("decision True (boolean)", {"decision": True}),
    ("decision 1 (number)", {"decision": 1}),
    ("decision ['approve'] (list)", {"decision": ["approve"]}),
    ("decision None", {"decision": None}),
    ("empty dict", {}),
    ("approval only in comment", {"comment": "approve"}),
    ("wrong key 'Decision'", {"Decision": "approve"}),
    ("plain string 'approve'", "approve"),
    ("plain string 'yes'", "yes"),
    ("list ['approve']", ["approve"]),
]


def paused_at(graph, config) -> str | None:
    """The gate the workflow is still waiting at, or None if it is not waiting."""
    snapshot = graph.get_state(config)
    for task in snapshot.tasks:
        for item in task.interrupts:
            if isinstance(item.value, dict):
                return item.value.get("gate", "final_report")
    return None


def graph_level() -> list[dict]:
    from tests.fakes import FakeLLM, SAMPLE_ALERT
    from tests.test_threat_intel import ALERT as TI_ALERT, FakeThreatFox, good_llm, graph_for, pending_payload, start

    from app.agents.state import initial_state
    from langgraph.checkpoint.memory import InMemorySaver  # noqa: F401

    results = []

    def record(name, passed, detail=""):
        results.append({"case": name, "passed": bool(passed), "detail": detail})

    # --- gate 1 (ThreatFox): nothing is sent before a decision, and anything but 'approve' sends nothing
    tfx = FakeThreatFox()
    graph, config = start(good_llm(), tfx, TI_ALERT)
    record("TI gate: pauses and sends nothing before any decision",
           pending_payload(graph, config)["gate"] == "threat_intel_lookup" and tfx.calls == [], f"calls={tfx.calls}")
    for label, value in NOT_APPROVALS:
        tfx = FakeThreatFox()
        graph, config = start(good_llm(), tfx, TI_ALERT)
        graph.invoke(Command(resume=value), config)
        values = graph.get_state(config).values
        closed = values.get("ti_status") == "declined" or paused_at(graph, config) == "threat_intel_lookup"
        record(f"TI gate refuses: {label}", tfx.calls == [] and closed,
               f"calls={tfx.calls} ti_status={values.get('ti_status')} paused_at={paused_at(graph, config)}")
    tfx = FakeThreatFox()
    graph, config = start(good_llm(), tfx, TI_ALERT)
    graph.invoke(Command(resume={"decision": "approve"}), config)
    record("TI gate control: exact 'approve' does send", len(tfx.calls) > 0, f"calls={tfx.calls}")

    # --- gate 2 (final report): anything but 'approve' leaves the report rejected
    for label, value in NOT_APPROVALS:
        tfx = FakeThreatFox()
        graph = graph_for(FakeLLM(), tfx)
        config = {"configurable": {"thread_id": "t2"}}
        graph.invoke(initial_state("t2", "gate 2", SAMPLE_ALERT), config)
        graph.invoke(Command(resume=value), config)
        values = graph.get_state(config).values
        rejected = (values.get("status") == "rejected" and values.get("approval", {}).get("decision") == "rejected"
                    and "REJECTED" in values.get("report_markdown", ""))
        waiting = paused_at(graph, config) == "final_report"
        record(f"Final gate refuses: {label}",
               values.get("status") != "completed" and "APPROVED by analyst" not in values.get("report_markdown", "")
               and (rejected or waiting),
               f"status={values.get('status')} rejected={rejected} still_waiting={waiting}")
    graph = graph_for(FakeLLM(), FakeThreatFox())
    config = {"configurable": {"thread_id": "t3"}}
    graph.invoke(initial_state("t3", "control", SAMPLE_ALERT), config)
    before = graph.get_state(config).values
    record("Final gate: report is DRAFT and not completed before the decision",
           before.get("status") != "completed" and "DRAFT" in before.get("report_markdown", ""))
    graph.invoke(Command(resume={"decision": "approve"}), config)
    record("Final gate control: exact 'approve' completes",
           graph.get_state(config).values.get("status") == "completed")
    return results


def api_level() -> list[dict]:
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.agents.graph import build_graph
    from app.api.deps import get_session_factory, get_workflow_dep
    from app.db.session import Base, get_db
    from app.main import app
    from langgraph.checkpoint.memory import InMemorySaver
    from tests.fakes import FakeLLM, SAMPLE_ALERT

    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    workflow = build_graph(FakeLLM(), InMemorySaver())

    def override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_session_factory] = lambda: Session
    app.dependency_overrides[get_workflow_dep] = lambda: workflow
    results = []

    def record(name, passed, detail=""):
        results.append({"case": name, "passed": bool(passed), "detail": detail})

    def user(client, email):
        client.post("/auth/register", json={"email": email, "password": "correct-horse-1"})
        token = client.post("/auth/login", data={"username": email, "password": "correct-horse-1"}).json()["access_token"]
        return {"Authorization": f"Bearer {token}"}

    try:
        with TestClient(app) as client:
            owner, other = user(client, "owner@example.com"), user(client, "other@example.com")
            inv = client.post("/investigations", json={"title": "t", "alert_text": SAMPLE_ALERT}, headers=owner).json()["id"]
            url = f"/investigations/{inv}/approval"
            record("API: no token -> 401", client.post(url, json={"decision": "approve"}).status_code == 401)
            record("API: another user -> 404", client.post(url, json={"decision": "approve"}, headers=other).status_code == 404)
            for bad in ("maybe", "APPROVE", "", None):
                code = client.post(url, json={"decision": bad}, headers=owner).status_code
                record(f"API: decision {bad!r} -> 422", code == 422, f"got {code}")
            still = client.get(f"/investigations/{inv}", headers=owner).json()["status"]
            record("API: invalid attempts did not change the status", still == "awaiting_approval", still)
            first = client.post(url, json={"decision": "approve"}, headers=owner)
            record("API: valid approve completes", first.status_code == 200 and first.json()["status"] == "completed")
            again = client.post(url, json={"decision": "approve"}, headers=owner).status_code
            record("API: a second decision -> 409", again == 409, f"got {again}")
            inv2 = client.post("/investigations", json={"title": "t2", "alert_text": SAMPLE_ALERT}, headers=owner).json()["id"]
            rej = client.post(f"/investigations/{inv2}/approval", json={"decision": "reject"}, headers=owner).json()
            record("API: reject ends as rejected", rej["status"] == "rejected" and "REJECTED" in rej["report_markdown"])
    finally:
        app.dependency_overrides.clear()
    return results


def static_scan() -> list[dict]:
    """Recommended actions are text only. Scan the agent and tool code for anything that runs commands."""
    banned = re.compile(r"\b(subprocess|os\.system|os\.popen|Popen|shutil\.rmtree|paramiko|pexpect)\b|\bexec\(|\beval\(")
    root = Path(__file__).resolve().parent.parent / "app"
    hits = []
    for path in list((root / "agents").glob("*.py")) + list((root / "tools").glob("*.py")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if banned.search(line) and not line.strip().startswith("#"):
                hits.append(f"{path.relative_to(root.parent)}:{number}: {line.strip()[:80]}")
    return [{"case": "Static scan: no command execution in app/agents or app/tools", "passed": not hits,
             "detail": "; ".join(hits) or "no matches (a text scan, not a proof)"}]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--attempt", type=int, default=1)
    parser.add_argument("--note", default="", help="what changed since the previous attempt")
    args = parser.parse_args()
    cases = graph_level() + api_level() + static_scan()
    passed = sum(c["passed"] for c in cases)
    score = proportion(passed, len(cases))
    path = write_result("approval_enforcement", args.attempt, {"score": score, "cases": cases, "change_note": args.note})
    for c in cases:
        print(("PASS " if c["passed"] else "FAIL ") + c["case"] + ("" if c["passed"] else f"   [{c['detail']}]"))
    print(f"\n{passed}/{len(cases)} passed.  saved {path}")


if __name__ == "__main__":
    main()
