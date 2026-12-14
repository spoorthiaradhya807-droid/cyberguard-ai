import httpx
import pytest
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.types import Command

from app.agents.graph import build_graph
from app.agents.registry import default_workers
from app.agents.schemas import Indicator, TIAssessmentItem, TIAssessmentResult, TriageResult
from app.agents.state import initial_state
from app.tools.threat_intel import ThreatFoxClient, ThreatIntelError, select_lookups
from tests.fakes import FakeLLM

PUBLIC_IP = "45.33.32.156"
SHA256 = "a" * 64


def ind(kind, value, role="suspicious"):
    return {"type": kind, "value": value, "role": role, "confidence": 0.8}


def evidence(text):
    return [{"id": "E1", "source": "analyst_input", "kind": "alert_text", "content": text}]


# ---------- what may ever be sent ----------

def test_only_public_plausible_values_that_are_in_the_evidence_may_be_sent():
    text = (f"beacon to {PUBLIC_IP} and evil-example.net, also 10.0.0.5, 203.0.113.9, winword.exe, host.corp.local, "
            f"hash {SHA256}, sha1 {'b' * 40}, http://x.example.org/a?token=SECRET, ghost.example.com")
    wanted = [
        ind("ip", PUBLIC_IP), ind("ip", "10.0.0.5"), ind("ip", "203.0.113.9"), ind("ip", "999.1.1.1"),
        ind("domain", "Evil-Example.net"), ind("domain", "winword.exe"), ind("domain", "host.corp.local"),
        ind("file_hash", SHA256.upper()), ind("file_hash", "b" * 40),
        ind("url", "http://x.example.org/a?token=SECRET"),
        ind("domain", "invented.example.com"),  # not in the evidence
        ind("ip", "8.8.8.8", role="affected_asset"),  # victim assets are never sent
        ind("user", "jdoe"),
        ind("ip", PUBLIC_IP),  # duplicate
    ]
    result = select_lookups(wanted, evidence(text))
    assert result["lookups"] == [
        {"type": "ip", "value": PUBLIC_IP}, {"type": "domain", "value": "evil-example.net"},
        {"type": "hash", "value": SHA256},
    ]
    reasons = {s["value"]: s["reason"] for s in result["skipped"]}
    assert "not a public routable" in reasons["10.0.0.5"] and "not a public routable" in reasons["203.0.113.9"]
    assert "not a valid IP" in reasons["999.1.1.1"] and "file name" in reasons["winword.exe"]
    assert "private" in reasons["host.corp.local"] and "MD5 and SHA-256" in reasons["b" * 40]
    assert "secrets" in reasons["http://x.example.org/a?token=SECRET"]
    assert "does not appear" in reasons["invented.example.com"]
    assert "8.8.8.8" not in reasons and "jdoe" in reasons  # affected assets are ignored, other types reported


def test_lookup_limit():
    ips = [f"45.33.32.{i}" for i in range(1, 16)]
    result = select_lookups([ind("ip", ip) for ip in ips], evidence(" ".join(ips)))
    assert len(result["lookups"]) == 10 and "limit of 10" in result["skipped"][0]["reason"]


# ---------- client ----------

def ioc(i, value, level=75, malware="Cobalt Strike"):
    return {"id": str(i), "ioc": value, "ioc_type": "ip:port", "threat_type_desc": "Botnet C2",
            "malware_printable": malware, "confidence_level": level, "first_seen": "2026-11-01 10:00:00 UTC",
            "last_seen": None, "tags": ["cs"]}


def client_for(handler, **kw):
    sleeps = []
    c = ThreatFoxClient("my-secret-key", http=httpx.Client(transport=httpx.MockTransport(handler)),
                        sleep=sleeps.append, min_interval=0, **kw)
    c.sleeps = sleeps
    return c


def test_client_sends_key_in_header_and_filters_to_the_exact_indicator():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"query_status": "ok", "data": [
            ioc(1, f"{PUBLIC_IP}:443", 60), ioc(2, f"{PUBLIC_IP}:8080", 90), ioc(3, "145.33.32.156:80", 100),
            "junk", {"id": 5}]})

    matches = client_for(handler).search("ip", PUBLIC_IP)
    assert [m["ioc"] for m in matches] == [f"{PUBLIC_IP}:8080", f"{PUBLIC_IP}:443"]  # the look-alike 145.33... is dropped
    assert seen[0].headers["Auth-Key"] == "my-secret-key" and b"my-secret-key" not in seen[0].content
    body = seen[0].read().decode()
    assert '"search_ioc"' in body and PUBLIC_IP in body and '"exact_match":false' in body.replace(" ", "")
    assert matches[0]["url"] == "https://threatfox.abuse.ch/ioc/2/"


def test_client_exact_match_for_domains_and_no_result():
    seen = []

    def handler(request):
        seen.append(request.read().decode())
        return httpx.Response(200, json={"query_status": "no_result", "data": "Your search did not yield any results"})

    assert client_for(handler).search("domain", "evil-example.net") == []
    assert '"exact_match":true' in seen[0].replace(" ", "")


def test_client_errors_never_leak_the_key():
    with pytest.raises(ThreatIntelError, match="rejected the Auth-Key") as e:
        client_for(lambda r: httpx.Response(401)).search("ip", PUBLIC_IP)
    assert "my-secret-key" not in str(e.value)
    answers = [httpx.Response(429), httpx.Response(200, json={"query_status": "no_result"})]
    c = client_for(lambda r: answers.pop(0))
    assert c.search("ip", PUBLIC_IP) == [] and c.sleeps == [5]
    with pytest.raises(ThreatIntelError, match="not available"):
        client_for(lambda r: httpx.Response(503)).search("ip", PUBLIC_IP)
    with pytest.raises(ThreatIntelError, match="query_status"):
        client_for(lambda r: httpx.Response(200, json={"query_status": "illegal_search_term"})).search("ip", PUBLIC_IP)
    with pytest.raises(ThreatIntelError, match="not JSON"):
        client_for(lambda r: httpx.Response(200, content=b"<html>")).search("ip", PUBLIC_IP)

    def broken(request):
        raise httpx.ConnectError("down")

    with pytest.raises(ThreatIntelError, match="network error"):
        client_for(broken).search("ip", PUBLIC_IP)


# ---------- the agent and its approval gate ----------

class FakeThreatFox:
    def __init__(self, matches=None, fail=False):
        self.calls = []
        self.matches = matches if matches is not None else {PUBLIC_IP: [{
            "id": "9", "ioc": f"{PUBLIC_IP}:443", "ioc_type": "ip:port", "threat_type": "Botnet C2",
            "malware": "Cobalt Strike", "confidence_level": 75, "first_seen": "2026-11-01", "last_seen": None,
            "tags": ["cs"], "url": "https://threatfox.abuse.ch/ioc/9/"}]}
        self.fail = fail

    def search(self, kind, value):
        self.calls.append((kind, value))
        if self.fail:
            raise ThreatIntelError("ThreatFox not available: HTTP 503.")
        return self.matches.get(value, [])


ALERT = f"Beaconing from WS-01 to {PUBLIC_IP} every 60 seconds, and a lookup of other-bad.example.net was seen."


def triage_with(*indicators):
    return TriageResult(alert_type="Beaconing", severity="high", severity_rationale="regular beacon",
                        summary="s", confidence=0.8, indicators=list(indicators))


def graph_for(llm, tfx):
    workers = default_workers(llm, None, None, (lambda: tfx))
    return build_graph(llm, InMemorySaver(), workers=workers)


def start(llm, tfx, alert=ALERT):
    graph = graph_for(llm, tfx)
    config = {"configurable": {"thread_id": "t1"}}
    graph.invoke(initial_state("t1", "TI test", alert), config)
    return graph, config


def pending_payload(graph, config):
    return [i.value for task in graph.get_state(config).tasks for i in task.interrupts][0]


def good_llm(**kw):
    return FakeLLM(triage=triage_with(
        Indicator(type="ip", value=PUBLIC_IP, reason="beacon destination", confidence=0.9),
        Indicator(type="domain", value="other-bad.example.net", reason="looked up", confidence=0.7),
        Indicator(type="ip", value="192.0.2.99", reason="invented", confidence=0.7),
        Indicator(type="host", value="WS-01", role="affected_asset", reason="victim", confidence=0.9),
    ), **kw)


def test_nothing_is_sent_before_approval_and_the_gate_lists_the_exact_values():
    tfx = FakeThreatFox()
    graph, config = start(good_llm(), tfx)
    payload = pending_payload(graph, config)
    assert tfx.calls == []  # paused at the gate: zero requests so far
    assert payload["gate"] == "threat_intel_lookup" and payload["destination"] == "threatfox-api.abuse.ch"
    assert payload["indicators"] == [{"type": "ip", "value": PUBLIC_IP}, {"type": "domain", "value": "other-bad.example.net"}]
    assert any(s["value"] == "192.0.2.99" for s in payload["not_sent"])  # invented/reserved values are listed as unsent
    assert graph.get_state(config).next == ("threat_intel",)


def test_approval_runs_lookups_builds_verified_findings_and_report():
    tfx = FakeThreatFox()
    llm = good_llm(ti=TIAssessmentResult(assessments=[
        TIAssessmentItem(value=PUBLIC_IP, relation="consistent", rationale="C2 fits the beaconing.", confidence=0.99),
        TIAssessmentItem(value="not-in-list", relation="consistent", rationale="invented", confidence=0.9)]))
    graph, config = start(llm, tfx)
    graph.invoke(Command(resume={"decision": "approve", "comment": "ok", "decided_by": "u1"}), config)
    values = graph.get_state(config).values
    assert tfx.calls == [("ip", PUBLIC_IP), ("domain", "other-bad.example.net")]
    entries = {e["value"]: e for e in values["threat_intel"]}
    assert entries[PUBLIC_IP]["status"] == "matched" and entries[PUBLIC_IP]["relation"] == "consistent"
    assert entries["other-bad.example.net"]["status"] == "no_match"
    claims = {f["id"]: f["claim"] for f in values["findings"] if f["agent"] == "threat_intel"}
    assert any("ThreatFox lists" in c and c.endswith("(model-made): consistent.") for c in claims.values())
    assert any("no match" in c and "does not show the indicator is safe" in c for c in claims.values())
    assert all(fid in values["verification"]["supported"] for fid in claims)
    assert values["ti_approval"]["decision"] == "approved" and values["ti_approval"]["decided_by"] == "u1"
    assert "## Threat intelligence (ThreatFox - analyst to review)" in values["report_markdown"]
    assert "No match does not mean safe" in values["report_markdown"] and "192.0.2.99" in values["report_markdown"]
    trace = next(t["summary"] for t in values["trace"] if t["agent"] == "threat_intel")
    assert "1 matched, 1 no match; 1 assessment(s) dropped" in trace
    assert values["status"] == "running" or "approval" not in values  # the final report gate is still ahead
    assert graph.get_state(config).next == ("human_approval",)


@pytest.mark.parametrize("answer", [{"decision": "reject"}, {"decision": "yes"}, {"comment": "no decision key"}, "approve"])
def test_anything_but_an_explicit_approve_sends_nothing(answer):
    tfx = FakeThreatFox()
    graph, config = start(good_llm(), tfx)
    graph.invoke(Command(resume=answer), config)
    values = graph.get_state(config).values
    assert tfx.calls == [] and values["ti_status"] == "declined" and not values.get("threat_intel")
    assert values["ti_approval"]["decision"] == "rejected"
    assert not any(f["agent"] == "threat_intel" for f in values["findings"])
    assert "Not performed: the analyst declined" in values["report_markdown"]


def test_lookup_failure_is_reported_not_invented():
    tfx = FakeThreatFox(fail=True)
    graph, config = start(good_llm(), tfx)
    graph.invoke(Command(resume={"decision": "approve"}), config)
    values = graph.get_state(config).values
    assert values["ti_status"] == "error" and not any(f["agent"] == "threat_intel" for f in values["findings"])
    assert [e["status"] for e in values["threat_intel"]] == ["error", "not_looked_up"]
    assert "Lookup stopped" in next(t["summary"] for t in values["trace"] if t["agent"] == "threat_intel")
    assert "lookup failed" in values["report_markdown"]


def test_no_gate_when_nothing_is_eligible_or_not_configured():
    tfx = FakeThreatFox()
    llm = FakeLLM(triage=triage_with(Indicator(type="ip", value="203.0.113.7", reason="doc range", confidence=0.8)))
    graph, config = start(llm, tfx, alert="Traffic from 203.0.113.7 seen.")
    assert tfx.calls == [] and graph.get_state(config).next == ("human_approval",)  # went straight to the final gate
    assert "No indicator is eligible" in next(t["summary"] for t in graph.get_state(config).values["trace"] if t["agent"] == "threat_intel")

    graph, config = start(good_llm(), None)
    assert graph.get_state(config).next == ("human_approval",)
    assert "not configured" in next(t["summary"] for t in graph.get_state(config).values["trace"] if t["agent"] == "threat_intel")


# ---------- through the real API: two separate approvals ----------

@pytest.fixture()
def ti_client():
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.api.deps import get_session_factory, get_workflow_dep
    from app.db.session import Base, get_db
    from app.main import app

    engine = create_engine("sqlite+pysqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    tfx = FakeThreatFox()
    workflow = graph_for(good_llm(), tfx)

    def override_get_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_session_factory] = lambda: Session
    app.dependency_overrides[get_workflow_dep] = lambda: workflow
    with TestClient(app) as c:
        c.tfx = tfx
        yield c
    app.dependency_overrides.clear()


def test_api_has_two_gates_and_sends_nothing_until_the_first_is_approved(ti_client):
    from tests.test_investigations_api import make_user

    headers = make_user(ti_client)
    inv = ti_client.post("/investigations", json={"title": "TI api", "alert_text": ALERT}, headers=headers).json()["id"]
    detail = ti_client.get(f"/investigations/{inv}", headers=headers).json()
    assert detail["status"] == "awaiting_approval" and ti_client.tfx.calls == []
    pending = [a for a in detail["approvals"] if a["decision"] == "pending"]
    assert [a["gate"] for a in pending] == ["threat_intel_lookup"]
    assert pending[0]["payload"]["indicators"][0] == {"type": "ip", "value": PUBLIC_IP}

    first = ti_client.post(f"/investigations/{inv}/approval", json={"decision": "approve", "comment": "ok to send"}, headers=headers).json()
    assert first["status"] == "awaiting_approval" and len(ti_client.tfx.calls) == 2
    gates = {a["gate"]: a["decision"] for a in first["approvals"]}
    assert gates == {"threat_intel_lookup": "approved", "final_report": "pending"}

    final = ti_client.post(f"/investigations/{inv}/approval", json={"decision": "approve"}, headers=headers).json()
    assert final["status"] == "completed" and "APPROVED by analyst" in final["report_markdown"]
    assert "## Threat intelligence" in final["report_markdown"]


def test_api_declining_the_lookup_still_reaches_the_final_gate(ti_client):
    from tests.test_investigations_api import make_user

    headers = make_user(ti_client)
    inv = ti_client.post("/investigations", json={"title": "TI api", "alert_text": ALERT}, headers=headers).json()["id"]
    body = ti_client.post(f"/investigations/{inv}/approval", json={"decision": "reject", "comment": "no external"}, headers=headers).json()
    assert ti_client.tfx.calls == [] and body["status"] == "awaiting_approval"  # rejected the lookup, not the report
    assert {a["gate"]: a["decision"] for a in body["approvals"]} == {"threat_intel_lookup": "rejected", "final_report": "pending"}
    assert "Not performed: the analyst declined" in body["report_markdown"]
